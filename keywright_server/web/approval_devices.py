"""Optional browser-only approval ceremonies. No agent bearer tokens or plugin RPCs."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import struct
from datetime import timedelta
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import APIRouter, Depends, FastAPI, Form, HTTPException, Request
from fido2.cose import ES256
from fido2.server import Fido2Server, reject_cross_origin
from fido2.utils import websafe_decode, websafe_encode
from fido2.webauthn import (
    AttestedCredentialData,
    AuthenticationResponse,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    RegistrationResponse,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from keywright.hazards import blocks
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from .. import approvals, audit, events, llm
from ..access import binds_exactly, hazard_level
from ..config import settings
from ..db import session
from ..mcp_server import _run_operation
from ..models import AccessRequest, ApprovalCeremony, ApprovalDevice, Resource, now
from . import auth
from .admin import redirect, render
from .security import require_same_origin

DEVICES = "/ui/approval-devices"
UV = UserVerificationRequirement.REQUIRED
INVALID_PROOF = (ValueError, TypeError, LookupError, AttributeError, ArithmeticError, RecursionError, struct.error)


def install(app: FastAPI, origin: str) -> None:
    url = urlsplit(origin)
    host = url.hostname or ""
    labels = host.split(".")
    canonical = f"https://{host}" + (f":{url.port}" if url.port not in (443, None) else "")
    if (url.port == 0 or origin != canonical or len(host) > 253 or len(labels) < 2
            or not re.search(r"[a-z]", labels[-1])
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
        raise ValueError("KW_APPROVAL_ORIGIN must be a canonical HTTPS origin with a DNS host")
    app.state.approval_origin = origin
    app.state.passkeys = Fido2Server(
        PublicKeyCredentialRpEntity(id=host, name="Keywright approvals"),
        verify_origin=lambda value: value == origin, verify_top_origin=reject_cross_origin,
        allowed_algorithms=[ES256.ALGORITHM], timeout=60000,
    )
    app.include_router(router)


def _check_origin(request: Request) -> None:
    origin = request.app.state.approval_origin
    if (f"{request.url.scheme}://{request.url.netloc}" != origin
            or (request.method == "POST" and request.headers.get("origin") != origin)):
        raise HTTPException(403, "Use the configured approval origin.")


router = APIRouter(dependencies=[Depends(require_same_origin), Depends(_check_origin), Depends(auth.require_admin)])


def _binding(request, intent):
    # Never persist the cookie itself, decision inputs or a bearer approval URL.
    data = [request.app.state.approval_origin, request.cookies[auth.COOKIE], intent]
    return hashlib.sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest()


async def _begin(db, request, intent, options, state):
    await db.execute(delete(ApprovalCeremony).where(ApprovalCeremony.expires_at <= now()))
    ceremony = ApprovalCeremony(binding=_binding(request, intent), state=state,
                                expires_at=now() + timedelta(seconds=60))
    db.add(ceremony)
    await db.commit()
    return {"ceremony": ceremony.id, **dict(options)}


async def _consume(db, request, intent):
    if request.headers.get("content-type", "").split(";")[0] != "application/json":
        raise HTTPException(415, "Expected JSON.")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 65536:
            raise HTTPException(413, "Response too large.")
        body.extend(chunk)
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        data = None
    if (not isinstance(data, dict) or set(data) != {"ceremony", "credential"}
            or not isinstance(data["ceremony"], str) or not isinstance(data["credential"], dict)):
        raise HTTPException(400, "Invalid passkey response.")
    state = await db.scalar(delete(ApprovalCeremony).where(
        ApprovalCeremony.id == data["ceremony"], ApprovalCeremony.binding == _binding(request, intent),
        ApprovalCeremony.expires_at > now(),
    ).returning(ApprovalCeremony.state))
    if state is None:
        raise HTTPException(409, "Challenge expired, changed or already used. Review again.")
    # Consume even malformed assertions. Verification failure must never resurrect a challenge.
    await db.commit()
    return state, data["credential"]


async def _active(db, request):
    return (await db.scalars(select(ApprovalDevice).where(
        ApprovalDevice.origin == request.app.state.approval_origin, ApprovalDevice.revoked_at.is_(None),
    ).order_by(ApprovalDevice.created_at))).all()


def _credential(device):
    return AttestedCredentialData(websafe_decode(device.public_data))


@router.get(DEVICES)
async def devices(request: Request):
    async with session() as db:
        resources = list(await db.scalars(select(Resource).order_by(Resource.kind, Resource.name)))
        return render(request, "approval_devices.html", devices=await _active(db, request), resources=resources)


@router.post(DEVICES + "/resources/{rid}")
async def set_guard(request: Request, rid: str, required: str = Form(...)):
    if required not in ("on", "off"):
        raise HTTPException(400, "Choose whether to require a passkey.")
    enable = required == "on"
    async with session() as db:
        if enable and not await _active(db, request):
            raise HTTPException(409, "Register a passkey first.")
        resource = await db.scalar(update(Resource).where(
            Resource.id == rid, Resource.require_passkey.is_(not enable),
        ).values(require_passkey=enable).returning(Resource))
        if resource is None:
            raise HTTPException(409, "Connection changed. Reload the page.")
        await audit.record(db, tool="approval_guard", decision="enabled" if enable else "disabled",
                           detail={"resource_id": resource.id, "resource": resource.path_prefix})
        events.publish("resync")
        return redirect(DEVICES + "#" + rid, "Passkey requirement updated.")


@router.post(DEVICES + "/begin")
async def pair_begin(request: Request):
    async with session() as db:
        options, state = request.app.state.passkeys.register_begin(
            PublicKeyCredentialUserEntity(id=b"keywright-approvals", name="admin", display_name="Keywright admin"),
            credentials=[_credential(device) for device in await _active(db, request)], user_verification=UV,
            resident_key_requirement=ResidentKeyRequirement.PREFERRED,
        )
        return await _begin(db, request, "pair", options, state)


@router.post(DEVICES + "/finish")
async def pair_finish(request: Request):
    async with session() as db:
        state, proof = await _consume(db, request, "pair")
        try:
            response = RegistrationResponse.from_dict(proof)
            data = request.app.state.passkeys.register_complete(state, response)
            public = data.credential_data
            if not public or not response.raw_id or response.raw_id != public.credential_id:
                raise ValueError("Invalid credential ID")
            # register_complete checks the algorithm, not the P-256 point. Round-trip the
            # public key so wrong types, curves, coordinate widths and extra fields fail too.
            key = public.public_key
            point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + key[-2] + key[-3])
            public = AttestedCredentialData.create(public.aaguid, response.raw_id, ES256.from_cryptography_key(point))
            # Compare the original wire bytes after rpIdHash (32), flags (1) and signCount (4).
            if not data.startswith(public, 37):
                raise ValueError("Noncanonical ES256 public key")
        except INVALID_PROOF:
            # Untrusted CBOR, COSE and client data: do not echo parser diagnostics or the proof.
            raise HTTPException(400, "Could not verify registration.") from None
        device = ApprovalDevice(origin=request.app.state.approval_origin, public_data=websafe_encode(public),
                                credential_hash=hashlib.sha256(response.raw_id).hexdigest(), counter=data.counter)
        db.add(device)
        try:
            await db.flush()
        except IntegrityError:
            raise HTTPException(409, "This credential has already been registered.") from None
        await audit.record(db, tool="approval_device.pair", decision="paired", detail={"device_id": device.id})
        return {"status": "paired"}


@router.post(DEVICES + "/{device_id}/revoke")
async def revoke(request: Request, device_id: str):
    async with session() as db:
        revoked = await db.scalar(update(ApprovalDevice).where(
            ApprovalDevice.id == device_id, ApprovalDevice.origin == request.app.state.approval_origin,
            ApprovalDevice.revoked_at.is_(None),
        ).values(revoked_at=now()).returning(ApprovalDevice.id))
        if not revoked:
            raise HTTPException(409, "Passkey is no longer active.")
        await audit.record(db, tool="approval_device.revoke", decision="revoked", detail={"device_id": device_id})
        return redirect(DEVICES, "Passkey revoked. Existing grants are unchanged.")


CONFIRM = "/ui/requests/{rid}/confirm/{choice}"


async def _eligible_target(db, req):
    # Only the ordinary, unflagged, exact SSH command shape. No batch, pattern, purchase,
    # lease, file or other operation is implicitly promoted into this pilot.
    fields = {"command", "host", "user", "resource_id"}
    if (not req or req.status != "pending" or not req.expires_at or req.expires_at <= now()
            or set(req.detail or {}) != fields or not req.patterns
            or not all(isinstance(value, str) and value for value in req.detail.values())
            or not {"once", "deny"}.issubset(approvals.offered_scopes(req))):
        return None
    # Printable ASCII only: invisible characters and bidi controls can disguise the command.
    if not re.fullmatch(r"[\x20-\x7e]+", req.detail["command"]):
        return None
    resource = await db.get(Resource, req.detail["resource_id"], populate_existing=True)
    if not resource or resource.kind != "ssh" or resource.name != req.detail["host"]:
        return None
    try:
        required, operation = _run_operation(resource, req.detail["command"], req.detail["user"])
    except ValueError:
        return None
    # Existing permissions can mean the request lists only a subset of required patterns.
    if operation != req.detail or not set(req.patterns) <= set(required) or any("*" in p for p in required):
        return None
    host = resource.config.get("host")
    try:
        port = int(resource.config.get("port") or 22)
    except (TypeError, ValueError, OverflowError):
        return None
    if not isinstance(host, str) or not host or not 1 <= port <= 65535:
        return None
    return resource


async def offer_reviews(db, request, req):
    origin = request.app.state.approval_origin
    return (f"{request.url.scheme}://{request.url.netloc}" == origin and await _eligible_target(db, req) is not None
            and bool(await _active(db, request)))


@router.post("/ui/requests/{rid}/review")
async def choose_review(rid: str, scope: str = Form(...), allow_scope: str = Form(""),
                        extent: str = Form(...)):
    # The choice is only a navigation intent. GET shows the actual scope before WebAuthn.
    choice = allow_scope if scope == "allow" else scope
    if choice not in approvals.SCOPES or extent not in ("exact", "patterns"):
        raise HTTPException(400, "Invalid decision options.")
    return redirect(f"/ui/requests/{rid}/confirm/{choice}?extent={extent}")


def _display_target(resource, patterns):
    # Paths, user info, headers and query strings can contain credentials.
    config = resource.config
    item = {"name": resource.path_prefix, "guarded": resource.require_passkey}
    if resource.kind == "ssh":
        host = config.get("host") or ""
        if host:
            host = f"[{host}]" if ":" in host else host
            item["endpoint"] = f"{host}:{config.get('port') or 22}"
    elif config.get("url"):
        url = urlsplit(config["url"])
        if url.hostname:
            host = f"[{url.hostname}]" if ":" in url.hostname else url.hostname
            item["endpoint"] = f"{url.scheme}://{host}" + (f":{url.port}" if url.port else "")
    if resource.kind == "llm":
        item.update(models=llm.models_for(resource, patterns), limits=llm.limits_of(config))
    return item


async def _review(db, rid, choice, extent, *, finishing=False):
    # SQLite already holds the credential write lock on finish. On row-locking
    # databases keep the reviewed request and its targets stable through issuance.
    req = await db.get(AccessRequest, rid, populate_existing=True,
                       with_for_update={"of": AccessRequest} if finishing else None)
    unavailable = HTTPException(409, "This choice is unavailable. Review the request in Keywright.")
    if (not req or req.status != "pending" or not req.expires_at or req.expires_at <= now()
            or not req.patterns or choice not in approvals.offered_scopes(req, approvals.SCOPES)
            or choice in ("deny_always", "path15")):
        raise unavailable
    targets = approvals.request_targets(req.patterns, req.detail)
    query = select(Resource).where(approvals.target_filter(targets)).order_by(Resource.id)
    if finishing:
        query = query.with_for_update(read=True)
    resources = list(await db.scalars(query.execution_options(populate_existing=True)))
    if not targets <= {name for res in resources for name in (res.id, res.path_prefix)}:
        raise unavailable
    guarded = any(r.require_passkey for r in resources)
    # Keep the optional, unguarded pilot narrow, including its SSH safety checks.
    if not guarded and (extent is not None or choice not in ("once", "deny") or not await _eligible_target(db, req)):
        raise unavailable
    exact = binds_exactly(req.detail)
    if (extent not in (None, "exact", "patterns") or (extent == "exact" and not exact)
            or (extent == "patterns" and (req.detail.get("checkout") or req.detail.get("shopping_session")
                                          or blocks(hazard_level(req.detail))))):
        raise unavailable
    selected = extent or ("exact" if exact else "patterns")
    # Bind every target, including model list, budget and hidden endpoint configuration.
    # A keyed digest avoids exposing an offline oracle for secret fields.
    endpoints = [[r.id, r.path_prefix, r.default_mode, r.require_passkey, r.config] for r in resources]
    reviewed = [req.id, req.agent_id, req.agent.name, req.session_id, req.reason, req.patterns,
                req.detail, req.semantic, req.created_at.isoformat(), req.expires_at.isoformat(), choice, selected,
                endpoints, settings.session_grant_ttl_s]
    try:
        displayed = [_display_target(res, req.patterns) for res in resources]
        payload = json.dumps([reviewed, displayed], sort_keys=True, allow_nan=False).encode()
    except (ValueError, TypeError, RecursionError):
        raise unavailable from None
    revision = hmac.new(settings.secret_key(), b"approval-review:v2:" + payload, hashlib.sha256).hexdigest()
    return req, revision, {"targets": displayed, "guarded": guarded, "extent": selected}


@router.get(CONFIRM)
async def review(request: Request, rid: str, choice: str, extent: str | None = None):
    async with session() as db:
        try:
            req, revision, context = await _review(db, rid, choice, extent)
        except HTTPException as exc:
            return redirect(f"/ui/requests/{rid}", exc.detail)
        return render(request, "approval_confirm.html", req=req, choice=choice, revision=revision,
                      paired=bool(await _active(db, request)), **context)


@router.post(CONFIRM + "/begin")
async def confirm_begin(request: Request, rid: str, choice: str, extent: str | None = None):
    async with session() as db:
        _, revision, _ = await _review(db, rid, choice, extent)
        if request.headers.get("x-review-revision") != revision:
            raise HTTPException(409, "The request changed. Review it again.")
        devices = await _active(db, request)
        if not devices:
            raise HTTPException(409, "No active passkey.")
        options, state = request.app.state.passkeys.authenticate_begin(
            [_credential(d) for d in devices], user_verification=UV,
        )
        state.update(revision=revision, devices=[d.id for d in devices])
        return await _begin(db, request, [rid, choice, extent], options, state)


@router.post(CONFIRM + "/finish")
async def confirm_finish(request: Request, rid: str, choice: str, extent: str | None = None):
    async with session() as db:
        state, proof = await _consume(db, request, [rid, choice, extent])
        devices = [d for d in await _active(db, request) if d.id in state["devices"]]
        try:
            response = AuthenticationResponse.from_dict(proof)
            credential = request.app.state.passkeys.authenticate_complete(
                state, [_credential(d) for d in devices], response,
            )
        except INVALID_PROOF:
            raise HTTPException(400, "Could not verify the passkey.") from None
        fingerprint = hashlib.sha256(credential.credential_id).hexdigest()
        device = next(d for d in devices if d.credential_hash == fingerprint)
        counter = response.response.authenticator_data.counter
        if (counter or device.counter) and counter <= device.counter:
            raise HTTPException(409, "Passkey counter did not advance.")
        # Serialize against revocation and other assertions through the broker's decision commit.
        # A zero/zero counter is legal for synced credentials; the challenge is still one-use.
        claimed = await db.scalar(update(ApprovalDevice).where(
            ApprovalDevice.id == device.id, ApprovalDevice.revoked_at.is_(None),
            ApprovalDevice.counter == device.counter,
        ).values(counter=counter).returning(ApprovalDevice.id))
        if not claimed:
            raise HTTPException(409, "The passkey changed. Review again.")
        _, revision, _ = await _review(db, rid, choice, extent, finishing=True)
        if revision != state["revision"]:
            raise HTTPException(409, "The request changed. Review it again.")
        try:
            req, applied = await approvals.decide_with_outcome(db, rid, choice, via="ui", extent=extent,
                                                               verified_device=device)
        except (ValueError, LookupError):
            raise HTTPException(409, "Decision unavailable. Review the request in Keywright.") from None
        if not applied:
            raise HTTPException(409, "This request was already handled.")
        return {"status": req.status}
