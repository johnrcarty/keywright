"""Passkey ceremonies use a fresh test authenticator, never a real browser profile."""
import asyncio
import hashlib
import os
import re
import shutil
from datetime import timedelta

import httpx
import pytest
import respx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256
from fido2.utils import websafe_encode
from fido2.webauthn import AttestationObject, AttestedCredentialData, AuthenticatorData, CollectedClientData
from sqlalchemy import select

from keywright_server import approvals, llm_proxy, policy
from keywright_server.config import settings
from keywright_server.mcp_server import _capture_operation
from keywright_server.models import (
    ApprovalCeremony,
    ApprovalDevice,
    AuditEvent,
    Grant,
    LlmKey,
    Policy,
    Resource,
    now,
)
from keywright_server.web import auth
from keywright_server.web.app import create_app
from tests.test_llm import GW, mock_gateway

ORIGIN = "https://broker.example.org"
DEVICES = "/ui/approval-devices"
RP_HASH = hashlib.sha256(b"broker.example.org").digest()
FLAGS = AuthenticatorData.FLAG


class Authenticator:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public = ES256.from_cryptography_key(self.key.public_key())
        self.id = os.urandom(32)

    def respond(self, begin, *, origin=ORIGIN, flags=FLAGS.UP | FLAGS.UV, counter=1, cross_origin=False):
        options = begin["publicKey"]
        pairing = "rp" in options
        client = CollectedClientData.create("webauthn.create" if pairing else "webauthn.get",
                                            options["challenge"], origin, cross_origin=cross_origin)
        response = {"clientDataJSON": websafe_encode(client)}
        if pairing:
            data = AttestedCredentialData.create(bytes(16), self.id, self.public)
            auth_data = AuthenticatorData.create(RP_HASH, flags | FLAGS.AT, 0, data)
            response["attestationObject"] = websafe_encode(AttestationObject.create("none", auth_data, {}))
        else:
            auth_data = AuthenticatorData.create(RP_HASH, flags, counter)
            signature = self.key.sign(auth_data + client.hash, ec.ECDSA(hashes.SHA256()))
            response.update(authenticatorData=websafe_encode(auth_data), signature=websafe_encode(signature))
        credential = {"id": websafe_encode(self.id), "rawId": websafe_encode(self.id),
                      "type": "public-key", "response": response}
        return {"ceremony": begin["ceremony"], "credential": credential}


@pytest.fixture
async def browser(db, monkeypatch):
    monkeypatch.setattr(settings, "approval_origin", ORIGIN)
    await auth.set_password(db, "example-passphrase")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()), base_url=ORIGIN,
                                 headers={"Origin": ORIGIN}) as http:
        assert (await http.post("/ui/login", data={"password": "example-passphrase"})).status_code == 303
        yield http


async def pair(browser, device):
    result = await browser.post(DEVICES + "/begin")
    assert result.status_code == 200
    begin = result.json()
    assert begin["publicKey"]["authenticatorSelection"]["userVerification"] == "required"
    assert begin["publicKey"]["authenticatorSelection"]["residentKey"] == "preferred"
    proof = device.respond(begin)
    result = await browser.post(DEVICES + "/finish", json=proof)
    assert result.status_code == 200
    return proof


async def test_admin_pairs_and_revokes_one_credential(browser, db):
    device = Authenticator()
    proof = await pair(browser, device)
    assert (await browser.post(DEVICES + "/finish", json=proof)).status_code == 409
    page = await browser.get(DEVICES)
    assert page.headers["cache-control"] == "no-store"
    event = await db.scalar(select(AuditEvent).where(AuditEvent.tool == "approval_device.pair"))
    device_id = event.detail["device_id"]
    revoke = f"{DEVICES}/{device_id}/revoke"
    assert revoke in page.text and websafe_encode(device.id) not in page.text
    assert (await browser.post(revoke)).status_code == 303
    assert revoke not in (await browser.get(DEVICES)).text
    assert (await browser.post(revoke)).status_code == 409
    assert await db.scalar(select(AuditEvent).where(AuditEvent.tool == "approval_device.revoke"))


@pytest.fixture
async def pending(db, agent, seeded):
    target = await db.scalar(select(Resource).where(Resource.name == "nvr"))
    return await approvals.create(db, agent, "session-one", ["ssh/nvr/exec/uptime"], "Check uptime",
                                  {"host": "nvr", "user": "root", "resource_id": target.id,
                                   "command": "uptime"}, notify=False)


async def challenge(browser, path):
    page = await browser.get(path)
    assert page.status_code == 200
    assert "uptime" in page.text and "session-one" in page.text
    version = re.search(r'data-revision="([a-f0-9]{64})"', page.text)
    assert version
    begin = await browser.post(path + "/begin", headers={"X-Review-Revision": version[1]})
    assert begin.status_code == 200
    assert begin.json()["publicKey"]["userVerification"] == "required"
    return begin.json()


@pytest.mark.parametrize(("choice", "status"), [("once", "approved"), ("deny", "denied")])
async def test_passkey_confirms_only_the_reviewed_decision(browser, db, pending, choice, status):
    device = Authenticator()
    await pair(browser, device)
    path = f"/ui/requests/{pending.id}/confirm/{choice}"
    proof = device.respond(await challenge(browser, path))
    await db.refresh(pending)
    assert pending.status == "pending"
    assert (await browser.post(path + "/finish", json=proof)).json() == {"status": status}
    assert (await browser.post(path + "/finish", json=proof)).status_code == 409
    await db.refresh(pending)
    assert pending.status == status and pending.decided_via.startswith("passkey:dev_")
    assert pending.decision_options["extent"] == "exact"
    grants = (await db.scalars(select(Grant))).all()
    if choice == "once":
        assert len(grants) == 1 and grants[0].uses_remaining == 1
        assert grants[0].constraints == pending.detail
    else:
        assert not grants
    event = (await db.scalars(select(AuditEvent).where(AuditEvent.tool == "access.decide"))).one()
    assert event.detail["via"] == pending.decided_via and event.detail["scope"] == choice


async def test_passkey_grant_is_spent_only_on_the_reviewed_command(browser, db, agent, pending):
    device = Authenticator()
    await pair(browser, device)
    path = f"/ui/requests/{pending.id}/confirm/once"
    proof = device.respond(await challenge(browser, path))
    assert (await browser.post(path + "/finish", json=proof)).status_code == 200
    grant = (await db.scalars(select(Grant).where(Grant.request_id == pending.id))).one()
    src = await db.get(Resource, pending.detail["resource_id"])
    dst = await db.scalar(select(Resource).where(Resource.name == "dev"))
    required, capture = _capture_operation(src, "uptime", "root", dst, "/tmp/snapshot", "root", False)
    assert dst.default_mode == "open"
    for sid, patterns, op in (
        ("another-session", pending.patterns, pending.detail),
        (pending.session_id, pending.patterns, {**pending.detail, "command": "uptime -p"}),
        (pending.session_id, pending.patterns, {**pending.detail, "user": "deploy"}),
        (pending.session_id, required, capture),
    ):
        verdict = await policy.evaluate(db, agent, sid, patterns, operation=op)
        assert not verdict.allowed and not verdict.consumed_grants
    await db.refresh(grant)
    assert grant.uses_remaining == 1
    result = await policy.evaluate(db, agent, pending.session_id, pending.patterns, operation=pending.detail)
    assert result.allowed and result.consumed_grants == [grant.id]
    replay = await policy.evaluate(db, agent, pending.session_id, pending.patterns, operation=pending.detail)
    assert not replay.allowed


async def test_passkeys_opt_in_and_admin_only(browser):
    assert f'href="{DEVICES}"' in (await browser.get("/ui/settings")).text
    assert (await browser.post(DEVICES + "/begin", headers={"Origin": "https://other.example.org"})).status_code == 403
    browser.cookies.clear()
    assert (await browser.post(DEVICES + "/begin", headers={"Authorization": "Bearer test"})).status_code == 303
    assert (await browser.get(DEVICES)).status_code == 303


async def test_settings_without_an_app_do_not_offer_passkeys(db):
    from starlette.requests import Request

    from keywright_server.web.admin import settings_page

    request = Request({"type": "http", "method": "GET", "path": "/ui/settings", "headers": []})
    page = await settings_page(request)
    assert page.status_code == 200 and DEVICES not in page.body.decode()


async def test_disabled_by_default(db, monkeypatch):
    monkeypatch.setattr(settings, "approval_origin", "")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()), base_url=ORIGIN) as http:
        assert (await http.get(DEVICES)).status_code == 404
    monkeypatch.setattr(settings, "approval_origin", "http://broker.example.org")
    with pytest.raises(ValueError, match="HTTPS"):
        create_app()
    for host in ("127.0.0.1", "-bad.example.org", "good..example.org", "a" * 64 + ".example.org"):
        monkeypatch.setattr(settings, "approval_origin", "https://" + host)
        with pytest.raises(ValueError, match="DNS"):
            create_app()


async def test_rejects_unverified_enrollment_and_duplicate_credentials(browser, db):
    device = Authenticator()
    for kwargs in ({"flags": FLAGS.UP}, {"flags": FLAGS.UV}, {"origin": "https://other.example.org"},
                   {"cross_origin": True}):
        begin = (await browser.post(DEVICES + "/begin")).json()
        proof = device.respond(begin, **kwargs)
        assert (await browser.post(DEVICES + "/finish", json=proof)).status_code == 400
    assert await db.scalar(select(ApprovalDevice)) is None
    await pair(browser, device)
    begin = (await browser.post(DEVICES + "/begin")).json()
    assert (await browser.post(DEVICES + "/finish", json=device.respond(begin))).status_code == 409


@pytest.mark.parametrize("change", [
    pytest.param({1: 3}, id="wrong-key-type"),
    pytest.param({-1: 2}, id="wrong-curve"),
    pytest.param({-1: True}, id="boolean-curve"),
    pytest.param({-2: bytes(32), -3: bytes(32)}, id="off-curve"),
    pytest.param({-2: bytes(31)}, id="short-coordinate"),
    pytest.param({-3: "x" * 32}, id="text-coordinate"),
    pytest.param({-4: bytes(32)}, id="private-field"),
])
async def test_pairing_rejects_malformed_es256_key(browser, db, change):
    device = Authenticator()
    device.public.update(change)
    begin = (await browser.post(DEVICES + "/begin")).json()
    proof = device.respond(begin)
    result = await browser.post(DEVICES + "/finish", json=proof)
    assert result.status_code == 400
    assert await db.scalar(select(ApprovalDevice)) is None
    assert await db.scalar(select(AuditEvent).where(AuditEvent.tool == "approval_device.pair")) is None
    assert (await browser.post(DEVICES + "/finish", json=proof)).status_code == 409


async def test_assertion_must_verify_and_cannot_change_target_or_scope(browser, db, pending):
    device = Authenticator()
    await pair(browser, device)
    path = f"/ui/requests/{pending.id}/confirm/once"
    for kwargs in ({"flags": FLAGS.UP}, {"flags": FLAGS.UV}, {"origin": "https://sub.broker.example.org"},
                   {"cross_origin": True}):
        proof = device.respond(await challenge(browser, path), **kwargs)
        assert (await browser.post(path + "/finish", json=proof)).status_code == 400
        assert (await browser.post(path + "/finish", json=proof)).status_code == 409
    other = Authenticator()
    other.id = device.id
    proof = other.respond(await challenge(browser, path))
    assert (await browser.post(path + "/finish", json=proof)).status_code == 400
    proof = device.respond(await challenge(browser, path))
    for wrong in (path.replace("once", "deny"), path.replace("once", "always"), path.replace(pending.id, "req_other")):
        assert (await browser.post(wrong + "/finish", json=proof)).status_code == 409
    pending.detail = {**pending.detail, "command": "date"}
    await db.commit()
    assert (await browser.post(path + "/finish", json=proof)).status_code == 409
    await db.refresh(pending)
    assert pending.status == "pending" and await db.scalar(select(Grant)) is None


@pytest.mark.parametrize("change", ["revocation", "expired", "challenge", "locked", "retargeted", "denied"])
async def test_live_state_wins_over_open_passkey_prompt(browser, db, pending, change):
    device = Authenticator()
    await pair(browser, device)
    path = f"/ui/requests/{pending.id}/confirm/once"
    proof = device.respond(await challenge(browser, path))
    if change == "revocation":
        device_id = await db.scalar(select(ApprovalDevice.id))
        assert (await browser.post(f"{DEVICES}/{device_id}/revoke")).status_code == 303
    elif change == "expired":
        pending.expires_at = now() - timedelta(seconds=1)
    elif change == "challenge":
        ceremony = await db.get(ApprovalCeremony, proof["ceremony"])
        ceremony.expires_at = now() - timedelta(seconds=1)
    elif change == "locked":
        resource = await db.get(Resource, pending.detail["resource_id"])
        resource.default_mode = "locked"
    elif change == "retargeted":
        resource = await db.get(Resource, pending.detail["resource_id"])
        resource.config = {**resource.config, "host": "different.example.org"}
    else:
        await approvals.decide(db, pending.id, "deny", via="ui")
    await db.commit()
    assert (await browser.post(path + "/finish", json=proof)).status_code in (400, 409)
    assert await db.scalar(select(Grant)) is None
    await db.refresh(pending)
    assert pending.status != "approved"


async def test_review_shows_the_bound_ssh_destination_without_key_details(browser, db, pending):
    await pair(browser, Authenticator())
    path = f"/ui/requests/{pending.id}/confirm/once"
    target = await db.get(Resource, pending.detail["resource_id"])
    target.config = {**target.config, "host": "media.example.org", "host_key": "test-pin", "key_path": "test-path"}
    await db.commit()
    page = await browser.get(path)
    assert "media.example.org:22" in page.text and "nvr" in page.text
    assert "test-pin" not in page.text and "test-path" not in page.text
    version = re.search(r'data-revision="([a-f0-9]{64})"', page.text)
    assert version
    target.config = {**target.config, "port": 2222}
    await db.commit()
    assert (await browser.post(path + "/begin", headers={"X-Review-Revision": version[1]})).status_code == 409
    assert "media.example.org:2222" in (await browser.get(path)).text
    target.config = {**target.config, "host": ""}
    await db.commit()
    assert (await browser.get(path)).status_code == 303


async def test_changed_operation_must_be_reviewed_before_starting(browser, db, pending):
    await pair(browser, Authenticator())
    path = f"/ui/requests/{pending.id}/confirm/once"
    page = await browser.get(path)
    version = re.search(r'data-revision="([a-f0-9]{64})"', page.text)
    assert version
    pending.detail = {**pending.detail, "command": "uptime -p"}
    await db.commit()
    assert (await browser.post(path + "/begin", headers={"X-Review-Revision": version[1]})).status_code == 409
    assert await db.scalar(select(ApprovalCeremony)) is None


async def test_cannot_complete_with_new_credential_or_stale_counter(browser, db, pending):
    original, replacement = Authenticator(), Authenticator()
    await pair(browser, original)
    path = f"/ui/requests/{pending.id}/confirm/once"
    begun = await challenge(browser, path)
    await pair(browser, replacement)
    assert (await browser.post(path + "/finish", json=replacement.respond(begun))).status_code == 400
    first = await db.scalar(select(ApprovalDevice).where(
        ApprovalDevice.credential_hash == hashlib.sha256(original.id).hexdigest()))
    first.counter = 2
    await db.commit()
    proof = original.respond(await challenge(browser, path), counter=2)
    assert (await browser.post(path + "/finish", json=proof)).status_code == 409
    await db.refresh(pending)
    assert pending.status == "pending" and await db.scalar(select(Grant)) is None


async def test_notice_landing_page_offers_only_eligible_passkey_reviews(browser, db, pending):
    path = f"/ui/requests/{pending.id}"
    assert "/confirm/" not in (await browser.get(path)).text
    await pair(browser, Authenticator())
    page = await browser.get(path)
    assert f'href="{path}/confirm/once"' in page.text and f'href="{path}/confirm/deny"' in page.text
    assert "data-passkey=" not in page.text and await db.scalar(select(ApprovalCeremony)) is None
    original = pending.detail
    for detail in ({**original, "hazards": [{"severity": "high"}]},
                   {**original, "resource_id": "res_gone"}, {**original, "command": "date"}):
        pending.detail = detail
        await db.commit()
        assert "/confirm/" not in (await browser.get(path)).text
        response = await browser.get(path + "/confirm/once")
        assert response.status_code == 303 and response.headers["location"] == path
    assert await db.scalar(select(Grant)) is None


async def test_hidden_command_text_falls_back_to_standard_review(browser, db, pending):
    await pair(browser, Authenticator())
    path = f"/ui/requests/{pending.id}"
    for hidden in ("\t", "\x1b", "\x7f", "\u200b", "\u202e", "\u2066", "\ufe0f"):
        pending.detail = {**pending.detail, "command": f"uptime -{hidden}p"}
        await db.commit()
        page = await browser.get(path)
        assert f'action="{path}/decide"' in page.text and "/confirm/" not in page.text
        for choice in ("once", "deny"):
            result = await browser.get(f"{path}/confirm/{choice}")
            assert result.status_code == 303 and result.headers["location"] == path
    assert await db.scalar(select(ApprovalCeremony)) is None
    assert await db.scalar(select(Grant)) is None


@pytest.mark.parametrize("race", ["replay", "opposite"])
async def test_only_one_passkey_decision_wins(browser, db, pending, race):
    device = Authenticator()
    await pair(browser, device)
    path = f"/ui/requests/{pending.id}/confirm/once"
    proof = device.respond(await challenge(browser, path), counter=0)
    other = path if race == "replay" else path.replace("once", "deny")
    second = proof if race == "replay" else device.respond(await challenge(browser, other), counter=0)
    results = await asyncio.gather(browser.post(path + "/finish", json=proof),
                                   browser.post(other + "/finish", json=second))
    assert sorted(r.status_code for r in results) == [200, 409]
    await db.refresh(pending)
    assert pending.status == next(r.json()["status"] for r in results if r.status_code == 200)
    assert len((await db.scalars(select(Grant))).all()) == (1 if pending.status == "approved" else 0)
    event = (await db.scalars(select(AuditEvent).where(AuditEvent.tool == "access.decide"))).one()
    assert event.decision == pending.status and event.detail["via"] == pending.decided_via


async def guarded_proof(browser, device, path, *, query="", counter=1):
    page = await browser.get(path + query)
    assert page.status_code == 200
    revision = re.search(r'data-revision="([a-f0-9]{64})"', page.text)
    assert revision
    begin = await browser.post(path + "/begin" + query, headers={"X-Review-Revision": revision[1]})
    assert begin.status_code == 200
    return page.text, device.respond(begin.json(), counter=counter)


async def test_guarded_mcp_binds_arguments_extent_and_destination(browser, db, agent):
    device = Authenticator()
    await pair(browser, device)
    res = Resource(name="catalog", kind="mcp", require_passkey=True,
                   config={"url": "https://catalog.example.org/subpath?private=not-for-display"})
    db.add(res)
    await db.commit()
    op = {"server": res.name, "tool": "read", "arguments": {"item": "apple"}, "resource_id": res.id}
    paths = ["mcp/catalog/tools/read"]
    req = await approvals.create(db, agent, "sid", paths, "read catalog", op, notify=False)
    path = f"/ui/requests/{req.id}/confirm/once"
    page, proof = await guarded_proof(browser, device, path)
    assert "apple" in page and "catalog.example.org" in page and "not-for-display" not in page
    assert (await browser.post(path + "/finish?extent=patterns", json=proof)).status_code == 409
    res.config = {"url": "https://other.example.org"}
    await db.commit()
    assert (await browser.post(path + "/finish", json=proof)).status_code == 409
    assert not await db.scalar(select(Grant))
    _, proof = await guarded_proof(browser, device, path, query="?extent=exact", counter=2)
    assert (await browser.post(path + "/finish?extent=exact", json=proof)).status_code == 200
    assert not (await policy.evaluate(db, agent, "sid", paths, operation={**op, "arguments": {}})).allowed
    assert (await policy.evaluate(db, agent, "sid", paths, operation=op)).allowed
    assert not (await policy.evaluate(db, agent, "sid", paths, operation=op)).allowed


@respx.mock
async def test_guarded_llm_confirms_timed_models_and_ceiling_before_mint(browser, db, agent):
    device = Authenticator()
    await pair(browser, device)
    generate, _, _ = mock_gateway()
    gateway = Resource(name="gateway", kind="llm", require_passkey=True, config={
        "url": GW, "models": ["example-model"], "limits": {"max_budget": 3.5}})
    db.add(gateway)
    await db.commit()
    req = await approvals.create(db, agent, None, ["llm/gateway/model/*"], "run model", notify=False)
    base = f"/ui/requests/{req.id}/confirm/"
    for invalid in ("once", "always", "session"):
        assert (await browser.get(base + invalid)).status_code == 303
    page, proof = await guarded_proof(browser, device, base + "ttl15")
    assert "example-model" in page and "3.5" in page and "15 minutes" in page
    assert (await browser.post(base + "ttl30/finish", json=proof)).status_code == 409
    gateway.config = {**gateway.config, "limits": {"max_budget": 5.5}}
    await db.commit()
    assert (await browser.post(base + "ttl15/finish", json=proof)).status_code == 409
    assert not generate.called
    _, proof = await guarded_proof(browser, device, base + "ttl15", counter=2)
    assert (await browser.post(base + "ttl15/finish", json=proof)).status_code == 200
    assert (await browser.post(base + "ttl15/finish", json=proof)).status_code == 409
    await db.refresh(req)
    lease = (await db.scalars(select(LlmKey))).one()
    assert generate.call_count == 1 and lease.request_id == req.id and lease.models == ["example-model"]
    assert req.decision_options == {"extent": "patterns", "ttl_s": 900}


@respx.mock
async def test_guarded_lease_for_locked_gateway_still_requires_a_matching_rule(browser, db, agent):
    device = Authenticator()
    await pair(browser, device)
    generate, _, _ = mock_gateway()
    path = "llm/locked/model/example"
    gateway = Resource(name="locked", kind="llm", default_mode="locked", require_passkey=True,
                       config={"url": GW, "models": ["example"]})
    db.add(gateway)
    await db.commit()
    req = await approvals.create(db, agent, "sid", [path], "run model", notify=False)
    review = f"/ui/requests/{req.id}/confirm/session"
    _, proof = await guarded_proof(browser, device, review)
    assert (await browser.post(review + "/finish", json=proof)).status_code == 409
    assert not generate.called
    db.add(Policy(agent_id=agent.id, pattern=path, effect="allow"))
    await db.commit()
    _, proof = await guarded_proof(browser, device, review, counter=2)
    assert (await browser.post(review + "/finish", json=proof)).status_code == 200
    assert generate.call_count == 1


@pytest.mark.parametrize("models", [[], ["other"], ["example", "other"]])
@respx.mock
async def test_locked_gateway_rejects_incomplete_model_coverage(browser, db, agent, models):
    device = Authenticator()
    await pair(browser, device)
    generate, _, _ = mock_gateway()
    gateway = Resource(name="gateway", kind="llm", default_mode="locked", require_passkey=True,
                       config={"url": GW, "models": models})
    # The single wildcard allows the requested prefix, not its model descendants.
    db.add_all([gateway, Policy(agent_id=agent.id, pattern="llm/gateway/*", effect="allow"),
                Policy(agent_id=agent.id, pattern="llm/gateway/model/example", effect="allow")])
    await db.commit()
    req = await approvals.create(db, agent, "sid", ["llm/gateway/model"], "run models", notify=False)
    review = f"/ui/requests/{req.id}/confirm/session"
    _, proof = await guarded_proof(browser, device, review)
    assert (await browser.post(review + "/finish", json=proof)).status_code == 409
    await db.refresh(req)
    assert req.status == "pending" and not generate.called
    assert not await db.scalar(select(Grant)) and not await db.scalar(select(LlmKey))
    assert not respx.calls  # Even an empty selection must fail before gateway setup.


@respx.mock
async def test_locked_gateway_passkey_leases_only_explicitly_allowed_models(browser, db, agent):
    device = Authenticator()
    await pair(browser, device)
    generate, _, _ = mock_gateway()
    models = ["example", "vendor/extra"]
    gateway = Resource(name="gateway", kind="llm", default_mode="locked", require_passkey=True,
                       config={"url": GW, "models": models})
    db.add(gateway)
    await db.flush()
    target = {"resource_id": gateway.id, "gateway": gateway.name}
    prefix = "llm/gateway/model"
    db.add_all([Policy(agent_id=agent.id, pattern="llm/gateway/*", effect="allow"),
                Policy(agent_id=agent.id, pattern=f"{prefix}/example", effect="allow"),
                Policy(agent_id=agent.id, pattern=f"{prefix}/vendor_extra", effect="allow",
                       constraints={**target, "model": "vendor/extra"})])
    await db.commit()
    req = await approvals.create(db, agent, "sid", [prefix], "run models", notify=False)
    review = f"/ui/requests/{req.id}/confirm/session"
    _, proof = await guarded_proof(browser, device, review)
    assert (await browser.post(review + "/finish", json=proof)).json() == {"status": "approved"}
    lease = (await db.scalars(select(LlmKey))).one()
    for model in models:
        key, error = await llm_proxy._key_for(db, agent, gateway, "sid", model, {"x-keywright-wait": "0"})
        assert error is None and key is lease
    assert generate.call_count == 1 and lease.request_id == req.id and lease.models == models
    # The prefix must not turn into permission for unreviewed models or aliases.
    for model in ("other", "vendor_extra"):
        verdict = await policy.evaluate(db, agent, "sid", [f"{prefix}/{model}"], consume=False,
                                        operation={**target, "model": model})
        assert verdict.status == "locked"


async def test_guarded_batch_preserves_hazards_and_exact_permissions(browser, db, agent, pending):
    device = Authenticator()
    await pair(browser, device)
    destination = Resource(name="archive", kind="ssh", config={"host": "archive.example.org"}, require_passkey=True)
    db.add(destination)
    await db.commit()
    src = await db.get(Resource, pending.detail["resource_id"])
    _, op = _capture_operation(src, "uptime", "root", destination, "/archive", "root", False)
    op["hazards"] = [{"severity": "high", "reason": "example warning"}]
    detail = {"operations": [{"operation": op, "patterns": pending.patterns}]}
    req = await approvals.create(db, agent, "sid", pending.patterns, "archive", detail, notify=False)
    path = f"/ui/requests/{req.id}/confirm/"
    for invalid in ("ttl15", "always", "once?extent=patterns"):
        assert (await browser.get(path + invalid)).status_code == 303
    page, proof = await guarded_proof(browser, device, path + "once")
    assert all(word in page for word in ("archive.example.org", "example warning", "uptime", "/archive"))
    assert (await browser.post(path + "once/finish", json=proof)).status_code == 200
    assert not (await policy.evaluate(db, agent, "sid", pending.patterns, operation=pending.detail)).allowed
    assert (await policy.evaluate(db, agent, "sid", pending.patterns, operation=op)).allowed


async def test_manage_connection_guards_and_guard_existing_prompts(browser, db, pending):
    target = await db.get(Resource, pending.detail["resource_id"])
    resources = [target, Resource(kind="llm", name="models"), Resource(kind="mcp", name="catalog")]
    db.add_all(resources)
    await db.commit()
    page = await browser.get(DEVICES)
    assert all(res.path_prefix in page.text for res in resources)
    path = f"/ui/requests/{pending.id}"
    signed = "/d/" + approvals.decision_token(pending.id, "once")
    guard = f"{DEVICES}/resources/{target.id}"
    assert (await browser.post(guard, data={"required": "on"})).status_code == 409
    await pair(browser, Authenticator())
    for res in resources:
        assert not res.require_passkey
        response = await browser.post(f"{DEVICES}/resources/{res.id}", data={"required": "on"})
        assert response.status_code == 303
        await db.refresh(res)
        assert res.require_passkey
    for url in ("/ui", "/ui/approvals", path, signed):
        page = await browser.get(url)
        assert "passkey" in page.text.lower() and 'name="scope" value="once">Allow once' not in page.text
    await browser.post(signed)
    await browser.post(path + "/decide", data={"scope": "once"})
    await db.refresh(pending)
    assert pending.status == "pending" and not await db.scalar(select(Grant))
    assert (await browser.post(guard, data={"required": " "})).status_code == 400
    assert (await browser.post(guard, data={"required": "off"})).status_code == 303
    await db.refresh(target)
    assert not target.require_passkey
    assert len((await db.scalars(select(AuditEvent).where(AuditEvent.tool == "approval_guard"))).all()) == 4


async def test_guard_survives_missing_passkey_configuration(browser, db, pending, monkeypatch):
    target = await db.get(Resource, pending.detail["resource_id"])
    target.require_passkey = True
    await db.commit()
    monkeypatch.setattr(settings, "approval_origin", "")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()), base_url=ORIGIN,
                                 headers={"Origin": ORIGIN}, cookies=browser.cookies) as client:
        path = f"/ui/requests/{pending.id}"
        page = await client.get(path)
        assert "Passkey required" in page.text and 'value="allow"' not in page.text
        await client.post(path + "/decide", data={"scope": "once"})
        await db.refresh(pending)
        assert pending.status == "pending"
        await client.post(path + "/decide", data={"scope": "deny"})
        await db.refresh(pending)
        assert pending.status == "denied"


async def test_virtual_authenticator_in_browser(browser, pending, db):
    """Opt-in real WebAuthn via Chromium, connected only to this test's ASGI app."""
    if not os.environ.get("KW_TEST_CHROMIUM"):
        pytest.skip("Set KW_TEST_CHROMIUM to exercise a virtual authenticator")
    from playwright.async_api import TimeoutError as BrowserTimeout
    from playwright.async_api import async_playwright

    trace = []

    async def relay(route):
        req = route.request
        if not req.url.startswith(ORIGIN + "/"):
            return await route.abort()
        headers = {k: v for k, v in req.headers.items() if k in ("content-type", "origin", "x-review-revision")}
        response = await browser.request(req.method, req.url, headers=headers, content=req.post_data_buffer)
        trace.append((req.method, req.url.split("?")[0].rsplit("/", 1)[-1], response.status_code))
        if response.status_code == 303:
            # Playwright routes only the first hop of an HTTP redirect. Make this
            # form's follow-up GET a new navigation so it stays on the ASGI relay.
            location = response.headers["location"]
            assert location.startswith("/ui/")
            return await route.fulfill(status=200, headers={"Refresh": "0; url=" + location},
                                       content_type="text/html", body="")
        await route.fulfill(status=response.status_code, headers=dict(response.headers), body=response.content)

    async with async_playwright() as pw:
        chrome = await pw.chromium.launch(executable_path=shutil.which(os.environ["KW_TEST_CHROMIUM"]),
                                          args=["--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND"])
        page = await chrome.new_page(viewport={"width": 390, "height": 844})
        page.on("pageerror", lambda error: trace.append(("error", error.name)))
        page.on("requestfailed", lambda request: trace.append(("failed", request.resource_type, request.failure)))
        page.set_default_timeout(15000)
        await page.route("**/*", relay)
        cdp = await page.context.new_cdp_session(page)
        await cdp.send("WebAuthn.enable")
        await cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "usb", "hasUserVerification": True, "isUserVerified": True,
        }})
        await page.goto(ORIGIN + DEVICES)
        await page.get_by_role("button", name="Register a passkey").click()
        try:
            await page.get_by_role("button", name="Revoke").wait_for()
        except BrowserTimeout:
            status = await page.locator("#passkey-status").all_text_contents()
            pytest.fail(f"Enrollment did not complete: {trace}, {status}")
        await page.goto(f"{ORIGIN}/ui/requests/{pending.id}")
        await page.get_by_role("link", name="Review allow once with passkey").click()
        await page.wait_for_url(f"{ORIGIN}/ui/requests/{pending.id}/confirm/once")
        assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        await page.get_by_role("button", name="Allow once with passkey").click()
        await page.wait_for_url(f"{ORIGIN}/ui/requests/{pending.id}")
        catalog = Resource(kind="mcp", name="catalog", config={"url": "https://catalog.example.org"})
        db.add(catalog)
        await db.commit()
        await page.goto(ORIGIN + DEVICES)
        await page.get_by_role("button", name="Enable for mcp/catalog").click()
        try:
            await page.get_by_role("button", name="Disable for mcp/catalog").wait_for(timeout=5000)
        except BrowserTimeout:
            pytest.fail(f"Guard setup did not complete: {trace}")
        op = {"resource_id": catalog.id, "server": catalog.name, "tool": "read", "arguments": {"item": 1}}
        req = await approvals.create(db, pending.agent, "sid", ["mcp/catalog/tools/read"], "Read", op, notify=False)
        url = f"{ORIGIN}/ui/requests/{req.id}"
        await page.goto(url)
        await page.locator('select[name="allow_scope"]').select_option("ttl15")
        await page.get_by_role("button", name="Review with passkey").click()
        await page.wait_for_url(url + "/confirm/ttl15?extent=exact")
        assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        await page.get_by_role("button", name="15 minutes with passkey").click()
        await page.wait_for_url(url)
        await db.refresh(req)
        assert req.status == "approved" and req.decision_options == {"extent": "exact", "ttl_s": 900}
        await chrome.close()
    await db.refresh(pending)
    assert pending.status == "approved" and pending.decided_via.startswith("passkey:")
