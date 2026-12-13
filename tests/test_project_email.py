"""Project mail is an internal, authenticated tool; only the provider and IMAP are simulated."""
import asyncio
import imaplib
import json
import ssl
from datetime import timedelta

import httpx
import pytest
import respx
from sqlalchemy import select

from keywright_server import approvals, email_providers, mcp_proxy
from keywright_server.db import session
from keywright_server.mcp_server import _proxy_call
from keywright_server.models import Agent, AuditEvent, Policy, ProjectMailbox, Resource, now

URL = "https://api.mxroute.com/domains/example.test/email-accounts"
KEY = "synthetic:complete:key"
ADDRESS = "project-atlas@example.test"


@pytest.fixture
async def resource(db):
    config = {}
    email_providers.configure(config, "mxroute", "example.test", "mail.example.test", "operator", KEY)
    res = Resource(kind="mcp", name="Email", config=config, default_mode="approval")
    db.add(res)
    await db.commit()
    return res


@pytest.fixture
def imap(monkeypatch):
    calls = []

    class Server:
        def __init__(self, host, port, *, ssl_context, timeout):
            assert (host, port) == ("mail.example.test", 993)
            assert ssl_context.check_hostname and ssl_context.verify_mode == ssl.CERT_REQUIRED and timeout > 0

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def login(self, address, password):
            calls.append((address, password))
            return "OK", []

        def select(self, mailbox, readonly):
            assert mailbox == "INBOX" and readonly
            return "OK", [b"0"]

    monkeypatch.setattr(imaplib, "IMAP4_SSL", Server)
    return calls


@respx.mock
async def test_approved_create_opens_inbox_without_exposing_credentials(db, agent, resource, imap, log_notifier):
    route = respx.post(URL).respond(201)
    args = {"project": "atlas", "_reason": "Receive Atlas build reports", "_wait_seconds": 0}
    pending = await _proxy_call(db, agent, None, "Email", "email_create", args)
    assert pending.structured_content["error"] == "approval_required" and not route.called and not imap
    await approvals.decide(db, pending.structured_content["request_id"], "once", via="ui")
    out = await _proxy_call(db, agent, None, "Email", "email_create", args)
    assert not out.is_error and out.structured_content["address"] == ADDRESS
    assert out.structured_content["ready"] is True and out.meta and out.meta["keywright"]["audit_id"]
    request = route.calls.last.request
    assert request.headers["X-API-Key"] == KEY and request.headers["X-Username"] == "operator"
    assert request.headers["X-Server"] == "mail.example.test"
    body = json.loads(request.content)
    assert body["username"] == "project-atlas" and 24 <= len(body["password"]) <= 72
    assert imap == [(ADDRESS, body["password"])]
    async with session() as other:
        mailbox = await other.get(ProjectMailbox, ADDRESS)
        assert mailbox is not None
        assert mailbox.agent_id == agent.id and mailbox.resource_id == resource.id
        events = list(await other.scalars(select(AuditEvent)))
        visible = repr((vars(mailbox), resource.config, out, [event.detail for event in events]))
        assert KEY not in visible and body["password"] not in visible
    tools = await mcp_proxy.list_tools("Email", resource.config)
    assert "email_create" in {tool.name for tool in tools} and KEY not in str(tools)
    with pytest.raises(ValueError):
        await mcp_proxy.call_tool(resource.config, "email_create", args)


async def call(db, agent, action, **args):
    return await _proxy_call(db, agent, None, "Email", "email_" + action, {**args, "_wait_seconds": 0})


@respx.mock
async def test_inbox_and_read_across_sessions_are_owner_only_and_do_not_mark_seen(db, agent, resource, imap, monkeypatch):
    resource.default_mode = "open"
    other = Agent(name="another", token_hash="other")
    db.add(other)
    await db.commit()
    route = respx.post(URL).respond(201, json={"success": True})
    assert (await call(db, agent, "inbox", project="atlas")).is_error and not route.called
    assert not (await call(db, agent, "create", project="atlas")).is_error
    assert not (await call(db, agent, "create", project="atlas")).is_error
    assert route.call_count == 1
    listing = await call(db, agent, "list")
    assert listing.structured_content["mailboxes"] == [{"project": "atlas", "address": ADDRESS, "status": "ready"}]
    assert (await call(db, other, "list")).structured_content == {"mailboxes": []}
    for action in ("create", "inbox", "read"):
        extra = {"message_id": "7:42"} if action == "read" else {}
        assert (await call(db, other, action, project="atlas", **extra)).is_error
    assert route.call_count == 1 and len(imap) == 2
    assert (await call(db, agent, "inbox", project="atlas")).structured_content["messages"] == []
    server = imaplib.IMAP4_SSL
    monkeypatch.setattr(server, "select", lambda self, mailbox, readonly: ("OK", [b"25"]))
    monkeypatch.setattr(server, "response", lambda self, name: ("UIDVALIDITY", [b"7"]), raising=False)
    headers = b"From: service@example.test\r\nSubject: =?utf-8?q?Atlas_=E2=9C=93?=\r\n\r\n"

    def fetch(self, seq, fields):
        assert seq == "24:25" and "BODY.PEEK[HEADER.FIELDS" in fields and "<0." in fields
        return "OK", [(b"24 (UID 41 BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {60}", headers), b")",
                      (b"25 (BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {60}", headers), b" UID 42)"]

    def uid(self, command, uid, fields):
        assert command == "FETCH" and uid == "42" and "BODY.PEEK[]<0." in fields
        return "OK", [(b"25 (UID 42 BODY[] {100}", headers + b"Private build report"), b")"]

    monkeypatch.setattr(server, "fetch", fetch, raising=False)
    monkeypatch.setattr(server, "uid", uid, raising=False)
    async with session() as new:
        owner = await new.get(Agent, agent.id)
        inbox = await call(new, owner, "inbox", project="atlas", limit=2)
        messages = inbox.structured_content["messages"]
        assert [m["message_id"] for m in messages] == ["7:42", "7:41"]
        assert messages[0]["subject"] == "Atlas ✓" and "body" not in messages[0]
        read = await call(new, owner, "read", project="atlas", message_id="7:42")
        assert not read.is_error and read.structured_content["body"] == "Private build report"
        assert read.structured_content["untrusted"] is True
        assert (await call(new, owner, "read", project="atlas", message_id="6:42")).is_error
        events = list(await new.scalars(select(AuditEvent)))
        assert "Private build report" not in str([event.detail for event in events])
    db.add(Policy(agent_id=agent.id, pattern="mcp/Email/tools/email_read", effect="deny"))
    await db.commit()
    before = len(imap)
    assert (await call(db, agent, "read", project="atlas", message_id="7:42")).structured_content["error"] == "denied"
    assert len(imap) == before and len(set(imap)) == 1


@respx.mock
async def test_inbox_permission_and_audit_include_default_limit(db, agent, resource, open_email, imap):
    resource.config = {**resource.config, "arg_keys": ["limit"]}
    pattern = "mcp/Email/tools/email_inbox/limit=10"
    db.add(Policy(agent_id=agent.id, pattern=pattern, effect="deny"))
    await db.commit()
    respx.post(URL).respond(201)
    assert not (await call(db, agent, "create", project="atlas")).is_error
    assert not (await call(db, agent, "inbox", project="atlas", limit=5)).is_error
    for args in ({"limit": 10}, {}):
        result = await call(db, agent, "inbox", project="atlas", **args)
        assert result.structured_content.get("error") == "denied"
    assert len(imap) == 2
    denied = list(await db.scalars(select(AuditEvent).where(AuditEvent.decision == "deny")))
    assert [event.detail["arguments"] for event in denied] == [{"project": "atlas", "limit": 10}] * 2


@respx.mock
async def test_timeout_recovery_never_reposts_or_discloses_failure_details(db, agent, resource, imap):
    resource.default_mode = "open"
    await db.commit()
    route = respx.post(URL).mock(side_effect=httpx.ReadTimeout(KEY))
    error = await call(db, agent, "create", project="atlas")
    assert error.is_error and "unconfirmed" in str(error) and KEY not in str(error)
    assert not imap
    assert not (await call(db, agent, "inbox", project="atlas")).is_error
    assert not (await call(db, agent, "create", project="atlas")).is_error
    assert route.call_count == 1 and len(imap) == 2
    assert KEY not in str(list(await db.scalars(select(AuditEvent.detail))))


@pytest.fixture
async def open_email(db, resource):
    resource.default_mode = "open"
    await db.commit()


def test_kw_email_against_running_broker(live_server, open_email, monkeypatch, capsys, imap):
    from keywright import cli

    monkeypatch.setenv("KW_URL", live_server)
    monkeypatch.setenv("KW_TOKEN", "gk_testtoken")
    with respx.mock as mock:
        route = mock.post(URL).respond(201)
        assert cli.main(["email", "create", "atlas", "-r", "Receive project reports", "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["address"] == ADDRESS
        assert cli.main(["email", "inbox", "atlas", "--limit", "2", "-r", "Check build mail"]) == 0
        assert json.loads(capsys.readouterr().out)["messages"] == []
        assert cli.main(["email", "list", "--resource", "Email", "-r", "Find project inboxes"]) == 0
        assert json.loads(capsys.readouterr().out)["mailboxes"][0]["address"] == ADDRESS
        assert cli.main(["email", "read", "atlas", "1:2", "-r", "Check missing message"]) == cli.EXIT_FAILED
        assert cli.main(["email", "inbox", "atlas", "--resource", "Missing"]) == cli.EXIT_UNKNOWN
        assert route.call_count == 1 and len(imap) == 3


@respx.mock
async def test_probe_checks_domain_without_listing_accounts_or_leaking_errors(resource):
    route = respx.get("https://api.mxroute.com/domains/example.test").respond(
        200, json={"success": True, "data": {"domain": "example.test", "mail_hosting": True}})
    ok, detail = await mcp_proxy.probe(resource.config)
    assert ok and route.calls.last.request.headers["X-API-Key"] == KEY and KEY not in detail
    route.respond(302, headers={"Location": "https://other.test/"}, text=KEY)
    ok, detail = await mcp_proxy.probe(resource.config)
    assert not ok and KEY not in detail and len(respx.calls) == 2


@pytest.mark.parametrize("status", [401, 409, 502])
@respx.mock
async def test_provider_error_does_not_claim_existing_mailbox(db, agent, open_email, imap, status):
    route = respx.post(URL).respond(status, text=KEY)
    out = await call(db, agent, "create", project="atlas")
    assert out.is_error and KEY not in str(out) and not imap
    row = await db.get(ProjectMailbox, ADDRESS)
    if status == 502:
        assert row and row.status == "unconfirmed"
    else:
        assert row is None
        assert (await call(db, agent, "inbox", project="atlas")).is_error and not imap
    assert route.call_count == 1


async def replace_reservation():
    # Retire and reuse the address while the original request is in flight.
    async with session() as other:
        old = await other.get(ProjectMailbox, ADDRESS)
        assert old is not None
        await other.delete(old)
        await other.flush()
        other.add(ProjectMailbox(address=ADDRESS, project=old.project, agent_id=old.agent_id,
                                 resource_id=old.resource_id, sealed_password="replacement",
                                 created_at=old.created_at + timedelta(seconds=1)))
        await other.commit()


@pytest.mark.parametrize("status", [409, 201])
@respx.mock
async def test_late_provider_response_preserves_replacement(db, agent, open_email, imap, status):
    async def respond(request):
        await replace_reservation()
        return httpx.Response(status)

    respx.post(URL).mock(side_effect=respond)
    result = await call(db, agent, "create", project="atlas")
    async with session() as other:
        current = await other.get(ProjectMailbox, ADDRESS)
        assert current and current.sealed_password == "replacement"
        assert current.status == "unconfirmed"
    assert result.is_error and not imap


@respx.mock
async def test_late_inbox_verification_does_not_mark_replacement_ready(db, agent, open_email, imap, monkeypatch):
    loop = asyncio.get_running_loop()

    def select_inbox(self, mailbox, readonly):
        # IMAP runs on a worker thread; commit the replacement on the database's event loop.
        asyncio.run_coroutine_threadsafe(replace_reservation(), loop).result(timeout=10)
        return "OK", [b"0"]

    monkeypatch.setattr(imaplib.IMAP4_SSL, "select", select_inbox)
    respx.post(URL).respond(201)
    result = await call(db, agent, "create", project="atlas")
    async with session() as other:
        current = await other.get(ProjectMailbox, ADDRESS)
        assert current and current.sealed_password == "replacement"
        assert current.status == "unconfirmed"
    assert result.is_error


@respx.mock
async def test_late_rejection_does_not_release_recovered_reservation(db, agent, open_email, imap):
    async def reject(request):
        async with session() as other:
            owner = await other.get(Agent, agent.id)
            await call(other, owner, "inbox", project="atlas")
        return httpx.Response(409)

    respx.post(URL).mock(side_effect=reject)
    result = await call(db, agent, "create", project="atlas")
    assert result.is_error and len(imap) == 1
    async with session() as other:
        current = await other.get(ProjectMailbox, ADDRESS)
        assert current and current.status == "ready"


@respx.mock
async def test_only_strict_project_arguments_allowed_before_approval(db, agent, resource, imap):
    for action, args in [("create", {"project": "admin@example.test"}), ("create", {"project": "../admin"}),
                         ("create", {"project": "atlas", "password": KEY}), ("list", {"agent_id": agent.id}),
                         ("inbox", {"project": "atlas", "limit": True}), ("inbox", {"project": "atlas", "limit": 26}),
                         ("read", {"project": "atlas", "message_id": "1:2:*"}), ("delete", {"project": "atlas"})]:
        result = await call(db, agent, action, **args)
        assert result.structured_content["error"] == "invalid_arguments" and KEY not in str(result)
    assert not respx.calls and not imap and not await db.scalar(select(AuditEvent))


@respx.mock
async def test_mailbox_creation_with_delayed_inbox(db, agent, open_email, imap, monkeypatch):
    route = respx.post(URL).respond(201)
    with monkeypatch.context() as patch:
        patch.setattr(imaplib.IMAP4_SSL, "select", lambda *args, **kwargs: ("NO", [KEY]))
        result = await call(db, agent, "create", project="atlas")
        assert not result.is_error and result.structured_content["ready"] is False and KEY not in str(result)
    assert not (await call(db, agent, "inbox", project="atlas")).is_error and route.call_count == 1


async def test_another_provider_uses_same_approval_and_imap_contract(db, agent, monkeypatch, imap, log_notifier):
    created = []

    async def provision(config, local, password):
        created.append((f"{local}@{config['email_domain']}", password))

    async def verify(config):
        return config["token_id"] == "fixture-account"

    monkeypatch.setitem(email_providers.PROVIDERS, "fixture", email_providers.Provider(
        "Fixture", "Account", "fixture-account", provision, verify))
    config = {}
    email_providers.configure(config, "fixture", "example.test", "mail.example.test", "fixture-account", KEY)
    assert (await mcp_proxy.probe(config))[0]
    db.add(Resource(kind="mcp", name="Email", config=config, default_mode="approval"))
    db.add(Resource(kind="mcp", name="Separate", config=config, default_mode="open"))
    for tool in ("email_list", "email_inbox", "email_read"):
        db.add(Policy(agent_id=agent.id, pattern=f"mcp/Email/tools/{tool}", effect="allow"))
    await db.commit()
    pending = await call(db, agent, "create", project="atlas")
    assert pending.is_error and not created
    await approvals.decide(db, pending.structured_content["request_id"], "once", via="ui")
    assert (await call(db, agent, "create", project="atlas")).structured_content["ready"]
    assert created == imap and created[0][0] == ADDRESS
    assert (await call(db, agent, "inbox", project="atlas")).structured_content["messages"] == []
    assert (await _proxy_call(db, agent, None, "Separate", "email_inbox", {"project": "atlas"})).is_error
    agent.disabled_at = now()
    await db.commit()
    assert (await call(db, agent, "inbox", project="atlas")).structured_content["error"] == "denied"
    assert len(imap) == 2


def test_multipart_reads_prefer_plain_text_and_bound_large_bodies():
    from email.message import EmailMessage

    from keywright_server import email_inbox

    message = EmailMessage()
    message.set_content("a" * (email_inbox.MAX_BODY + 1))
    message.add_alternative("<p>not rendered</p>", subtype="html")
    message.add_attachment(b"attachment", maintype="application", subtype="octet-stream", filename="note.bin")

    class Mail:
        def uid(self, command, uid, fields):
            assert fields == f"(BODY.PEEK[]<0.{email_inbox.MAX_MESSAGE + 1}>)"
            return "OK", [(b"1 (UID 42 BODY[]", message.as_bytes()), b")"]

    result = email_inbox._read(Mail(), "7", "7:42")
    assert result["body"] == "a" * email_inbox.MAX_BODY and result["truncated"]
    assert result["content_type"] == "text/plain"
