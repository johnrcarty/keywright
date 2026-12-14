"""Connection-level confirmation applies to new positive decisions, not policy matches."""
import pytest
from sqlalchemy import select, text

from keywright_server import approvals, mcp_server, policy, semantic
from keywright_server.db import init_db
from keywright_server.models import Grant, Policy, Resource


async def test_guard_upgrade_is_idempotent_and_off_by_default(db):
    resource = Resource(name="catalog", kind="mcp")
    db.add(resource)
    await db.commit()
    assert getattr(resource, "require_passkey", None) is False
    await db.execute(text("ALTER TABLE resources DROP COLUMN require_passkey"))
    await db.commit()
    await init_db()
    await init_db()
    await db.refresh(resource)
    assert resource.require_passkey is False


@pytest.mark.parametrize("via", ["link", "ui", "jev", "homeassistant", "passkey:dev_claimed"])
async def test_guard_checks_live_resources_before_issuing_access(db, agent, via):
    source = Resource(name="source", kind="ssh")
    catalog = Resource(name="catalog", kind="mcp")
    db.add_all([source, catalog])
    await db.commit()
    paths = ["ssh/source/exec/uptime", "mcp/catalog/tools/list"]
    req = await approvals.create(db, agent, "sid", paths, "Check catalog", notify=False)
    catalog.require_passkey = True
    await db.commit()
    with pytest.raises(ValueError, match="passkey"):
        await approvals.decide(db, req.id, "once", via=via)
    if via == "ui":
        with pytest.raises(ValueError, match="passkey"):
            await approvals.decide(db, req.id, "always", via=via)
    await db.refresh(req)
    assert req.status == "pending"
    assert not await db.scalar(select(Grant)) and not await db.scalar(select(Policy))
    assert (await approvals.decide(db, req.id, "deny", via="ui")).status == "denied"


async def test_guard_does_not_invalidate_existing_access(db, agent):
    resource = Resource(name="catalog", kind="mcp")
    path = "mcp/catalog/tools/list"
    db.add_all([resource, Policy(pattern="mcp/catalog/tools/read", effect="allow")])
    await db.commit()
    req = await approvals.create(db, agent, "sid", [path], "Read catalog", notify=False)
    await approvals.decide(db, req.id, "once", via="ui")
    resource.require_passkey = True
    await db.commit()
    assert (await policy.evaluate(db, agent, "sid", [path, "mcp/catalog/tools/read"])).allowed
    assert not (await policy.evaluate(db, agent, "sid", [path])).allowed


async def test_guard_overrides_auto_approval_and_notifies_for_human_review(db, agent, log_notifier, monkeypatch):
    source = Resource(name="source", kind="ssh")
    dest = Resource(name="dest", kind="ssh", require_passkey=True)
    db.add_all([source, dest])
    await db.commit()
    _, detail = mcp_server._capture_operation(source, "uptime", "root", dest, "/report", "root", False)
    sent = []

    async def capture(req, agent, links, buttons):
        sent.append((set(links), buttons))

    monkeypatch.setattr(log_notifier.active, "send", capture)
    monkeypatch.setattr(semantic, "auto_approves", lambda _: True)
    req, _ = await mcp_server._request_or_reuse(db, agent, "sid", ["ssh/source/exec/uptime"], "report", detail)
    assert req.status == "pending" and sent == [({"review", "deny"}, ["deny"])]
    await log_notifier.on_decision_token(approvals.notification_action(req.id, "once"))
    await db.refresh(req)
    assert req.status == "pending" and not await db.scalar(select(Grant))


async def test_explicit_request_for_open_guarded_gateway_needs_a_lease(db, agent):
    gateway = Resource(name="gateway", kind="llm", default_mode="open", config={"models": ["demo"]})
    db.add(gateway)
    await db.commit()
    args = {"patterns": ["llm/gateway/model/demo"], "reason": "write", "wait_seconds": 0}
    assert (await mcp_server._access_request(db, agent, "sid", args)).structured_content["status"] == "approved"
    gateway.require_passkey = True
    await db.commit()
    result = (await mcp_server._access_request(db, agent, "sid", args)).structured_content
    assert result["status"] == "pending"
    with pytest.raises(approvals.PasskeyRequired):
        await approvals.decide(db, result["request_id"], "ttl15", via="ui")
