"""Approvals are paged and counted as decisions, not individual permission rows."""

from datetime import timedelta

from starlette.requests import Request

from keywright_server import access_view, approvals, policy
from keywright_server.models import AccessRequest, Grant, Policy, Resource, now
from keywright_server.web import admin


def request(path="/ui/approvals"):
    return Request({"type": "http", "method": "GET", "path": path, "headers": [],
                    "scheme": "http", "server": ("test", 80), "query_string": b""})


def test_active_summary_does_not_display_consumed_batch_operations_as_active():
    at = now()
    first, second = {"host": "a", "command": "ls"}, {"host": "b", "command": "df"}
    req = AccessRequest(id="request", patterns=["ssh/a/exec/ls", "ssh/b/exec/df"],
                        detail={"operations": [{"patterns": ["ssh/a/exec/ls"], "operation": first},
                                               {"patterns": ["ssh/b/exec/df"], "operation": second}]},
                        status="approved", decision_scope="once", created_at=at)
    remaining = Grant(id="remaining", pattern="ssh/b/exec/df", constraints=second,
                      scope="once", uses_remaining=1, created_at=at)
    summary = access_view.approval_summary(req, [remaining], [], at, active_only=True)
    assert summary["resources"] == ["b"]
    assert summary["operations"] == [(["ssh/b/exec/df"], second)]
    assert summary["operation_count"] == 1


async def test_active_count_and_cards_keep_multi_resource_decision_together(db, agent):
    db.add_all([Resource(kind="ssh", name=name, default_mode="approval", config={}) for name in ("a", "b")])
    await db.commit()
    req = await approvals.create(db, agent, None, ["ssh/a/exec/ls", "ssh/b/exec/df"], "Inspect both targets")
    await approvals.decide(db, req.id, "ttl15", via="ui")
    result = await admin.approvals_page(request(), tab="active")
    assert result.context["counts"]["active"] == 1
    html = result.body.decode()
    assert html.count(f'data-approval="{req.id}"') == 1
    assert "Revoke approval · 2 resources" in html
    assert 'aria-current="page">Active' in html
    assert "1 approval" in html
    assert (await admin._counts(db))["leases"] == 1


async def test_history_pages_requests_with_all_their_permission_rows(db, agent):
    at = now()
    rows = [AccessRequest(agent_id=agent.id, patterns=["ssh/a/exec/ls"], reason=f"Decision {n}",
                          status="approved", created_at=at - timedelta(minutes=n),
                          decision_scope="once") for n in range(201)]
    db.add_all(rows)
    await db.flush()
    oldest = rows[-1]
    db.add_all([Grant(agent_id=agent.id, request_id=oldest.id, pattern=f"ssh/a/exec/task{n}",
                      scope="once", uses_remaining=0) for n in range(501)])
    await db.commit()
    first = await admin.approvals_page(request(), tab="history")
    assert first.context["total"] == 201 and first.context["pages"] == 9
    assert len(first.context["history_rows"]) == 25
    last = await admin.approvals_page(request(), tab="history", page=9)
    assert [item["request"].id for item in last.context["history_rows"]] == [oldest.id]
    assert len(last.context["history_rows"][0]["grants"]) == 501
    assert last.context["history_rows"][0]["state"] == "Used"


async def test_history_filters_resource_outcome_agent_and_dates(db, agent):
    target = Resource(kind="ssh", name="a", default_mode="approval", config={})
    db.add(target)
    await db.flush()
    date = now().replace(hour=12, minute=0, second=0, microsecond=0)
    wanted = AccessRequest(agent_id=agent.id, patterns=["ssh/a/exec/ls"], reason="find this",
                           status="denied", created_at=date)
    db.add_all([wanted, AccessRequest(agent_id=agent.id, patterns=["ssh/aa/exec/ls"], reason="wrong resource",
                                     status="denied", created_at=date),
                AccessRequest(agent_id=agent.id, patterns=["ssh/a/exec/ls"], reason="wrong date",
                              status="denied", created_at=date - timedelta(days=2)),
                AccessRequest(agent_id=agent.id, patterns=["ssh/a/exec/ls"], reason="wrong outcome",
                              status="approved", created_at=date)])
    await db.commit()
    result = await admin.approvals_page(request(), tab="history", agent=agent.id, resource=target.id,
                                       outcome="denied", start=date.date().isoformat(), end=date.date().isoformat())
    assert [item["request"].id for item in result.context["history_rows"]] == [wanted.id]
    invalid = await admin.approvals_page(request(), tab="history", start="invalid")
    assert invalid.context["error"] and invalid.context["history_rows"] == []


async def test_bulk_revoke_changes_only_active_permissions(db, agent):
    active = Grant(agent_id=agent.id, pattern="ssh/a/exec/ls", scope="ttl", expires_at=now() + timedelta(minutes=1))
    expired = Grant(agent_id=agent.id, pattern="ssh/a/exec/ls", scope="ttl", expires_at=now() - timedelta(minutes=1))
    used = Grant(agent_id=agent.id, pattern="ssh/a/exec/ls", scope="once", uses_remaining=0)
    db.add_all([active, expired, used])
    await db.commit()
    result = await admin.grants_revoke_all(agent_id=agent.id, next="/ui/approvals?tab=active")
    for row in (active, expired, used):
        await db.refresh(row)
    assert active.revoked_at and not expired.revoked_at and not used.revoked_at
    assert "1 active approvals" in result.headers["set-cookie"]


async def test_request_revoke_preserves_consumed_and_expired_history(db, agent):
    req = AccessRequest(agent_id=agent.id, patterns=["ssh/a/exec/ls", "ssh/b/exec/df", "ssh/c/exec/id"],
                        status="approved", decision_scope="once")
    db.add(req)
    await db.flush()
    used = Grant(agent_id=agent.id, request_id=req.id, pattern="ssh/a/exec/ls", scope="once", uses_remaining=0)
    active = Grant(agent_id=agent.id, request_id=req.id, pattern="ssh/b/exec/df", scope="once", uses_remaining=1)
    expired = Grant(agent_id=agent.id, request_id=req.id, pattern="ssh/c/exec/id", scope="ttl",
                    expires_at=now() - timedelta(minutes=1))
    db.add_all([used, active, expired])
    await db.commit()
    assert await approvals.revoke_request_grants(db, req.id) == 1
    await db.refresh(used)
    await db.refresh(active)
    await db.refresh(expired)
    assert used.revoked_at is None and expired.revoked_at is None and active.revoked_at is not None
    assert await approvals.revoke_request_grants(db, req.id) == 0


async def test_live_read_model_reconciles_approval_consumption_and_expiry(db, agent):
    target = Resource(kind="ssh", name="a", default_mode="approval", config={})
    db.add(target)
    await db.commit()
    req = await approvals.create(db, agent, None, ["ssh/a/exec/ls"], "once")
    await approvals.decide(db, req.id, "once", via="ui")
    active = await admin._live_state(db)
    assert active["counts"]["leases"] == 1 and f'data-approval="{req.id}"' in active["active_html"]
    assert (await policy.evaluate(db, agent, None, req.patterns)).allowed
    spent = await admin._live_state(db)
    assert spent["counts"]["leases"] == 0 and "No active approvals." in spent["active_html"]
    pending = await approvals.create(db, agent, None, ["ssh/a/exec/df"], "expire")
    pending.expires_at = now() - timedelta(seconds=1)
    await db.commit()
    expired = await admin._live_state(db)
    assert expired["counts"]["pending"] == 0 and pending.id not in expired["html"]


async def test_revocation_feedback_reflects_remaining_standing_access(db, agent):
    db.add(Resource(kind="ssh", name="a", default_mode="approval", config={}))
    db.add(Policy(agent_id=agent.id, pattern="ssh/a/exec/ls", effect="allow"))
    await db.commit()
    req = await approvals.create(db, agent, None, ["ssh/a/exec/ls"], "inspect")
    await approvals.decide(db, req.id, "ttl15", via="ui")
    await approvals.revoke_request_grants(db, req.id)
    assert await admin._remaining_request_access(db, req) == "All requested permissions are still allowed."
    assert (await access_view.overview(db))["lease_count"] == 0


async def test_revoke_reports_independent_permissions_in_a_pattern_request(db, agent):
    patterns = ["ssh/a/exec/ls", "ssh/a/exec/df"]
    db.add(Resource(kind="ssh", name="a", default_mode="approval", config={}))
    await db.commit()
    req = await approvals.create(db, agent, None, patterns, "inspect", notify=False)
    await approvals.decide(db, req.id, "ttl15", via="ui")
    db.add(Policy(agent_id=agent.id, pattern=patterns[0], effect="allow"))
    await db.commit()

    result = await admin.request_revoke(req.id, next="/ui/approvals")
    flash = result.headers["set-cookie"]
    assert "Some requested permissions are still allowed." in flash
    assert "Revoked 2 active grants" in flash and "Running operations continue." in flash
    again = await admin.request_revoke(req.id, next="/ui/approvals")
    assert "No active grants to revoke." in again.headers["set-cookie"]


async def test_revocation_feedback_does_not_infer_access_to_an_entire_operation(db, agent):
    required = ["ssh/a/exec/ls", "ssh/a/user/reader"]
    operation = {"host": "a", "command": "ls", "user": "reader"}
    account = Policy(agent_id=agent.id, pattern=required[1], effect="allow")
    db.add_all([Resource(kind="ssh", name="a", default_mode="approval", config={}), account])
    await db.commit()
    before = await policy.evaluate(db, agent, None, required, operation=operation, consume=False)
    assert before.missing == [required[0]]
    req = await approvals.create(db, agent, None, before.missing, "inspect", operation, notify=False)
    await approvals.decide(db, req.id, "once", via="ui")
    # The command now has its own allow rule, but the previously allowed account is denied.
    account.effect = "deny"
    db.add(Policy(agent_id=agent.id, pattern=required[0], effect="allow"))
    await db.commit()
    await approvals.revoke_request_grants(db, req.id)
    after = await policy.evaluate(db, agent, None, required, operation=operation, consume=False)
    assert after.denied == [required[1]]
    assert await admin._remaining_request_access(db, req) == "All requested permissions are still allowed."


async def test_revocation_feedback_sees_partial_access_within_a_batch_item(db, agent):
    db.add(Resource(kind="ssh", name="a", default_mode="approval", config={}))
    await db.commit()
    patterns = ["ssh/a/exec/ls", "ssh/a/user/reader", "ssh/a/exec/df"]
    first = {"host": "a", "command": "ls", "user": "reader"}
    detail = {"operations": [
        {"patterns": patterns[:2], "operation": first},
        {"patterns": [patterns[2]], "operation": {"host": "a", "command": "df"}},
    ]}
    req = await approvals.create(db, agent, "session-a", patterns, "batch", detail, notify=False)
    await approvals.decide(db, req.id, "once", via="ui")
    other = Grant(agent_id=agent.id, pattern=patterns[0], constraints=first, scope="once", uses_remaining=1)
    db.add(other)
    await db.commit()
    assert await approvals.revoke_request_grants(db, req.id) == 3
    assert await admin._remaining_request_access(db, req) == "Some requested permissions are still allowed."
    await db.refresh(other)
    assert other.uses_remaining == 1


async def test_revocation_feedback_requires_fresh_access_for_flagged_operation(db, agent):
    pattern = "ssh/a/exec/example"
    operation = {"host": "a", "command": "example --reset"}
    detail = {**operation, "hazards": [{"severity": "high", "reason": "destructive test operation"}]}
    db.add(Resource(kind="ssh", name="a", default_mode="approval", config={}))
    db.add(Policy(agent_id=agent.id, pattern=pattern, effect="allow"))
    await db.commit()
    req = await approvals.create(db, agent, None, [pattern], "reset", detail, notify=False)
    await approvals.decide(db, req.id, "once", via="ui")
    await approvals.revoke_request_grants(db, req.id)
    feedback = await admin._remaining_request_access(db, req)
    assert feedback == "None of the requested permissions are currently allowed."

    other = Grant(agent_id=agent.id, pattern=pattern, constraints=operation, scope="once", uses_remaining=1)
    db.add(other)
    await db.commit()
    assert await admin._remaining_request_access(db, req) == "All requested permissions are still allowed."
    await db.refresh(other)
    assert other.uses_remaining == 1


async def test_revocation_feedback_keeps_hazards_local_to_each_batch_operation(db, agent):
    target = Resource(kind="ssh", name="a", default_mode="approval", config={})
    db.add(target)
    await db.commit()
    patterns = ["ssh/a/exec/example"]
    detail = {"operations": [
        {"patterns": [patterns[0]], "operation": {"host": "a", "command": "example --reset",
                                                 "hazards": [{"severity": "high", "reason": "reset"}]}},
        {"patterns": [patterns[0]], "operation": {"host": "a", "command": "example --list"}},
    ]}
    req = await approvals.create(db, agent, None, patterns, "batch", detail, notify=False)
    await approvals.decide(db, req.id, "once", via="ui")
    target.default_mode = "open"
    await db.commit()
    await approvals.revoke_request_grants(db, req.id)
    assert await admin._remaining_request_access(db, req) == "Some requested permissions are still allowed."


async def test_old_list_urls_render_canonical_views(db, agent):
    assert (await admin.requests_list(request("/ui/requests"))).context["tab"] == "history"
    assert (await admin.grants_list(request("/ui/grants"))).context["tab"] == "active"
    assert (await admin.grants_list(request("/ui/grants"), show="all")).context["tab"] == "history"
