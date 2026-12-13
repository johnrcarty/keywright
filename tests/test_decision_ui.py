"""Decision forms offer executable choices and report the stored result after stale submissions."""

import asyncio
from datetime import timedelta
from html.parser import HTMLParser

import httpx
import pytest
from sqlalchemy import select

from keywright_server import approvals
from keywright_server.models import Grant, Resource, now


class DecisionForms(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.forms = []
        self.form = None
        self.select = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.form = {"class": attrs.get("class"), "scopes": set(), "next": None}
            self.forms.append(self.form)
        elif self.form is not None:
            if tag == "select":
                self.select = attrs.get("name")
            elif (tag == "option" and self.select == "allow_scope") or (
                tag == "button" and attrs.get("name") == "scope" and attrs.get("value") != "allow"
            ):
                self.form["scopes"].add(attrs["value"])
            elif tag == "input" and attrs.get("name") == "next":
                self.form["next"] = attrs["value"]

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None
        elif tag == "select":
            self.select = None


@pytest.fixture
async def target(db):
    target = Resource(kind="ssh", name="test-vm", default_mode="approval",
                      config={"host": "vm.example.test", "user": "runner"})
    db.add(target)
    await db.commit()
    return target


@pytest.mark.parametrize("kind,session,expected", [
    ("ssh", "task-a", {"once", "session", "ttl15", "ttl30", "ttl", "always", "deny", "deny_always"}),
    ("ssh", None, {"once", "ttl15", "ttl30", "ttl", "always", "deny", "deny_always"}),
    ("llm", None, {"ttl15", "ttl30", "ttl", "deny", "deny_always"}),
    ("llm", "task-a", {"session", "ttl15", "ttl30", "ttl", "deny", "deny_always"}),
    ("mixed", None, {"ttl15", "ttl30", "ttl", "deny", "deny_always"}),
    ("hazard", "task-a", {"once", "deny", "deny_always"}),
    ("shopping", "task-a", {"shopping20", "deny"}),
    ("shopping", None, {"deny"}),
    ("checkout", "task-a", {"once", "deny"}),
])
async def test_ui_choices_follow_request_capabilities(db, agent, target, kind, session, expected):
    from keywright_server.web.admin import templates

    patterns = ["ssh/test-vm/exec/ls"]
    detail = {"host": target.name, "resource_id": target.id, "command": "ls /tmp"}
    if kind in ("llm", "mixed"):
        patterns = (["ssh/test-vm/exec/ls"] if kind == "mixed" else []) + ["llm/test-models/model/test-model"]
        detail = {}
    elif kind == "hazard":
        detail["hazards"] = [{"severity": "high", "reason": "destructive test operation"}]
    elif kind == "shopping":
        detail["shopping_session"] = True
    elif kind == "checkout":
        detail["checkout"] = {"cart_uuid": "synthetic-cart"}
    req = await approvals.create(db, agent, session, patterns, "test decisions", detail, notify=False)
    form = templates.get_template("_decide.html").render(req=req)
    assert DecisionForms(form).forms[0]["scopes"] == expected
    if kind in ("llm", "mixed", "hazard"):
        tile = templates.get_template("_request_card.html").render(req=req)
        for rendered in DecisionForms(tile).forms:
            assert rendered["scopes"] <= expected
    if kind == "mixed":
        for invalid in ("once", "always"):
            with pytest.raises(ValueError, match="timed lease"):
                await approvals.decide(db, req.id, invalid, via="ui")


async def test_batch_requires_review_of_every_operation_before_approval(db, agent, target):
    from keywright_server.web.admin import templates

    detail = {"operations": [
        {"patterns": ["ssh/test-vm/exec/ls"],
         "operation": {"host": target.name, "command": "ls /tmp/first-operation"}},
        {"patterns": ["ssh/second-vm/exec/df"],
         "operation": {"host": "second-vm", "command": "df /srv/second-operation"}},
    ]}
    req = await approvals.create(db, agent, "task-a", ["ssh/test-vm/exec/ls", "ssh/second-vm/exec/df"],
                                 "review both", detail, notify=False)
    tile = templates.get_template("_request_card.html").render(req=req, next="/ui/approvals")
    forms = DecisionForms(tile).forms
    assert next(f for f in forms if f["class"] == "tile-quick")["scopes"] == {"deny"}
    assert all(f["next"] == "/ui/approvals" for f in forms)
    assert "Review 2 operations" in tile
    body = tile.split('<div class="tile-body">', 1)[1].split('<form method="post"', 1)[0]
    assert "ls /tmp/first-operation" in body and "df /srv/second-operation" in body
    assert "Approve 2 operations" in tile


async def test_compact_duration_form_preserves_exact_scope(db, agent, target):
    from keywright_server.web import auth
    from keywright_server.web.app import create_app

    req = await approvals.create(db, agent, "task-a", ["ssh/test-vm/exec/ls"], "inspect",
                                 {"host": target.name, "command": "ls /tmp"}, notify=False)
    app = create_app()
    app.dependency_overrides[auth.require_admin] = lambda: True
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                 headers={"Origin": "http://testserver"}) as http:
        response = await http.post(f"/ui/requests/{req.id}/decide",
                                   data={"scope": "allow", "allow_scope": "ttl30", "extent": "exact",
                                         "next": "/ui/approvals"})
    assert response.status_code == 303 and response.headers["location"] == "/ui/approvals"
    await db.refresh(req)
    assert req.decision_options == {"extent": "exact", "ttl_s": 1800}
    grant = (await db.execute(select(Grant).where(Grant.request_id == req.id))).scalar_one()
    assert grant.constraints["command"] == "ls /tmp"


@pytest.fixture
async def file_write(db, agent, target):
    from keywright_server.mcp_server import _put_operation

    patterns, detail, _ = _put_operation(target, "/tmp/example.txt", "example", "runner")
    return await approvals.create(db, agent, None, patterns, "write file", detail, notify=False)


async def test_file_write_scope_is_not_a_duration(file_write):
    from keywright_server.web.admin import templates

    form = templates.get_template("_decide.html").render(req=file_write)
    assert '<option value="path15"' not in form
    assert '<option value="exact">Exact file contents' in form
    assert '<option value="patterns">Any contents at this path' in form
    assert "ttl15" in DecisionForms(form).forms[0]["scopes"]


async def test_conflicting_path15_submission_cannot_broaden_exact_write(db, file_write):
    from keywright_server.web import auth
    from keywright_server.web.app import create_app

    app = create_app()
    app.dependency_overrides[auth.require_admin] = lambda: True
    url = f"/ui/requests/{file_write.id}/decide"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                 headers={"Origin": "http://testserver"}) as http:
        response = await http.post(url, data={"scope": "allow", "allow_scope": "path15", "extent": "exact"})
        await db.refresh(file_write)
        assert file_write.status == "pending"
        assert "exact file contents" in response.headers["set-cookie"]
        assert await db.scalar(select(Grant).where(Grant.request_id == file_write.id)) is None
        await http.post(url, data={"scope": "allow", "allow_scope": "ttl15", "extent": "exact"})
    grant = await db.scalar(select(Grant).where(Grant.request_id == file_write.id))
    assert grant.constraints["sha256"] == file_write.detail["sha256"]


async def test_signed_path15_confirms_any_contents_at_this_path(db, file_write):
    from keywright_server.web.app import create_app

    link = "/d/" + approvals.decision_token(file_write.id, "path15")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()), base_url="http://testserver",
                                 headers={"Origin": "http://testserver"}) as http:
        page = (await http.get(link)).text
        assert "any contents at this path" in page and "15 minutes" in page
        assert "covers the exact operation" not in page
        assert "Recorded: approved" in (await http.post(link)).text
    await db.refresh(file_write)
    assert file_write.decision_options == {"extent": "patterns", "ttl_s": 900}
    grant = await db.scalar(select(Grant).where(Grant.request_id == file_write.id))
    assert "sha256" not in grant.constraints and grant.pattern == "ssh/test-vm/put/tmp/example.txt"


async def test_signed_links_report_actual_decision_after_duplicate_or_conflict(db, agent, target):
    from keywright_server.web.app import create_app

    req = await approvals.create(db, agent, None, ["ssh/test-vm/exec/ls"], "inspect", notify=False)
    allow_link = "/d/" + approvals.decision_token(req.id, "ttl15")
    deny_link = "/d/" + approvals.decision_token(req.id, "deny")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()), base_url="http://testserver",
                                 headers={"Origin": "http://testserver"}) as http:
        # Both links have been opened while pending, as in competing browser tabs.
        assert "Confirm:" in (await http.get(allow_link)).text
        assert "Confirm:" in (await http.get(deny_link)).text
        assert "Recorded: approved" in (await http.post(allow_link)).text
        conflict = await http.post(deny_link)
        duplicate = await http.post(allow_link)
    for response in (conflict, duplicate):
        assert "Already approved" in response.text and "15 minutes" in response.text
        assert "This choice was not applied" in response.text
        assert "Recorded: Deny" not in response.text
    assert len((await db.execute(select(Grant).where(Grant.request_id == req.id))).scalars().all()) == 1


@pytest.mark.parametrize("via", ["link", "ui"])
async def test_only_winning_submission_claims_success_at_the_same_instant(db, agent, target, monkeypatch, via):
    from keywright_server.web import admin, auth
    from keywright_server.web.app import create_app

    req = await approvals.create(db, agent, None, ["ssh/test-vm/exec/ls"], "inspect", notify=False)
    # Identical decisions, including their timestamps, cannot identify the winning submission.
    instant = now()
    monkeypatch.setattr(admin, "now", lambda: instant)
    monkeypatch.setattr(approvals, "now", lambda: instant)
    app = create_app()
    app.dependency_overrides[auth.require_admin] = lambda: True
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                 headers={"Origin": "http://testserver"}) as http:
        if via == "link":
            link = "/d/" + approvals.decision_token(req.id, "once")
            responses = await asyncio.gather(http.post(link), http.post(link))
            assert sum("Recorded: approved" in r.text for r in responses) == 1
            assert sum("Already approved" in r.text and "This choice was not applied" in r.text
                       for r in responses) == 1
        else:
            url = f"/ui/requests/{req.id}/decide"
            responses = await asyncio.gather(*(http.post(url, data={"scope": "once"}) for _ in range(2)))
            messages = [r.headers["set-cookie"] for r in responses]
            assert sum(": approved (Allow once)" in m for m in messages) == 1
            assert sum("this choice was not applied" in m for m in messages) == 1
    assert len((await db.scalars(select(Grant).where(Grant.request_id == req.id))).all()) == 1


async def test_signed_allow_link_cannot_claim_success_after_denial_or_expiry(db, agent, target):
    from keywright_server.web.app import create_app

    denied = await approvals.create(db, agent, None, ["ssh/test-vm/exec/ls"], "inspect", notify=False)
    stale = await approvals.create(db, agent, None, ["ssh/test-vm/exec/df"], "inspect", notify=False)
    await approvals.decide(db, denied.id, "deny", via="ui")
    stale_link = "/d/" + approvals.decision_token(stale.id, "once")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()), base_url="http://testserver",
                                 headers={"Origin": "http://testserver"}) as http:
        assert "Confirm:" in (await http.get(stale_link)).text
        stale.expires_at = now() - timedelta(seconds=1)
        await db.commit()
        denied_response = await http.post("/d/" + approvals.decision_token(denied.id, "once"))
        expired_page = await http.get(stale_link)
        expired_response = await http.post(stale_link)
    assert "Already denied" in denied_response.text and "Recorded: Allow once" not in denied_response.text
    for response in (expired_page, expired_response):
        assert "Expired — nothing approved" in response.text
        assert 'class="pill pending"' not in response.text
        assert "Confirm:" not in response.text and 'name="scope"' not in response.text
    await db.refresh(stale)
    assert stale.status == "expired"
    assert not (await db.execute(select(Grant).where(Grant.request_id.in_([denied.id, stale.id])))).scalars().all()


async def test_signed_link_does_not_offer_an_invalid_choice(db, agent):
    from keywright_server.web.app import create_app

    req = await approvals.create(db, agent, None, ["llm/test-models/model/test-model"], "model", notify=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()), base_url="http://testserver") as http:
        response = await http.get("/d/" + approvals.decision_token(req.id, "once"))
    assert "This choice is unavailable" in response.text and "Confirm:" not in response.text
