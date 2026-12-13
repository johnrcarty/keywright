"""Task submission is available to enabled agents without expanding content access."""
import json

import httpx
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from pydantic import ValidationError
from sqlalchemy import func, select

from keywright_server import db as dbm
from keywright_server import repositories, task_notifications, tasks, tasks_mcp
from keywright_server.models import (
    AccessRequest,
    Agent,
    AuditEvent,
    BoardAgentAccess,
    Grant,
    Task,
    TaskActivity,
    TaskNotification,
    now,
)


@pytest.fixture
async def project(db):
    return await tasks.create_project(db, tasks.ProjectCreate(
        key="release", name="Release planning", description="Private project description"))


def destination(kind, project):
    return {} if kind == "general" else {kind + "_id": project[kind + "_id"]}


@pytest.mark.parametrize("field", ["board_id", "project_id"])
@pytest.mark.parametrize("value", ["", " \t\n"])
def test_task_create_rejects_explicitly_blank_destinations(field, value):
    with pytest.raises(ValidationError, match=field):
        tasks.TaskCreate(title="Invalid destination", **{field: value})


async def test_ui_task_creation_distinguishes_blank_board_from_general(db, live_server):
    async with httpx.AsyncClient(base_url=live_server, headers={"Origin": live_server}) as client:
        await client.post("/ui/login", data={"password": "adminpass123"})
        page = await client.get("/ui/work")
        form = page.text.split('action="/ui/work/tasks"', 1)[1].split("</form>", 1)[0]
        assert '<select name="board_id"><option value="brd_kw" selected>Keywright / General</option>' in form

        response = await client.post("/ui/work/tasks", data={"title": "Invalid", "board_id": ""})
        assert response.status_code == 422 and response.json()["error"] == "invalid_arguments"
        for destination in ({}, {"board_id": "brd_kw"}):
            response = await client.post("/ui/work/tasks", data={"title": "General", **destination})
            assert response.status_code == 303
    assert list(await db.scalars(select(Task.board_id))) == ["brd_kw", "brd_kw"]


@pytest.mark.parametrize("kind", ["general", "board", "project"])
async def test_enabled_agent_creates_durable_work_without_grants_or_approval(db, agent, project, kind):
    agent_id = agent.id
    created = await tasks.create_task(db, tasks.TaskCreate(
        title="Review the release", description="Proposed acceptance checks", assignee="owner",
        status="ready", **destination(kind, project)), agent)
    expected_board = "brd_kw" if kind == "general" else project["board_id"]
    assert created["board_id"] == expected_board
    assert created["creator"] == "agent:" + agent_id
    assert "position" not in created

    # Reopen storage: the task, creator, activity, audit and outbox survive the call.
    async with dbm.session() as check:
        task = await check.get(Task, created["id"])
        assert task.creator == "agent:" + agent_id and task.description == "Proposed acceptance checks"
        activity = await check.scalar(select(TaskActivity).where(TaskActivity.task_id == task.id))
        assert activity.actor == task.creator and activity.kind == "created"
        notice = await check.scalar(select(TaskNotification).where(TaskNotification.task_id == task.id))
        assert notice.recipient == "owner" and notice.activity_id == activity.id
        event = await check.scalar(select(AuditEvent).where(AuditEvent.tool == "work.task.created"))
        assert event.agent_id == agent_id and event.detail["board_id"] == expected_board
        for model in (BoardAgentAccess, Grant, AccessRequest):
            assert await check.scalar(select(func.count()).select_from(model)) == 0
        needs_you = await tasks.list_tasks(check, tasks.TaskFilter(needs_you=True))
        assert [row["id"] for row in needs_you["tasks"]] == [task.id]
        assert (await tasks.list_tasks(check, tasks.TaskFilter(), agent))["tasks"] == []


async def test_creation_position_requires_read_access_to_the_destination(db, agent, project):
    board_id = project["board_id"]
    owner = await tasks.create_task(db, tasks.TaskCreate(title="Existing work", board_id=board_id))
    await tasks.set_access(db, board_id, agent.id, {"read": True})
    reader = await tasks.create_task(db, tasks.TaskCreate(title="Reader submission", board_id=board_id), agent)
    assert reader["position"] > owner["position"]

    await tasks.set_access(db, board_id, agent.id, {})
    await tasks.set_access(db, "brd_kw", agent.id, {"read": True})
    created = await tasks.create_task(db, tasks.TaskCreate(title="After revocation", board_id=board_id), agent)
    assert "position" not in created
    assert (await tasks.get_task(db, created["id"]))["position"] > reader["position"]


async def test_creation_never_grants_read_edit_comment_or_repository_context(db, agent, project):
    repository = await repositories.save_repository(db, repositories.RepositorySave(
        name="Private repository", project_id=project["project_id"], description="Private content"))
    await tasks.create_task(db, tasks.TaskCreate(title="Existing private work", board_id=project["board_id"]))
    created = await tasks.create_task(db, tasks.TaskCreate(title="New submission", board_id=project["board_id"]), agent)
    agent_id = agent.id
    operations = [
        ("work_get_task", {"task_id": created["id"]}),
        ("work_update_task", {"task_id": created["id"], "expected_version": 1, "notes": "Forbidden"}),
        ("work_comment_task", {"task_id": created["id"], "body": "Forbidden", "idempotency_key": "one"}),
        ("work_get_repository", {"repository_id": repository["id"]}),
        ("work_list_locations", {"repository_id": repository["id"]}),
        ("work_get_location_context", {"repository_id": repository["id"], "environment": "dev"}),
    ]
    for name, arguments in operations:
        async with dbm.session() as check:
            identity = await check.get(Agent, agent_id)
            with pytest.raises(tasks.TaskError) as error:
                await tasks_mcp.execute(check, identity, name, arguments)
            assert error.value.code == "forbidden", name
    async with dbm.session() as check:
        assert (await tasks.list_boards(check, agent))["boards"] == []
        assert (await tasks.list_tasks(check, tasks.TaskFilter(), agent))["total"] == 0
        assert (await repositories.list_repositories(check, repositories.RepositoryFilter(), agent))["repositories"] == []
        assert (await check.get(Task, created["id"])).version == 1


async def test_destination_discovery_exposes_only_active_target_identifiers(db, agent, project):
    archived = await tasks.create_project(db, tasks.ProjectCreate(key="archived", name="Archived project"))
    await tasks.archive_project(db, archived["project_id"], 1, True)
    await tasks.create_task(db, tasks.TaskCreate(title="Hidden task title", project_id=project["project_id"]))
    first = await tasks.list_task_destinations(db, agent, limit=1)
    second = await tasks_mcp.execute(db, agent, "work_list_task_destinations", {"offset": first["next_offset"], "limit": 1})
    targets = first["destinations"] + second["destinations"]
    assert {row["board_id"] for row in targets} == {"brd_kw", project["board_id"]}
    assert all(set(row) == {"board_id", "project_id", "name", "active"} and row["active"] for row in targets)
    assert second["next_offset"] is None
    assert "Private project description" not in json.dumps(targets)
    assert "Hidden task title" not in json.dumps(targets)


@pytest.mark.parametrize("kind", ["missing_board", "missing_project", "mismatch", "archived", "execution", "self_assignment"])
async def test_creation_keeps_validation_and_destination_restrictions(db, agent, project, kind):
    arguments = {"title": "Invalid submission"}
    if kind == "archived":
        await tasks.archive_project(db, project["project_id"], 1, True)
        arguments["project_id"] = project["project_id"]
    elif kind == "mismatch":
        arguments.update(project_id=project["project_id"], board_id="brd_kw")
    elif kind == "execution":
        arguments["status"] = "in_progress"
    elif kind == "self_assignment":
        arguments["assignee"] = "agent:" + agent.id
    else:
        arguments[kind.removeprefix("missing_") + "_id"] = "missing"
    with pytest.raises(tasks.TaskError) as error:
        await tasks.create_task(db, tasks.TaskCreate(**arguments), agent)
    assert error.value.code in {"not_found", "invalid_arguments", "invalid_transition", "invalid_assignee"}
    if kind == "archived":
        assert "active project or General" in str(error.value)
    await db.rollback()
    assert await db.scalar(select(func.count()).select_from(Task)) == 0
    assert await db.scalar(select(func.count()).select_from(TaskNotification)) == 0


async def test_disabled_identity_is_rechecked_before_submission_or_discovery(db, agent):
    agent_id = agent.id
    async with dbm.session() as other:
        current = await other.get(Agent, agent_id)
        current.disabled_at = now()
        await other.commit()
    # The caller retained an identity object from before it was disabled.
    for name, arguments in (("work_create_task", {"title": "Rejected"}), ("work_list_task_destinations", {})):
        async with dbm.session() as check:
            with pytest.raises(tasks.TaskError) as error:
                await tasks_mcp.execute(check, agent, name, arguments)
            assert error.value.code == "forbidden"
    assert await db.scalar(select(func.count()).select_from(Task)) == 0


async def test_agent_owner_assignment_uses_existing_notification_delivery(db, agent, log_notifier, monkeypatch):
    deliveries = []
    async def send(*args):
        deliveries.append(args)
    monkeypatch.setattr(log_notifier.active, "send_task", send)
    created = await tasks.create_task(db, tasks.TaskCreate(title="Private human action", assignee="owner"), agent)
    await task_notifications.deliver_pending()
    await task_notifications.deliver_pending()
    assert len(deliveries) == 1 and created["id"] in deliveries[0][1]
    assert created["title"] not in str(deliveries)


@pytest.mark.parametrize("kind", ["general", "board", "project"])
async def test_mcp_discovers_and_creates_without_board_permissions(db, live_server, project, kind):
    transport = streamable_http_client(live_server + "/mcp", http_client=create_mcp_http_client(
        headers={"Authorization": "Bearer gk_testtoken"}))
    async with Client(transport) as client:
        names = {tool.name for tool in (await client.list_tools()).tools}
        assert tasks_mcp.CREATION_TOOLS <= names
        assert "work_get_task" not in names
        result = await client.call_tool("work_create_task", {
            "title": "MCP submission", "assignee": "owner", **destination(kind, project)})
        assert not result.is_error, result
        created = result.structured_content
        assert created["board_id"] == ("brd_kw" if kind == "general" else project["board_id"])
        assert created["creator"].startswith("agent:")
        denied = await client.call_tool("work_get_task", {"task_id": created["id"]})
        assert denied.is_error and denied.structured_content["error"] == "forbidden"


@pytest.mark.parametrize("kind", ["general", "board", "project"])
async def test_http_agent_creation_uses_same_policy_without_opening_other_routes(db, agent, live_server, project, kind):
    async with httpx.AsyncClient(base_url=live_server, headers={"Authorization": "Bearer gk_testtoken"}) as client:
        response = await client.post("/api/work/tasks", json={
            "title": "API submission", "assignee": "owner", **destination(kind, project)})
        assert response.status_code == 200, response.text
        created = response.json()
        assert created["creator"] == "agent:" + agent.id
        assert created["board_id"] == ("brd_kw" if kind == "general" else project["board_id"])
        assert response.headers["cache-control"] == "no-store"
        for url in ("/api/work/tasks", "/api/work/tasks/" + created["id"], "/ui/work"):
            assert (await client.get(url)).status_code in (303, 401, 403)
        denied = await client.patch("/api/work/tasks/" + created["id"],
                                    headers={"Origin": live_server}, json={"expected_version": 1, "title": "No"})
        assert denied.status_code in (303, 401, 403)
    needs = await tasks.list_tasks(db, tasks.TaskFilter(needs_you=True))
    assert [row["id"] for row in needs["tasks"]] == [created["id"]]


async def test_http_creation_rejects_invalid_disabled_and_spoofed_identity_and_keeps_cookie_csrf(db, agent, live_server):
    async with httpx.AsyncClient(base_url=live_server) as client:
        assert (await client.post("/api/work/tasks", json={"title": "Unauthenticated"})).status_code in (303, 401, 403)
        assert (await client.post("/api/work/tasks", headers={"Authorization": "Bearer wrong"},
                                  json={"title": "Wrong token"})).status_code == 401
        await client.post("/ui/login", headers={"Origin": live_server}, data={"password": "adminpass123"})
        for headers in ({}, {"Origin": "https://foreign.example"}):
            assert (await client.post("/api/work/tasks", headers=headers, json={"title": "Missing CSRF"})).status_code == 403
        # An invalid token cannot inherit owner privileges from a valid admin cookie.
        assert (await client.post("/api/work/tasks", headers={"Authorization": "Bearer wrong", "Origin": live_server},
                                  json={"title": "No fallback"})).status_code == 401
        spoof = await client.post("/api/work/tasks", headers={"Authorization": "Bearer gk_testtoken"},
                                  json={"title": "Spoofed", "creator": "owner"})
        assert spoof.status_code == 422
        owner = await client.post("/api/work/tasks", headers={"Origin": live_server}, json={"title": "Owner task"})
        assert owner.status_code == 200 and owner.json()["creator"] == "owner"
        agent.disabled_at = now()
        await db.commit()
        disabled = await client.post("/api/work/tasks", headers={"Authorization": "Bearer gk_testtoken", "Origin": live_server},
                                     json={"title": "Disabled"})
        assert disabled.status_code == 401
    assert await db.scalar(select(func.count()).select_from(Task)) == 1


async def test_http_creation_rejects_archived_destination_without_fallback(db, live_server, project):
    await tasks.archive_project(db, project["project_id"], 1, True)
    async with httpx.AsyncClient(base_url=live_server, headers={"Authorization": "Bearer gk_testtoken"}) as client:
        response = await client.post("/api/work/tasks", json={"title": "Archived", "project_id": project["project_id"]})
        assert response.status_code == 422 and response.json()["error"] == "invalid_transition"
    assert await db.scalar(select(func.count()).select_from(Task)) == 0
