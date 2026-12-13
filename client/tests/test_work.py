"""CLI work calls use the native authenticated MCP path and retain typed failures."""
import json

import pytest
from keywright_server import tasks

from keywright import cli


@pytest.fixture
async def work_access(db, agent):
    await tasks.set_access(db, "brd_kw", agent.id, {"read": True, "write": True})


def test_work_cli_round_trip(live_server, work_access, monkeypatch, capsys):
    monkeypatch.setenv("KW_URL", live_server)
    monkeypatch.setenv("KW_TOKEN", "gk_testtoken")
    monkeypatch.setenv("KW_SESSION", "work-test")
    assert cli.main(["work", "create", "--data", '{"title":"CLI work","assignee":"owner"}', "--json"]) == 0
    task = json.loads(capsys.readouterr().out)
    assert task["board_id"] == "brd_kw" and task["creator"].startswith("agent:")
    assert cli.main(["work", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["total"] == 1
    assert cli.main(["work", "update", task["id"], "--data", '{"expected_version":1,"notes":"Plan"}', "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == 2
    assert cli.main(["work", "update", task["id"], "--data", '{"expected_version":1,"notes":"Stale"}', "--json"]) == 7
    assert json.loads(capsys.readouterr().out)["error"] == "stale_version"
    for _ in range(2):
        assert cli.main(["work", "comment", task["id"], "--data", '{"body":"One comment","idempotency_key":"same"}', "--json"]) == 0
        capsys.readouterr()
    assert cli.main(["work", "get", task["id"], "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["comments"]) == 1


def test_work_cli_creates_without_board_grant_but_content_stays_private(live_server, monkeypatch, capsys):
    monkeypatch.setenv("KW_URL", live_server)
    monkeypatch.setenv("KW_TOKEN", "gk_testtoken")
    assert cli.main(["work", "destinations", "--json"]) == 0
    destinations = json.loads(capsys.readouterr().out)["destinations"]
    assert destinations == [{"board_id": "brd_kw", "name": "Keywright", "project_id": None, "active": True}]
    assert cli.main(["work", "create", "--data", '{"title":"Submitted","assignee":"owner"}', "--json"]) == 0
    created = json.loads(capsys.readouterr().out)
    assert created["board_id"] == "brd_kw" and created["assignee"] == "owner"
    assert created["creator"].startswith("agent:")
    assert cli.main(["work", "get", created["id"], "--json"]) == 4
    assert json.loads(capsys.readouterr().out)["error"] == "forbidden"
    assert cli.main(["work", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["tasks"] == []


@pytest.fixture
async def submission_projects(db):
    active = await tasks.create_project(db, tasks.ProjectCreate(key="release", name="Release"))
    archived = await tasks.create_project(db, tasks.ProjectCreate(key="old", name="Old project"))
    await tasks.archive_project(db, archived["project_id"], 1, True)
    return active, archived


def test_work_cli_targets_active_projects_and_returns_actionable_destination_errors(live_server, submission_projects, monkeypatch, capsys):
    monkeypatch.setenv("KW_URL", live_server)
    monkeypatch.setenv("KW_TOKEN", "gk_testtoken")
    active, archived = submission_projects
    for field in ("project_id", "board_id"):
        fields = {"title": "Release review", field: active[field], "assignee": "owner"}
        assert cli.main(["work", "create", "--data", json.dumps(fields), "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["board_id"] == active["board_id"]
    for fields, code, error in (({"project_id": "missing"}, 5, "not_found"),
                                ({"project_id": archived["project_id"]}, 2, "invalid_transition")):
        assert cli.main(["work", "create", "--data", json.dumps({"title": "Rejected", **fields}), "--json"]) == code
        result = json.loads(capsys.readouterr().out)
        assert result["error"] == error and "General" in result["message"]


@pytest.fixture
async def disabled_work_agent(agent, db):
    from keywright_server.models import now
    agent.disabled_at = now()
    await db.commit()


def test_work_cli_rejects_disabled_agent(live_server, disabled_work_agent, monkeypatch, capsys):
    monkeypatch.setenv("KW_URL", live_server)
    monkeypatch.setenv("KW_TOKEN", "gk_testtoken")
    assert cli.main(["work", "create", "--data", '{"title":"Rejected"}', "--json"]) == 6
    assert "Work call failed" in capsys.readouterr().err


@pytest.mark.parametrize("args", [["get"], ["create", "--data", "[]"], ["list", "unexpected"]])
def test_work_cli_rejects_invalid_arguments(args, capsys):
    assert cli.main(["work", *args]) == 2


@pytest.fixture
async def repository_context(db, agent):
    from keywright_server import repositories
    from keywright_server.models import Resource
    project = await tasks.create_project(db, tasks.ProjectCreate(key='context', name='Context'))
    await tasks.set_access(db, project['board_id'], agent.id, {'read': True})
    repo = await repositories.save_repository(db, repositories.RepositorySave(name='App', project_id=project['project_id']))
    host = Resource(name='ContextHost', kind='ssh', default_mode='open', config={})
    db.add(host)
    await db.commit()
    await repositories.save_location(db, repo['id'], repositories.LocationSave(
        name='Dev', environment='dev', resource_id=host.id, directory='/srv/app'))
    return repo


def test_repository_cli_uses_authenticated_mcp(live_server, repository_context, monkeypatch, capsys):
    monkeypatch.setenv('KW_URL', live_server)
    monkeypatch.setenv('KW_TOKEN', 'gk_testtoken')
    repo = repository_context
    assert cli.main(['work', 'repositories', '--json']) == 0
    assert json.loads(capsys.readouterr().out)['repositories'][0]['id'] == repo['id']
    assert cli.main(['work', 'repository', repo['id'], '--json']) == 0
    assert json.loads(capsys.readouterr().out)['name'] == 'App'
    assert cli.main(['work', 'locations', repo['id'], '--json']) == 0
    assert json.loads(capsys.readouterr().out)['locations'][0]['directory'] == '/srv/app'
    assert cli.main(['work', 'context', repo['id'], '--data', '{"environment":"dev"}', '--json']) == 0
    assert json.loads(capsys.readouterr().out)['environment'] == 'dev'
