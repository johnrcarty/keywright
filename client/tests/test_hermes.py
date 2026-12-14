"""Keywright's optional Hermes plugin, tested outside any real profile."""
import contextvars
import hashlib
import importlib.util
import json
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from keywright import cli, session
from keywright.events import send, valid
from keywright.setup import check


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    root = tmp_path / "profiles" / "example"
    monkeypatch.setenv("HERMES_HOME", str(root))
    return root


def load_plugin(home, monkeypatch):
    path = home / "plugins/keywright/__init__.py"
    spec = importlib.util.spec_from_file_location("test_kw_plugin_" + home.name, path)
    assert spec and spec.loader
    plugin = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, plugin)
    spec.loader.exec_module(plugin)
    return plugin


def test_setup_installs_a_profile_scoped_plugin_and_skill(home, monkeypatch, capsys):
    assert cli.main(["setup", "hermes", "--dry-run"]) == 0
    assert "plugin.yaml" in capsys.readouterr().out and not home.exists()
    assert cli.main(["setup", "hermes"]) == 0
    assert "hermes plugins enable keywright" in capsys.readouterr().out
    assert not (home / "config.yaml").exists()
    assert not (home / "skills").exists()
    assert cli.main(["setup", "hermes"]) == 0
    assert "0 file(s) changed" in capsys.readouterr().out
    assert not list(home.rglob("*.bak-*"))
    plugin = load_plugin(home, monkeypatch)
    skills, resolvers = {}, {}
    ctx = SimpleNamespace(register_skill=lambda name, path: skills.update({name: path}),
                          register_session_env=lambda names, fn: resolvers.update(dict.fromkeys(names, fn)))
    plugin.register(ctx)
    guide = skills["keywright"].read_text()
    assert "kw guide" in guide and "Hermes" in guide and "KW_SESSION" in guide
    resolve = resolvers["KW_SESSION"]
    sid = "session\n" + "x" * 200
    value = resolve(sid)["KW_SESSION"]
    assert re.fullmatch(r"hermes:[a-zA-Z0-9_-]{1,121}", value)
    assert value == resolve(sid)["KW_SESSION"] != resolve(sid + "2")["KW_SESSION"]
    monkeypatch.setenv("KW_SESSION", value)
    assert session.resolve() == (value, "KW_SESSION")


def test_hermes_only_check_and_safe_uninstall(home, monkeypatch):
    monkeypatch.setattr(check.shutil, "which", lambda name: None)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    assert cli.main(["setup", "hermes"]) == 0
    root = home / "plugins/keywright"
    skill = root / "skills/keywright/SKILL.md"
    assert "/etc/" not in skill.read_text() and "--no-wait" in skill.read_text()
    checks = check.integration_checks()
    assert any(ok and "hermes" in line for ok, line in checks)
    assert all(ok is not False for ok, _ in checks)
    original = skill.read_text()
    skill.write_text("local changes")
    assert any(ok is False and "hermes" in line for ok, line in check.integration_checks())
    assert cli.main(["setup", "hermes", "--uninstall"]) != 0
    assert skill.read_text() == "local changes" and (root / "__init__.py").exists()
    assert cli.main(["setup", "hermes"]) == 0
    assert skill.read_text() == original and list(skill.parent.glob("SKILL.md.bak-*"))
    other = root / "notes.txt"
    other.write_text("keep")
    assert cli.main(["setup", "hermes", "--uninstall", "--dry-run"]) == 0
    assert skill.exists()
    assert cli.main(["setup", "hermes", "--uninstall"]) == 0
    assert not skill.exists() and not (root / "plugin.yaml").exists()
    assert other.read_text() == "keep"


def test_desktop_half_is_managed_with_the_backend(home):
    root = home / "plugins/keywright"
    root.mkdir(parents=True)
    (root / "desktop").symlink_to(home, target_is_directory=True)
    assert cli.main(["setup", "hermes"]) != 0
    assert not (home / "plugin.js").exists() and not (root / "plugin.yaml").exists()
    (root / "desktop").unlink()
    assert cli.main(["setup", "hermes"]) == 0
    ui = root / "desktop/plugin.js"
    assert ui.is_file() and "broker_url" in (root / "plugin.yaml").read_text()
    assert not (home / "desktop-plugins").exists()
    ui.write_text("// local edit")
    assert cli.main(["setup", "hermes", "--uninstall"]) != 0
    assert cli.main(["setup", "hermes"]) == 0
    assert cli.main(["setup", "hermes", "--uninstall"]) == 0
    assert not ui.exists() and list(ui.parent.glob("plugin.js.bak-*"))


def test_backend_only_upgrade_never_claims_a_users_desktop_file(home):
    root = home / "plugins/keywright"
    ui = root / "desktop/plugin.js"
    ui.parent.mkdir(parents=True)
    manifest = root / "plugin.yaml"
    manifest.write_text("# Managed by kw setup hermes\nname: keywright\nversion: '0.0.2'\n")
    ui.write_text("// existing custom desktop plugin")
    assert cli.main(["setup", "hermes"]) != 0
    assert ui.read_text() == "// existing custom desktop plugin"
    assert not (root / "__init__.py").exists()
    ui.unlink()
    assert cli.main(["setup", "hermes"]) == 0
    assert ui.is_file() and list(root.glob("plugin.yaml.bak-*"))


def test_unmanaged_plugin_and_symlinks_are_not_overwritten(home):
    directory = home / "plugins/keywright"
    directory.mkdir(parents=True)
    entry = directory / "__init__.py"
    entry.write_text("# unrelated")
    assert cli.main(["setup", "hermes"]) != 0
    assert entry.read_text() == "# unrelated"
    entry.unlink()
    (directory / "skills").symlink_to(home, target_is_directory=True)
    assert cli.main(["setup", "hermes"]) != 0
    assert not entry.exists() and not (home / "keywright").exists()


def test_setup_rejects_plugin_backup_symlinks(home):
    assert cli.main(["setup", "hermes"]) == 0
    root = home / "plugins/keywright"
    (root / "__init__.py.bak-123").symlink_to(home / "unrelated")
    assert cli.main(["setup", "hermes"]) != 0


def test_sticky_profile_without_explicit_home(home, monkeypatch):
    monkeypatch.delenv("HERMES_HOME")
    base = home.parents[1] / ".hermes"
    profile = base / "profiles/example"
    profile.mkdir(parents=True)
    (base / "active_profile").write_text("example\n")
    assert cli.main(["setup", "hermes"]) == 0
    assert (profile / "plugins/keywright/plugin.yaml").is_file()
    assert not (base / "plugins").exists()
    (base / "active_profile").write_text("../../escape")
    assert cli.main(["setup", "hermes"]) != 0


@pytest.fixture
def rpc():
    return {}


@pytest.fixture
def hooks():
    return {}


@pytest.fixture
def bridge(home, monkeypatch, rpc, hooks):
    if os.name != "posix":
        pytest.skip("Unix datagrams")
    assert cli.main(["setup", "hermes"]) == 0
    plugin = load_plugin(home, monkeypatch)
    events = queue.Queue()
    resolvers, cleanup = {}, []
    ctx = SimpleNamespace(register_skill=lambda *args: None, on_unload=cleanup.append,
                          register_hook=lambda name, handler: hooks.update({name: handler}),
                          register_rpc=lambda name, handler: rpc.update({name: handler}),
                          get_config=lambda key, default=None: {"broker_url": "https://broker.example.org"}.get(key, default),
                          emit_to_session=lambda *args: events.put(args),
                          register_session_env=lambda names, fn: resolvers.update(dict.fromkeys(names, fn)))
    plugin.register(ctx)
    try:
        yield resolvers, events, cleanup
    finally:
        for close in reversed(cleanup):
            close()


def test_live_approval_in_the_originating_session_only(bridge, live_server, seeded, fake_ssh):
    resolvers, events, _ = bridge
    assert "KW_EVENT_SOCKET" in resolvers
    resolve = resolvers["KW_EVENT_SOCKET"]
    child = {**os.environ, **resolve("first"), "KW_URL": live_server, "KW_TOKEN": "gk_testtoken"}
    assert resolve("second")["KW_SESSION"] != child["KW_SESSION"]
    cmd = [sys.executable, "-m", "keywright.cli", "run", "nvr", "--wait", "15", "-r", "check", "--", "uptime"]
    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(subprocess.run, cmd, env=child, capture_output=True, text=True, timeout=30)
        sid, event, packet = events.get(timeout=10)
        assert (sid, event) == ("first", "approval.requested")
        assert not task.done() and fake_ssh == []
        rid = packet["request_id"]
        with httpx.Client(base_url=live_server, headers={"Origin": live_server}) as http:
            http.post("/ui/login", data={"password": "adminpass123"})
            result = http.post(f"/ui/requests/{rid}/decide", data={"scope": "once", "extent": "exact"})
            assert result.status_code == 303
        done = task.result()
    assert done.returncode == 0 and done.stdout == "ran: uptime\n", done.stderr
    assert len(fake_ssh) == 1
    assert events.get(timeout=3) == ("first", "approval.approved", packet)
    assert events.get(timeout=3) == ("first", "operation.completed", packet)
    assert set(packet) == {"v", "broker", "request_id"}


def test_bridge_filters_untrusted_frames_and_cleans_up(bridge):
    resolvers, events, cleanup = bridge
    assert "KW_EVENT_SOCKET" in resolvers
    env = resolvers["KW_EVENT_SOCKET"]("first")
    path = Path(env["KW_EVENT_SOCKET"])
    assert path.is_socket() and path.parent.stat().st_mode & 0o077 == 0
    packet = {"v": 1, "event": "approval.requested", "session": env["KW_SESSION"],
              "broker": "a" * 64, "request_id": "req_sample"}
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
        sender.sendto(b"not JSON", str(path))
        sender.sendto(b"x" * 1024, str(path))
        for extra in ({"session": "second"}, {"event": "approval.decide"}, {"token": "no"},
                      {"v": True}, {"request_id": "../bogus"}, {}):
            sender.sendto(json.dumps({**packet, **extra}).encode(), str(path))
    assert events.get(timeout=3) == ("first", "approval.requested", {"v": 1, "broker": "a" * 64,
                                                                  "request_id": "req_sample"})
    cleanup.pop()()
    assert events.empty() and not path.exists()


def test_unavailable_socket_preserves_session_without_inheriting_another_listener(bridge, monkeypatch):
    resolvers, events, _ = bridge

    def denied(*args, **kwargs):
        raise PermissionError("no local IPC")

    monkeypatch.setattr(socket, "socket", denied)
    resolve = resolvers["KW_EVENT_SOCKET"]
    env = resolve("offline")
    assert env["KW_SESSION"].startswith("hermes:") and env["KW_EVENT_SOCKET"] is None
    assert env == resolve("offline") and events.empty()


def test_same_session_id_in_different_profiles_never_shares_a_grant(home, monkeypatch):
    values = []
    for profile in (home, home.parent / "other"):
        monkeypatch.setenv("HERMES_HOME", str(profile))
        assert cli.main(["setup", "hermes"]) == 0
        plugin = load_plugin(profile, monkeypatch)
        values.append(plugin.session_env("same")["KW_SESSION"])
    assert values[0] != values[1]


@pytest.mark.parametrize("outcome", ["operation.completed", "operation.unknown", "operation.withheld"])
def test_cards_are_read_only_scoped_and_do_not_reopen_on_replay(bridge, rpc, monkeypatch, outcome):
    resolvers, events, cleanup = bridge
    assert set(rpc) == {"cards"}
    snapshot = rpc["cards"]
    env = resolvers["KW_SESSION"]("first")
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    now = int(time.time())
    card = {"kind": "ssh_run", "resource": "web", "expires": now + 300, "wait_until": now + 60}
    url = "https://broker.example.org/mcp"

    def notify(event, broker=url):
        send(event, "req_example", env["KW_SESSION"], broker, card=card if event == "approval.requested" else None)
        assert events.get(timeout=3) == ("first", event, {"v": 1, "request_id": "req_example",
                                                         "broker": hashlib.sha256(broker.encode()).hexdigest()})

    notify("approval.requested")
    assert snapshot({}, session_id=None) == []
    assert snapshot({"session_id": "first"}, session_id="second") == []
    [row] = snapshot({"url": "https://evil.example"}, session_id="first")
    assert row["origin"] == "https://broker.example.org" and row["event"] == "approval.requested"
    assert all(row[k] == v for k, v in card.items())
    notify("approval.approved")
    notify(outcome)
    notify("approval.requested")
    notify("approval.approved")
    notify("approval.requested", "https://other.example/mcp")
    first, second = snapshot({}, session_id="first")
    assert first["event"] == outcome and not second["origin"]
    assert first["broker"] != second["broker"]
    cleanup.pop()()
    assert snapshot({}, session_id="first") == []


def test_only_operator_can_enable_passkey_intents(home, monkeypatch):
    assert cli.main(["setup", "hermes"]) == 0
    plugin = load_plugin(home, monkeypatch)
    cfg = {"broker_url": "https://broker.example.org", "passkey_actions": True}
    cleanup, rpc, resolvers = [], {}, {}
    events = queue.Queue()
    ctx = SimpleNamespace(register_skill=lambda *args: None, on_unload=cleanup.append,
                          get_config=cfg.get, emit_to_session=lambda *args: events.put(args),
                          register_rpc=lambda name, fn: rpc.update({name: fn}),
                          register_session_env=lambda names, fn: resolvers.update(dict.fromkeys(names, fn)))
    plugin.register(ctx)
    try:
        env = resolvers["KW_SESSION"]("local")
        for k, value in env.items():
            monkeypatch.setenv(k, value)
        for origin in (cfg["broker_url"], "https://other.example.org"):
            send("approval.requested", "req_test", env["KW_SESSION"], origin + "/mcp")
            events.get(timeout=3)
        first, second = rpc["cards"]({"passkeys": True}, session_id="local")
        assert first.get("passkeys") is True and not second.get("passkeys")
        assert set(rpc) == {"cards"}
    finally:
        cleanup.pop()()


def test_local_notices_edit_only_the_bound_conversation(home, monkeypatch):
    assert cli.main(["setup", "hermes"]) == 0
    plugin = load_plugin(home, monkeypatch)
    variables = {"HERMES_SESSION_" + name: contextvars.ContextVar("HERMES_SESSION_" + name, default="")
                 for name in ("PLATFORM", "ID", "CHAT_ID", "KEY")}
    unrelated = contextvars.ContextVar("unrelated", default="")

    def bind(sid, platform="local"):
        for key, var in variables.items():
            var.set(platform if key.endswith("PLATFORM") else f"route:{sid}" if key.endswith("KEY") else sid)
        unrelated.set("not part of the delivery context")

    monkeypatch.setitem(sys.modules, "gateway.session_context", SimpleNamespace(
        get_session_env=lambda name: variables[name].get()))
    posts, events = queue.Queue(), queue.Queue()
    cleanup, resolvers = [], {}

    def post(text):
        sid = variables["HERMES_SESSION_KEY"].get()
        assert unrelated.get() == ""
        assert sid == "route:" + variables["HERMES_SESSION_CHAT_ID"].get()
        posts.put((sid, "post", text))
        return SimpleNamespace(ok=True, edit=lambda update: posts.put((sid, "edit", update)))

    config = {"broker_url": "https://broker.example.org", "local_notices": True}
    # No worker or conversation at arrival. A later tool call must not revive the old notice.
    notices = plugin.LocalNotices(post, config["broker_url"])
    try:
        notices.enqueue("one", "req_unbound", "approval.requested", 0)
        bind("one")
        notices.bind("one", "one")
        notices.enqueue("one", "req_current", "approval.requested", 0)
        assert posts.get(timeout=2)[2].endswith("/req_current")
    finally:
        notices.close()

    release_emit = threading.Event()

    def deliver(sid, event, packet):
        events.put((sid, event, packet))
        if sid == "three":
            assert release_emit.wait(timeout=3)

    ctx = SimpleNamespace(register_skill=lambda *args: None, on_unload=cleanup.append, post_message=post,
                          get_config=config.get, emit_to_session=deliver,
                          register_session_env=lambda names, fn: resolvers.update(dict.fromkeys(names, fn)))
    plugin.register(ctx)
    try:
        resolve = resolvers["KW_SESSION"]
        bind("one")
        first = resolve("one")
        bind("two")
        resolve("two")
        mismatch = resolve("three")
        bind("external", "telegram")
        external = resolve("external")
        bind("")
        for k, value in first.items():
            monkeypatch.setenv(k, value)
        broker = "https://broker.example.org/mcp"
        card = {"kind": "ssh_run", "resource": "never-share.example.org", "expires": 0, "wait_until": 0}

        def emit(event, env=first, url=broker):
            send(event, "req_test", env["KW_SESSION"], url, card=card if event == "approval.requested" else None)
            events.get(timeout=3)

        emit("approval.requested", mismatch)
        # The packet was recorded without a binding. A new local tool call while the
        # gateway is still dispatching that event must not retroactively supply one.
        bind("three")
        resolve("three")
        release_emit.set()
        emit("approval.requested", external)
        emit("approval.requested", url="https://wrong.example.org/mcp")
        emit("approval.requested")
        sid, kind, text = posts.get(timeout=2)
        assert (sid, kind) == ("route:one", "post")
        assert "https://broker.example.org/ui/requests/req_test" in text and "never-share" not in text
        emit("approval.requested")
        emit("approval.approved")
        emit("operation.unknown")
        assert posts.get(timeout=2)[:2] == ("route:one", "edit")
        sid, kind, text = posts.get(timeout=2)
        assert (sid, kind) == ("route:one", "edit") and "Do not retry" in text and "https" not in text
        emit("approval.requested")
        emit("approval.denied")
        assert posts.empty()
    finally:
        release_emit.set()
        cleanup.pop()()


def test_rotating_compaction_keeps_the_viewer_but_not_the_grant(bridge, rpc, hooks, monkeypatch):
    resolvers, events, _ = bridge
    resolve = resolvers["KW_SESSION"]
    original = resolve("first")
    assert set(hooks) == {"post_compaction"}
    compact = hooks["post_compaction"]
    compact(session_id="segment-2", old_session_id="first", kind="summarize")
    compact(session_id="segment-3", old_session_id="segment-2")
    compact(session_id="segment-3", old_session_id="")  # in place
    child = resolve("segment-3")
    assert child["KW_SESSION"] != original["KW_SESSION"]
    monkeypatch.setenv("KW_EVENT_SOCKET", child["KW_EVENT_SOCKET"])
    send("approval.requested", "req_changed", child["KW_SESSION"], "https://broker.example.org/mcp")
    assert events.get(timeout=3)[:2] == ("first", "approval.requested")
    [row] = rpc["cards"]({}, session_id="first")
    assert row["request_id"] == "req_changed"
    assert rpc["cards"]({"old_session_id": "first"}, session_id="different") == []


def test_out_of_order_terminal_event_does_not_create_or_reopen_a_card(bridge, rpc, monkeypatch):
    resolvers, events, _ = bridge
    env = resolvers["KW_SESSION"]("first")
    monkeypatch.setenv("KW_EVENT_SOCKET", env["KW_EVENT_SOCKET"])
    for event in ("approval.denied", "approval.requested"):
        send(event, "req_late", env["KW_SESSION"], "https://broker.example.org/mcp")
        assert events.get(timeout=3)[:2] == ("first", event)
        assert rpc["cards"]({}, session_id="first") == []


def test_card_frame_rejects_untrusted_fields():
    card = {"kind": "ssh_run", "resource": "web", "expires": 1, "wait_until": 0}
    packet = {"v": 2, "session": "first", "event": "approval.requested", "broker": "b" * 64,
              "request_id": "req_example", "card": card}
    assert valid(packet)
    for bad in ({"expires": True}, {"wait_until": -1}, {"resource": "x\n"}, {"kind": "approve"},
                {"origin": "https://other.example"}, {"reason": "private"}, {"resource": []}):
        assert not valid({**packet, "card": {**card, **bad}})
    assert not valid({**packet, "event": "approval.approved"})


def test_review_destination_is_a_configured_origin_only(home, monkeypatch):
    assert cli.main(["setup", "hermes"]) == 0
    plugin = load_plugin(home, monkeypatch)
    assert hasattr(plugin, "review_origin")
    for unsafe in (None, "http://broker.example.org", "https://broker.example.org/d/signed", "file:///folder",
                   "https://broker.example.org#x", "https://user@broker.example.org", "https://example.org?x",
                   "https://example.org\\@other.example", "https://example.org:999999", "https://x\ny"):
        assert plugin.review_origin(unsafe) == ""
    assert plugin.review_origin("https://broker.example.org:8443/mcp/") == "https://broker.example.org:8443"
    assert plugin.review_origin("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
