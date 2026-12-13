"""The opt-in CLI datagram stream must not change the gate's contract."""
import json
import os
import socket
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from keywright_server import result_inspection
from mcp import types
from tests.test_shopping import quote, remote, simulate_checkout_timeout, target  # noqa: F401

from keywright import cli
from keywright.transport import TransportError

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Unix datagrams")


@pytest.fixture
def listener(monkeypatch):
    with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        path = str(Path(folder) / "e")
        sock.bind(path)
        sock.setblocking(False)
        monkeypatch.delenv("KW_EVENT_VERSION", raising=False)
        monkeypatch.setenv("KW_EVENT_SOCKET", path)
        monkeypatch.setenv("KW_URL", "https://broker.example.org/mcp")
        monkeypatch.setenv("KW_TOKEN", "sample-credential")
        monkeypatch.setenv("KW_SESSION", "chat:abc")
        yield sock


def receive(sock):
    messages = []
    while True:
        try:
            messages.append(json.loads(sock.recv(4096)))
        except BlockingIOError:
            return messages


def response(is_error=False, **fields):
    return SimpleNamespace(is_error=is_error, structured_content=fields)


def approved_result(monkeypatch, result):
    replies = iter([response(True, error="approval_required", request_id="req_example"),
                    response(status="approved"), result])
    calls = []

    def call(self, tool, arguments, **kwargs):
        calls.append(tool)
        return next(replies)

    monkeypatch.setattr(cli.Gate, "call", call)
    return calls


def test_pending_decision_and_execution_do_not_leak_arguments_or_output(listener, monkeypatch, capsys):
    calls = []

    def call(self, tool, arguments, **kwargs):
        calls.append(tool)
        if len(calls) == 1:
            return response(True, error="approval_required", request_id="req_example")
        if tool == "access_status":
            return response(status="approved", operation={"command": "private"})
        return response(stdout="sample output\n", exit_code=0)

    monkeypatch.setattr(cli.Gate, "call", call)
    assert cli.main(["run", "web", "-r", "private", "-q", "--", "uptime"]) == 0
    assert capsys.readouterr().out == "sample output\n"
    assert calls == ["ssh_run", "access_status", "ssh_run"]
    events = receive(listener)
    assert [e["event"] for e in events] == ["approval.requested", "approval.approved", "operation.completed"]
    for event in events:
        assert set(event) == {"v", "event", "session", "request_id", "broker"}
        assert (event["v"], event["session"], event["request_id"]) == (1, "chat:abc", "req_example")
        assert len(bytes.fromhex(event["broker"])) == 32


@pytest.mark.parametrize("decision, code", [("approved", 0), ("denied", 4), ("expired", 3)])
def test_request_and_status_never_signal_execution(listener, monkeypatch, capsys, decision, code):
    def call(self, tool, arguments, **kwargs):
        status = "pending" if tool == "access_request" else decision
        return response(status in ("denied", "expired"), status=status, request_id="req_example")

    monkeypatch.setattr(cli.Gate, "call", call)
    assert cli.main(["request", "--no-wait", "--json", "--pattern", "ssh/web/exec/uptime"]) == 3
    assert json.loads(capsys.readouterr().out)["request_id"] == "req_example"
    assert cli.main(["status", "req_example", "--json"]) == code
    assert json.loads(capsys.readouterr().out)["status"] == decision
    assert [e["event"] for e in receive(listener)] == ["approval.requested", f"approval.{decision}"]


def test_unknown_outcome_is_not_completion_or_a_retry(listener, monkeypatch):
    replies = [response(True, error="approval_required", request_id="req_example"),
               response(status="approved"), TransportError("lost connection")]

    def call(*args, **kwargs):
        reply = replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(cli.Gate, "call", call)
    assert cli.main(["run", "web", "--", "uptime"]) == 6
    assert [e["event"] for e in receive(listener)] == ["approval.requested", "approval.approved", "operation.unknown"]


def test_checkout_unknown_despite_normal_mcp_result(listener, monkeypatch, capsys):
    result = response(stage="outcome_unknown", exit_code=1, stdout="private order details")
    calls = approved_result(monkeypatch, result)
    assert cli.main(["shop", "food", "checkout", "--json"]) == 1
    assert json.loads(capsys.readouterr().out) == result.structured_content
    assert calls == ["doordash_shop", "access_status", "doordash_shop"]
    events = receive(listener)
    assert [e["event"] for e in events] == ["approval.requested", "approval.approved", "operation.unknown"]
    assert set(events[-1]) == {"v", "event", "session", "request_id", "broker"}


def test_checkout_submit_timeout_is_unknown_without_retry(listener, monkeypatch, capsys, checkout_timeout):
    calls = approved_result(monkeypatch, checkout_timeout)
    assert cli.main(["shop", "Food", "checkout", "--json"]) == 7
    assert calls == ["doordash_shop", "access_status", "doordash_shop"]
    events = receive(listener)
    assert [e["event"] for e in events] == ["approval.requested", "approval.approved", "operation.unknown"]
    assert all(set(e) == {"v", "event", "session", "request_id", "broker"} for e in events)
    output = capsys.readouterr()
    assert json.loads(output.out) == checkout_timeout.structured_content
    assert "check order status" in output.err.lower() and "do not retry" in output.err.lower()


@pytest.mark.parametrize("args, tool", [
    (["run", "web", "--", "uptime"], "ssh_run"),
    (["shop", "Food", "checkout"], "doordash_shop"),
])
def test_ordinary_ssh_failure_is_not_an_unknown_submit(listener, monkeypatch, args, tool):
    calls = approved_result(monkeypatch, response(True, error="ssh_failed", stage="unreachable"))
    assert cli.main(args) == 7
    assert calls == [tool, "access_status", tool]
    assert [e["event"] for e in receive(listener)] == ["approval.requested", "approval.approved", "operation.failed"]


@pytest.mark.parametrize("upstream_error, text_only, event", [
    (False, False, "operation.withheld"),
    (True, False, "operation.withheld"),
    (False, True, "operation.unknown"),
])
async def test_inspection_withheld_is_not_an_execution_failure(
    listener, monkeypatch, capsys, upstream_error, text_only, event,
):
    upstream = types.CallToolResult(content=[], is_error=upstream_error,
                                    structured_content={"password": "private fixture"})
    result, report = await result_inspection.inspect(upstream, {"result_inspection": "redact"})
    assert result.is_error and report["delivery"] == "withheld"
    if text_only:
        result = SimpleNamespace(is_error=True, content=result.content)
    calls = approved_result(monkeypatch, result)
    assert cli.main(["tool", "calendar", "create", "--json"]) == 7
    assert json.loads(capsys.readouterr().out) == {"text": result.content[0].text}
    assert calls == ["calendar__create", "access_status", "calendar__create"]
    events = receive(listener)
    assert [e["event"] for e in events] == ["approval.requested", "approval.approved", event]
    assert set(events[-1]) == {"v", "event", "session", "request_id", "broker"}


def test_upstream_error_text_is_not_an_inspection_report(listener, monkeypatch):
    text = "Keywright withheld this tool result because inspection could not safely deliver it. Other error."
    result = types.CallToolResult(is_error=True, content=[types.TextContent(type="text", text=text)])
    approved_result(monkeypatch, result)
    assert cli.main(["tool", "calendar", "create"]) == 7
    assert [e["event"] for e in receive(listener)] == ["approval.requested", "approval.approved", "operation.failed"]


def test_absent_or_stale_socket_is_not_a_cli_failure(listener, monkeypatch, capsys):
    monkeypatch.setattr(cli.Gate, "call", lambda *a, **kw: response(status="pending", request_id="req_example"))
    for address in (None, "/missing/kw.sock", "/" + "x" * 300):
        if address is None:
            monkeypatch.delenv("KW_EVENT_SOCKET")
        else:
            monkeypatch.setenv("KW_EVENT_SOCKET", address)
        assert cli.main(["request", "--no-wait", "--pattern", "ssh/web/exec/uptime"]) == 3
        assert capsys.readouterr().err == "kw: approval requested req_example notified=unknown\n"
    assert receive(listener) == []


def test_card_metadata_opt_in_without_commands_reasons_or_patterns(listener, monkeypatch):
    monkeypatch.setenv("KW_EVENT_VERSION", "2")
    deadline = int(time.time()) + 180
    pending = response(True, error="approval_required", request_id="req_example",
                       expires_at=datetime.fromtimestamp(deadline, UTC).isoformat(), patterns=["private"])
    monkeypatch.setattr(cli.Gate, "call", lambda *a, **kw: pending)
    assert cli.main(["run", "web", "-r", "private", "--no-wait", "--", "private"]) == 3
    [packet] = receive(listener)
    assert packet["v"] == 2
    assert packet["card"] == {"kind": "ssh_run", "resource": "web", "expires": deadline, "wait_until": 0}
    assert "private" not in json.dumps(packet)


def test_card_wait_is_separate_from_expiry_on_legacy_brokers(listener, monkeypatch):
    monkeypatch.setenv("KW_EVENT_VERSION", "2")
    replies = iter([response(True, error="approval_required", request_id="req_example"),
                    response(True, status="denied")])
    monkeypatch.setattr(cli.Gate, "call", lambda *a, **kw: next(replies))
    start = int(time.time())
    assert cli.main(["tool", "calendar", "list", "host=private", "--wait", "25"]) == 4
    pending, denied = receive(listener)
    assert "card" in pending and "card" not in denied
    card = pending["card"]
    assert card["resource"] == "calendar" and card["kind"] == "mcp" and not card["expires"]
    assert start + 25 <= card["wait_until"] <= int(time.time()) + 25
