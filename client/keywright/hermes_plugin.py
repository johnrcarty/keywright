"""Installed by `kw setup hermes` as the native plugin's __init__.py (stdlib only)."""
from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import os
import queue
import re
import socket
import tempfile
import threading
import time
from collections import OrderedDict
from contextlib import ExitStack
from pathlib import Path

from .events import MAX_PACKET, valid

log = logging.getLogger(__name__)


def review_origin(value: object) -> str:
    """Only an operator-configured web origin. Never accept a destination from a frame or RPC."""
    if not isinstance(value, str) or len(value) > 300:
        return ""
    match = re.fullmatch(r"(https?)://([a-zA-Z0-9][a-zA-Z0-9.-]*|\[::1\])(?::([0-9]{1,5}))?(?:/mcp)?/?", value)
    if not match:
        return ""
    scheme, host, port = match.groups()
    if scheme == "http" and host not in ("localhost", "127.0.0.1", "[::1]"):
        return ""
    if port and not 1 <= int(port) <= 65535:
        return ""
    return f"{scheme}://{host}" + (f":{port}" if port else "")


def session_env(session_id: str) -> dict[str, str]:
    # Include the installation directory to separate profiles. Hash, don't truncate:
    # Hermes ids need not be header-safe and the distinguishing suffix can be long.
    identity = f"{Path(__file__).parent}\0{session_id}"
    return {"KW_SESSION": "hermes:" + hashlib.sha256(identity.encode()).hexdigest()}


class LocalNotices:
    """In-process only. An editable host notice, not a Hermes permission prompt."""

    def __init__(self, post, origin):
        self.post = post
        self.origin = origin
        self.contexts = OrderedDict()
        self.lock = threading.Lock()
        self.jobs = queue.Queue(maxsize=64)
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self._run, daemon=True, name="kw-notices")

    def bind(self, segment, viewer):
        # The socket thread has no conversation. Propagate only a real local tool context
        # from this plugin's resolver, never a route supplied by kw, an RPC or os.environ.
        try:
            from gateway.session_context import get_session_env
        except ImportError:
            return
        # Only carry over these already-bound ContextVars. get_session_env alone can fall
        # back to the process environment. Never retain a turn, message, or unrelated state.
        expected = {"HERMES_SESSION_PLATFORM": "local", "HERMES_SESSION_ID": segment,
                    "HERMES_SESSION_CHAT_ID": viewer, "HERMES_SESSION_KEY": get_session_env("HERMES_SESSION_KEY")}
        if not expected["HERMES_SESSION_KEY"] or any(get_session_env(k) != v for k, v in expected.items()):
            return
        context = contextvars.Context()
        for variable, value in contextvars.copy_context().items():
            if variable.name in expected and value == expected[variable.name]:
                context.run(variable.set, value)
        if {variable.name for variable in context} != expected.keys() or len(context) != len(expected):
            return
        with self.lock:
            if self.worker.ident is None:
                self.worker.start()
            self.contexts[viewer] = (time.monotonic() + 60, context)
            self.contexts.move_to_end(viewer)
            if len(self.contexts) > 32:
                self.contexts.popitem(last=False)

    def enqueue(self, viewer, rid, event, expires):
        # Pin the binding at arrival. Never resolve an unbound or delayed notice
        # using a future tool call. Edits already have a conversation-bound handle.
        binding = None
        if event == "approval.requested":
            with self.lock:
                binding, _ = self.contexts.get(viewer, (0, None))
            if binding <= time.monotonic():
                return
        try:
            self.jobs.put_nowait(((viewer, rid), event, expires, binding))
        except queue.Full:
            log.debug("Keywright notice queue full")

    def _run(self):
        # Posting can wait on the gateway loop. Never block socket delivery or the CLI on it.
        handles = OrderedDict()
        while not self.stop.is_set():
            with self.lock:
                while self.contexts and next(iter(self.contexts.values()))[0] <= time.monotonic():
                    self.contexts.popitem(last=False)
            for key, (_, until) in list(handles.items()):
                if until <= time.time():
                    del handles[key]
            try:
                key, event, expires, binding = self.jobs.get(timeout=0.25)
            except queue.Empty:
                continue
            if self.stop.is_set():
                return
            try:
                if event == "approval.requested":
                    until = expires or time.time() + 1800
                    if until <= time.time():
                        continue
                    handle = self._post(key, binding)
                    if handle and handle.ok:
                        handles[key] = (handle, until + 60)
                        if len(handles) > 64:
                            handles.popitem(last=False)
                elif key in handles:
                    handle, _ = handles.pop(key)
                    handle.edit(f"Keywright · {key[1]} · {_OUTCOME[event]}")
                    if event == "approval.approved":
                        handles[key] = (handle, time.time() + 1800)
            except (OSError, RuntimeError, ValueError, TypeError, AttributeError, LookupError):
                log.debug("Keywright host notice unavailable")

    def _post(self, key, binding):
        viewer, rid = key
        with self.lock:
            deadline, context = self.contexts.get(viewer, (0, None))
        if context and deadline == binding and deadline > time.monotonic():
            return context.run(self.post, f"Keywright · Approval requested\n{self.origin}/ui/requests/{rid}")

    def close(self):
        self.stop.set()
        with self.lock:
            self.contexts.clear()
        if self.worker.is_alive():
            self.worker.join(timeout=1)


_OUTCOME = {
    "approval.approved": "Approved", "approval.denied": "Denied", "approval.expired": "Expired",
    "operation.completed": "Operation returned", "operation.failed": "Operation failed",
    "operation.unknown": "Outcome unknown. Do not retry.",
    "operation.withheld": "Result withheld. The operation ran. Do not retry.",
}


class Bridge:
    """One private datagram listener per plugin registration, started on first local use."""

    def __init__(self, emit, origin, *, passkeys=False, post=None):
        self.emit = emit
        self.origin = origin
        self.passkeys = passkeys is True and origin.startswith("https://")
        self.notices = LocalNotices(post, origin) if post and origin.startswith("https://") else None
        self.broker = hashlib.sha256(f"{origin}/mcp".encode()).hexdigest()
        self.cards: OrderedDict[tuple[str, str, str], dict | None] = OrderedDict()
        self.lock = threading.Lock()
        self.routes: OrderedDict[str, str] = OrderedDict()
        self.resources = ExitStack()
        self.stop = threading.Event()
        self.thread = None
        self.path = None

    def _route(self, key: str, sid: str) -> None:
        self.routes.setdefault(key, sid)
        self.routes.move_to_end(key)
        if len(self.routes) > 512:
            self.routes.popitem(last=False)

    def compacted(self, *, session_id="", old_session_id="", **kwargs):
        # Hermes keeps the viewer on the conversation when the agent rotates segments.
        # Only this host hook can link them. The subprocess still gets a new grant scope.
        if not session_id or not old_session_id or session_id == old_session_id:
            return
        with self.lock:
            if not self.stop.is_set():
                old = session_env(old_session_id)["KW_SESSION"]
                self._route(session_env(session_id)["KW_SESSION"], self.routes.get(old, old_session_id))

    def resolve(self, session_id: str) -> dict[str, str | None]:
        env = session_env(session_id)
        key = env["KW_SESSION"]
        with self.lock:
            if self.stop.is_set():
                return {**env, "KW_EVENT_SOCKET": None}
            if self.thread is None:
                try:
                    self._start()
                except (OSError, RuntimeError):
                    self._close_resources()
                    log.warning("Keywright events unavailable; session attribution remains enabled")
                    return {**env, "KW_EVENT_SOCKET": None}
            self._route(key, session_id)
            if self.notices:
                try:
                    self.notices.bind(session_id, self.routes[key])
                except (AttributeError, OSError, RuntimeError, ValueError):
                    log.debug("Keywright local notices unavailable in this session")
            return {**env, "KW_EVENT_SOCKET": self.path, "KW_EVENT_VERSION": "2"}

    def _record(self, sid, event, packet, card):
        # Under lock, before waking viewers. Keep terminal records as bounded tombstones:
        # duplicate notifications or later `kw status` checks must never reopen a request.
        key = (sid, packet["broker"], packet["request_id"])
        if key not in self.cards:
            # A status lookup alone must not put a card in this chat, even on late delivery.
            self.cards[key] = None
            if len(self.cards) > 512:
                self.cards.popitem(last=False)
            if event != "approval.requested":
                return
            self.cards[key] = {**packet, **card, "event": event, "updated": int(time.time()),
                               "origin": self.origin if packet["broker"] == self.broker else ""}
            return True
        row = self.cards[key]
        if row is None:
            return
        if row["event"] == "approval.requested":
            if event == "approval.requested":
                row["wait_until"] = max(row.get("wait_until", 0), card.get("wait_until", 0))
                return
        elif row["event"] != "approval.approved" or not event.startswith("operation."):
            return
        row.update(event=event, updated=int(time.time()))
        self.cards.move_to_end(key)
        return True

    def snapshot(self, params, *, session_id=None, **kwargs):
        """Only the gateway-authorized session. No broker calls or caller-specified lookup keys."""
        if not session_id:
            return []
        now = time.time()
        with self.lock:
            result = []
            for (sid, _, _), row in self.cards.items():
                if sid != session_id or row is None:
                    continue
                until = row["updated"] + 30
                if row["event"] == "approval.requested":
                    until = (row.get("expires") or row.get("wait_until") or row["updated"] + 1800) + 60
                if until > now:
                    entry = {**row, "until": until}
                    if self.passkeys and row["origin"] and row["event"] == "approval.requested":
                        entry["passkeys"] = True
                    result.append(entry)
            return result

    def _start(self):
        directory = self.resources.enter_context(tempfile.TemporaryDirectory(prefix="kw-"))
        sock = self.resources.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
        path = str(Path(directory) / "events")
        sock.bind(path)
        sock.settimeout(0.25)
        self.thread = threading.Thread(target=self._listen, args=(sock,), daemon=True, name="kw-events")
        self.thread.start()
        self.path = path

    def _listen(self, sock):
        while not self.stop.is_set():
            try:
                raw = sock.recv(MAX_PACKET + 1)
            except TimeoutError:
                continue
            except OSError:
                return
            if len(raw) > MAX_PACKET:
                continue
            try:
                packet = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if not valid(packet):
                continue
            event = packet.pop("event")
            card = packet.pop("card", {})
            packet["v"] = 1  # Preserve the minimal event stream. Details live only in the snapshot.
            with self.lock:
                sid = self.routes.get(packet.pop("session"))
                changed = sid and self._record(sid, event, packet, card)
                # Resolve and enqueue atomically with recording. Emitting to the gateway
                # can block while another tool call installs a new conversation binding.
                if changed and self.notices and packet["broker"] == self.broker:
                    self.notices.enqueue(sid, packet["request_id"], event, card.get("expires"))
            if sid:
                try:
                    self.emit(sid, event, packet)
                except (OSError, RuntimeError, ValueError):
                    # Viewer disconnects or a reloading gateway must not kill the listener.
                    log.debug("Keywright session event could not be delivered")

    def _close_resources(self):
        self.stop.set()
        self.routes.clear()
        self.cards.clear()
        self.resources.close()

    def close(self):
        with self.lock:
            self._close_resources()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=1)
        if self.notices:
            self.notices.close()


def register(ctx) -> None:
    ctx.register_skill("keywright", Path(__file__).parent / "skills/keywright/SKILL.md")
    if os.name == "posix" and hasattr(ctx, "emit_to_session") and hasattr(ctx, "on_unload"):
        config = getattr(ctx, "get_config", lambda key, default: default)
        origin = review_origin(config("broker_url", ""))
        post = getattr(ctx, "post_message", None) if config("local_notices", False) is True else None
        bridge = Bridge(ctx.emit_to_session, origin, passkeys=config("passkey_actions", False), post=post)
        ctx.on_unload(bridge.close)
        ctx.register_session_env(["KW_SESSION", "KW_EVENT_SOCKET", "KW_EVENT_VERSION"], bridge.resolve)
        if hasattr(ctx, "register_hook"):
            ctx.register_hook("post_compaction", bridge.compacted)
        if hasattr(ctx, "register_rpc"):
            ctx.register_rpc("cards", bridge.snapshot)
    else:
        ctx.register_session_env(["KW_SESSION"], session_env)
