"""Installed by `kw setup hermes` as the native plugin's __init__.py (stdlib only)."""
from __future__ import annotations

import hashlib
import json
import logging
import os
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


class Bridge:
    """One private datagram listener per plugin registration, started on first local use."""

    def __init__(self, emit, origin):
        self.emit = emit
        self.origin = origin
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
            return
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
                    result.append({**row, "until": until})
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
                if sid:
                    self._record(sid, event, packet, card)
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


def register(ctx) -> None:
    ctx.register_skill("keywright", Path(__file__).parent / "skills/keywright/SKILL.md")
    if os.name == "posix" and hasattr(ctx, "emit_to_session") and hasattr(ctx, "on_unload"):
        origin = review_origin(ctx.get_config("broker_url", "")) if hasattr(ctx, "get_config") else ""
        bridge = Bridge(ctx.emit_to_session, origin)
        ctx.on_unload(bridge.close)
        ctx.register_session_env(["KW_SESSION", "KW_EVENT_SOCKET", "KW_EVENT_VERSION"], bridge.resolve)
        if hasattr(ctx, "register_hook"):
            ctx.register_hook("post_compaction", bridge.compacted)
        if hasattr(ctx, "register_rpc"):
            ctx.register_rpc("cards", bridge.snapshot)
    else:
        ctx.register_session_env(["KW_SESSION"], session_env)
