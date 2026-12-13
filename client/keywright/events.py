"""Best-effort local notifications. No replies, credentials, commands or authorization."""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import time
from datetime import datetime

MAX_PACKET = 512
EVENTS = ("approval.requested", "approval.approved", "approval.denied", "approval.expired",
          "operation.completed", "operation.failed", "operation.unknown", "operation.withheld")
KINDS = ("ssh_run", "ssh_put", "ssh_get", "ssh_capture", "access_request", "doordash_shop", "mcp")
RESOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
FIELDS = {"v", "event", "broker", "session", "request_id"}


def summary(tool: str, resource: str, expires_at: object, wait: int) -> dict:
    # Never use a pattern or command as a label. Proxy arguments can themselves include 'host'.
    if "__" in tool:
        resource, tool = tool.split("__", 1)[0], "mcp"
    if not isinstance(resource, str) or not RESOURCE.fullmatch(resource):
        resource = ""
    expires = 0
    if isinstance(expires_at, str):
        try:
            date = datetime.fromisoformat(expires_at)
            if date.tzinfo:
                expires = max(0, int(date.timestamp()))
        except (ValueError, OverflowError, OSError):
            pass
    return {"kind": tool, "resource": resource, "expires": expires,
            "wait_until": int(time.time()) + wait if 0 < wait < 2**32 else 0}


def _valid_card(card: object) -> bool:
    return (isinstance(card, dict) and set(card) == {"kind", "resource", "expires", "wait_until"}
            and card["kind"] in KINDS and isinstance(card["resource"], str)
            and (not card["resource"] or RESOURCE.fullmatch(card["resource"]) is not None)
            and all(type(card[k]) is int and 0 <= card[k] <= 253402300799 for k in ("expires", "wait_until")))


def valid(packet: object) -> bool:
    if not isinstance(packet, dict) or type(packet.get("v")) is not int:
        return False
    if packet["v"] == 2:
        if (set(packet) != FIELDS | {"card"} or packet["event"] != "approval.requested"
                or not _valid_card(packet["card"])):
            return False
    elif packet["v"] != 1 or set(packet) != FIELDS:
        return False
    return (packet["event"] in EVENTS
            and all(isinstance(packet[k], str) and re.fullmatch(pattern, packet[k])
                    for k, pattern in (("broker", r"[a-f0-9]{64}"), ("session", r"[A-Za-z0-9:_.-]{1,128}"),
                                       ("request_id", r"req_[A-Za-z0-9_-]{1,64}"))))


def send(event: str, request_id: str, session: str | None, url: str, *, card: dict | None = None) -> None:
    path = os.environ.get("KW_EVENT_SOCKET")
    if not path or not os.path.isabs(path) or os.name != "posix":
        return
    try:
        packet = {"v": 1, "event": event, "request_id": request_id, "session": session,
                  "broker": hashlib.sha256(url.encode()).hexdigest()}
        if card is not None and os.environ.get("KW_EVENT_VERSION") == "2":
            packet.update(v=2, card=card)
        if valid(packet):
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                sock.setblocking(False)
                sock.sendto(json.dumps(packet, separators=(",", ":")).encode(), path)
    except (OSError, ValueError):
        # Missing/slow listeners and invalid socket paths never affect the operation.
        pass
