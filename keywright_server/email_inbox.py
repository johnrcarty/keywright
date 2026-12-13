"""Read-only IMAP over TLS. Never render HTML, open links or download whole attachments."""
from __future__ import annotations

import imaplib
import re
import ssl
from email import policy
from email.parser import BytesParser

MAX_MESSAGE = 128 * 1024
MAX_BODY = 16_000


class InboxError(Exception):
    """A safe, protocol-independent error for the caller."""


def _messages(response, validity):
    status, parts = response
    if status != "OK":
        raise InboxError("Could not fetch messages. Refresh the inbox.")
    for i, part in enumerate(parts):
        if not isinstance(part, tuple):
            continue
        # IMAP allows UID before or after a literal. Never look for it in message bytes.
        metadata, raw = part
        if i + 1 < len(parts) and isinstance(parts[i + 1], bytes):
            metadata += parts[i + 1]
        uid = re.search(rb"\bUID ([0-9]+)\b", metadata, re.IGNORECASE)
        if not uid:
            raise InboxError("Missing message identifier. Refresh the inbox.")
        message = BytesParser(policy=policy.default).parsebytes(raw[:MAX_MESSAGE])
        summary = {key: str(message.get(key, ""))[:512] for key in ("from", "subject", "date")}
        summary["message_id"] = f"{validity}:{uid[1].decode('ascii')}"
        yield summary, message, len(raw) > MAX_MESSAGE


def _read(client, validity, message_id):
    version, uid = message_id.split(":")
    if version != validity:
        raise InboxError("Stale message identifier. Refresh the inbox.")
    response = client.uid("FETCH", uid, f"(BODY.PEEK[]<0.{MAX_MESSAGE + 1}>)")
    for summary, message, truncated in _messages(response, validity):
        if summary["message_id"] != message_id:
            continue
        part = message.get_body(preferencelist=("plain", "html"))
        body = part.get_content() if part else ""
        return {**summary, "body": body[:MAX_BODY], "content_type": part.get_content_type() if part else None,
                "truncated": truncated or len(body) > MAX_BODY}
    raise InboxError("Message not found. Refresh the inbox.")


def open_inbox(host: str, address: str, password: str, *, limit=0, message_id=None) -> dict:
    """An empty request verifies login and EXAMINE only, not permission to read mail."""
    with imaplib.IMAP4_SSL(host, 993, ssl_context=ssl.create_default_context(), timeout=10) as client:
        client.login(address, password)
        status, counts = client.select("INBOX", readonly=True)
        if status != "OK":
            raise InboxError("Cannot open inbox.")
        if not limit and not message_id:
            return {}
        if not counts or counts[0] is None:
            raise InboxError("Missing inbox size. Refresh the inbox.")
        count = int(counts[0])
        if not count and not message_id:
            return {"messages": []}
        validity = str(int(client.response("UIDVALIDITY")[1][0]))
        if message_id:
            return _read(client, validity, message_id)
        first = max(1, count - limit + 1)
        response = client.fetch(f"{first}:{count}", "(UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)]<0.4096>)")
        summaries = [summary for summary, _, _ in _messages(response, validity)]
        return {"messages": sorted(summaries, key=lambda m: int(m["message_id"].split(":")[1]), reverse=True)}
