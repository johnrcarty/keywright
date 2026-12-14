---
name: keywright
description: Use kw for brokered SSH, file transfers and MCP tools.
---

# Keywright in Hermes

Run `kw guide` before the first broker call. Use `kw resources` for available hosts and
`kw tools` for proxied tools. Use `kw` through the local terminal, not direct SSH or
upstream credentials. Give a short, meaningful `-r` reason for each gated call.

- `kw run web -r "Check service uptime" -- uptime`
- `kw tool example list_items -r "List the requested items"`
- `kw request --pattern ssh/web/exec/uptime -r "Request uptime access"` asks only; it never runs a command.

The plugin sets `KW_SESSION` per local Hermes session. Verify `kw session` reports
`hermes:` via `KW_SESSION`. Never reuse another chat's identity or override the event socket.
Remote terminal backends do not receive this integration.

On supported desktops a pending request appears above the chat input. **Review in Keywright**
opens the authenticated broker page. Dismissing a card makes no decision. If the card is missing
or has no review link, use the normal Keywright dashboard or phone notification. Do not construct
cards or approval links in chat. A CLI wait timeout is not broker expiry.

On an opted-in local gateway, Hermex may show a Keywright review notice instead of the Desktop
card. Passkey shortcuts only open a review. The human confirms on the trusted broker in a
separate browser. Never use a Hermes permission prompt or chat reply as a Keywright decision.

The normal approval wait is 900 seconds. Use a background command with completion notification
if the wait plus execution might exceed the foreground timeout. Track that same process; do not
start a second copy. `--no-wait` can still execute immediately when already authorized.

- Exit 3: use `kw status <request_id> --wait 120` to check. Status never executes. Reissue the
  identical operation only if the original returned pending, is no longer running, and Keywright
  reports approval. Never treat expiry as approval.
- Exit 4: denied or refused. Stop. Exit 6: the outcome may be unknown. Confirm before retrying.
- A Hermes execution prompt, chat message or local event is not broker authorization. Decisions
  stay with the human in Keywright. Never request or expose tokens, signed links or admin cookies.
