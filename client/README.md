# keywright

[Keywright 0.0.3 release notes](https://github.com/johnrcarty/keywright/blob/v0.0.3/docs/releases/0.0.3.md).

The client half of [Keywright](https://github.com/johnrcarty/keywright), a just-in-time credential broker for AI agents.

- `kw run|put|get|capture|request|status|tool` reach brokered SSH hosts and MCP tools from any shell.
- `kw hazards --hook` is the destructive-command tripwire, usable as a Claude Code PreToolUse hook.
- `kw setup claude-code|codex|hermes|check` configures the agent machine.

Install the 0.0.3 client with Python 3.12 or newer and pipx:

```bash
pipx install keywright==0.0.3
kw login https://keywright.example.org/mcp --paste
kw setup claude-code
kw setup check
```

The client requires Python 3.12 or newer. On a Raspberry Pi or other machine with
an older system Python, [uv](https://docs.astral.sh/uv/guides/tools/) can install a
separate runtime for the client:

```bash
uv tool install --python 3.13 keywright==0.0.3
```

Run agent setup as the user who runs the agents. `kw setup check` validates the
integrations present on that machine; a Codex-only installation does not require
Claude Code hooks.

For development, run `pipx install ./client` from the repository root instead.

## Hermes Agent

Use Keywright 0.0.3 or newer and a Hermes version with `register_session_env`.
Run setup as the user running Hermes. `HERMES_HOME` selects the exact profile directory;
otherwise setup follows `~/.hermes/active_profile`, falling back to `~/.hermes`.
Use the same profile for the Hermes commands. No broker login is needed to install.

```bash
kw setup hermes --dry-run
kw setup hermes
hermes plugins enable keywright
hermes plugins config keywright
hermes plugins show keywright
```

For **Review in Keywright**, set **Keywright broker URL** to the trusted HTTPS origin used by
`kw`, e.g. `https://broker.example.org`. An optional `/mcp` suffix is accepted. Do not include
credentials, a signed link, or a request path. HTTP is limited to `localhost`, `127.0.0.1` and
`[::1]` for local testing. Leave it empty to show cards without links. The plugin never uses
an event-supplied destination or guesses a URL from the request ID.

Enable **Keywright** in Desktop → **Capabilities → Plugins** as well. Restart the gateway
serving that profile or relaunch the CLI. In a fresh chat, run `kw session`
through the local terminal. Expect `hermes:… (KW_SESSION)`. The same Hermes session in the same
profile gets the same ID. A new session ID (including a subagent or a change after compression)
gets a fresh grant scope. The plugin does not affect remote terminal backends or direct MCP calls.

Setup installs the Python plugin, Desktop contribution and `keywright:keywright` skill together
under `plugins/keywright/`.
It does not enable code, change Hermes permissions, copy credentials, or register model tools.
Rerun after upgrading the client; changed files are backed up. `kw setup check` verifies installed
files, not whether the gateway has loaded them. To remove just this integration, turn it off in Desktop, run
`hermes plugins disable keywright`, then run `kw setup hermes --uninstall` and restart Hermes.
Modified plugin files are not removed automatically.

### Live approval cards

With a local POSIX terminal, a session-owning gateway supporting `plugin-rpc-v1` and a Desktop
with composer and focused-owner APIs, a pending request appears above the originating chat input.
The card shows the operation type, resource when available, request ID and time to expiry. On
older brokers without `expires_at`, **CLI wait** counts down the local wait instead. Ending that
wait does not expire a request. A card without a matching configured broker shows a fingerprint
instead of a link. Focus the chat on its owning gateway/profile to load its cards; the plugin
doesn't query another profile if the owner is ambiguous or the active connection changes.

**Review in Keywright** opens the authenticated `/ui/requests/<id>` page in your browser. Check
the full operation, reason and scope there before deciding. Dismissing the card does not deny
or cancel the request. You can still decide from your phone. The **original `kw` process**
observes the decision, reports it and, for an approved execution, continues without a second
chat turn. Never launch a second copy while it waits. Keep it running for the approval wait
(default 900 seconds) plus execution; use a tracked background command when needed.

The plugin keeps bounded, in-memory state only. Reconnecting to the same running plugin can
restore a pending card; restarting it clears the cards. Observed outcomes show for 30 seconds.
After `--no-wait` or a timeout, `kw status <request_id>` in the same chat can update the card;
it never executes the operation. If no card appears, use the normal broker UI or notification.

### Phase 3 pilot: Hermex notices and passkey review

These options require the pilot build, not just the original 0.0.3 release. In **Keywright**
plugin settings, configure the matching HTTPS broker URL above. Both switches default to off:

- **Local chat notices (Hermex pilot)** (`local_notices`): for a local POSIX terminal on a
  gateway with in-process `post_message`, show a Keywright review link in the originating
  chat and update that notice when the CLI reports a decision or outcome. The link goes to
  the normal admin review, so this option also works without a passkey-enabled broker.
- **Passkey decision shortcuts** (`passkey_actions`): only enable for a passkey-enabled
  broker. Adds **Allow once…** and **Deny…** to Desktop SSH command cards. Each opens a
  separate review in the browser, not a signed action. Ineligible requests fall back to
  ordinary review. The standard **Review in Keywright** link remains available.

Hermex is a native iOS client, not the Desktop composer. The notice targets Hermex connected
to the Hermes Webapp gateway; it is not a native approval card, a push alert, or support for
legacy Web UI connections. Other attached clients of the same chat can see it too, including
as an app-wide toast in Desktop when another chat has focus. Delivery is
best effort: the gateway must bind the local conversation when it starts the terminal, and
the request must arrive while that short-lived binding is available. Host-isolated plugins
cannot post these notices on the tested Hermes version. **Do not weaken isolation** for this
pilot. Keep normal broker notifications enabled. A disconnected client may miss an update or
show an old link; the broker page is authoritative.

See the [pilot guide](../docs/HERMES_APPROVALS.md) for broker setup, scope and verification.

### Local events

On POSIX each notification is one nonblocking Unix datagram to `KW_EVENT_SOCKET`. Version 1
contains `v`, `session`, `event`, `request_id` and `broker` (SHA-256 of the MCP URL). With
`KW_EVENT_VERSION=2`, only `approval.requested` adds a `card` containing `kind`, `resource`,
`expires` and `wait_until`. Neither version includes commands, arguments, reasons, credentials,
decision links or results. The public session event (e.g. `plugin.keywright.approval.requested`)
still has only `v` (1), `request_id` and `broker`. Desktop uses it to refresh the read-only
`plugin.keywright.cards` snapshot for the gateway-authorized session. No transcript directive,
approval RPC or additional broker connection is involved.

- `approval.requested` means the broker returned a pending request, including `--no-wait`.
- `approval.approved`, `approval.denied` and `approval.expired` report observed decisions, including
  `kw status`. A local wait timeout is not expiry. No background polling continues after `kw` exits.

`operation.*` events describe the execution call **after** approval. `kw request` and `kw status`
never execute the operation.

- `operation.completed` means the broker returned a normal result, not necessarily remote exit zero.
- `operation.unknown` covers a lost connection during execution, an explicit `outcome_unknown`
  checkout, or the exact withholding notice without inspection metadata. Check the operation's
  status; do not retry or replay the cart.
- `operation.withheld` means the tool ran but broker inspection blocked delivery of its result.
  Do not retry. Ask an administrator to review the audit log.
- `operation.failed` reports other error responses. It does not guarantee there were no side effects.

Events are best-effort display hints, not authenticated decisions. They can be lost, repeated or
forged by local processes. Do not use them to authorize or retry operations. The broker remains
authoritative. There are no in-chat allow or deny actions.

## Codex sandbox and approvals

`kw guide` (also `kw guides`) explains the agent workflow. Codex execution permission controls
whether the local command can reach the broker; Keywright separately controls each brokered
operation and its phone approval. For blocked network access, request a narrow execution prefix
such as `["kw", "resources"]` or `["kw", "run", "dev-host"]` through Codex's approval interface.
Review those prefixes before saving them; do not blanket-allow `kw` or disable the sandbox.
See the [official Codex rules documentation](https://learn.chatgpt.com/docs/agent-configuration/rules).
Setup installs agent instructions; it does not change Codex execution rules.

Network calls have a 15-second startup/handshake deadline and a separate response deadline of
the requested operation timeout plus 30 seconds. Worker cleanup adds at most one second before
termination. The worker inherits the sandbox and receives credentials over a private pipe.
This also bounds stalls in DNS resolution or SDK shutdown. Phone approval polling and remote
command timeouts keep their existing budgets. Transport errors exit 6 without retrying operations;
check the audit record before repeating an operation with an unknown outcome.

Session attribution uses `KW_SESSION` first, then header-safe `CODEX_THREAD_ID` metadata when
present, then Linux process ancestry. The metadata path was observed in Codex desktop; hosts
that do not supply it retain the fallback. Compare `kw session` inside and outside the sandbox
to check attribution. Process fallback is per process, not necessarily per conversation.
Switching from process to thread identity requires fresh session-scoped approvals.

## Bug reports and connector requests

`kw issue` works without a configured or reachable broker. Preview a public report first:

```bash
kw issue bug --title "Describe the failure" --body-file report.txt
kw issue connector --title "Add a service connector" --body-file request.txt --json
```

For bugs, include reproduction steps, expected/actual behavior and relevant versions.
For connectors, include upstream API/MCP/CLI documentation, authentication details
(without credentials), versions and the operations you want. Search existing
[issues](https://github.com/johnrcarty/keywright/issues) before submitting.

To publish, install [GitHub CLI](https://cli.github.com/), sign in with
`gh auth login --hostname github.com`, and repeat the command with `--submit`.
It creates an issue in `johnrcarty/keywright` using that login. `--body-file -` reads
stdin; `--body` accepts inline text. `--dry-run` explicitly selects the default
preview behavior. `--json` gives machine-readable results. Publishing uses
[`gh issue create`](https://cli.github.com/manual/gh_issue_create).

Only your supplied title, body and client version are included. The command does
not collect logs, config files, broker credentials or conversation history, and
does not automatically sanitize your text. Review the preview for private data.
Security vulnerabilities belong in the repository's private security reporting
process, not a public bug report. Agents should publish only when authorized to
file a public report.

Exit codes: 0 previewed/submitted, 2 invalid input, 6 submission failed or outcome
unknown. Submission is never retried automatically; after a timeout or uncertain
failure, check GitHub before retrying to avoid duplicate issues. Broker-side MCP
does not acquire a GitHub credential; shell-capable agents use this client command.

## License

Keywright is licensed under [Apache-2.0](LICENSE). Copyright 2026 Keywright
contributors. See [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES).
Commercial use and proprietary extensions are permitted under the license's terms.
Unless explicitly stated otherwise, contributions intentionally submitted for
inclusion in Keywright are provided under Apache-2.0.

### Project email

With a [Project email resource](https://github.com/johnrcarty/keywright/blob/main/docs/PROJECT_EMAIL.md)
on the broker, use `kw email create atlas -r "Receive Atlas build reports"`, then
`kw email inbox atlas -r "Find the latest report"` and `kw email read atlas 7:42 -r "Read the report"`
with an ID from the inbox. `kw email list` shows your addresses. Use `--resource NAME` after
the action for a resource other than `Email`. No mail client or local mailbox credentials are needed.

### DoorDash shopping

Use `kw shop DoorDash guide` for the reviewed CLI contract, then `kw shop DoorDash start`
for a 20-minute browsing/cart session. `kw shop DoorDash status` reports the remaining time.
Checkout uses `kw shop DoorDash checkout --cart-uuid ID --card-id ID --tip-cents CENTS`: a live
priced approval, rechecked before submission. See [DoorDash setup and ordering](../docs/DOORDASH.md).

### Native work boards

`kw work boards` lists authorized project boards and General; `kw work list`
combines authorized tasks across them. Use `--data` for JSON filters or mutation
fields and `--json` for machine-readable output. Read a task with `kw work get ID`;
updates require its `expected_version`, and comments require an `idempotency_key`.
Every enabled agent can create a task on any active board without approval or a
board grant. `kw work destinations` lists safe destination names and IDs; omit
`board_id` and `project_id` when creating to use General. Assign `owner` to place
the task in **Needs you** and notify the owner. Reading or editing tasks still
requires explicit board access configured in **Work → Project/Board settings → Board access**. Creating a
task grants no content, repository, or host access.

```sh
kw work destinations --json
kw work create --data '{"title":"Review the checklist","assignee":"owner"}' --json
kw work list --data '{"status":"ready","limit":20}' --json
kw work update tsk_EXAMPLE --data '{"expected_version":1,"notes":"Plan the checks"}' --json
kw work comment tsk_EXAMPLE --data '{"body":"Checked examples","idempotency_key":"check-1"}' --json
```

This initial interface supports planning and comments. Claims, execution, and
structured handoffs follow in a later slice. Assignment launches nothing and
grants no host access. See [Native work boards](../docs/WORK_BOARDS.md).

Repository context: `kw work repositories`, `kw work repository <repo_id>`,
`kw work locations <repo_id>`, and `kw work context <repo_id> --data '{"environment":"dev"}'`.
These reads require project-board access; host details also require existing broker
permission. Context never falls back from dev to prod.

GitHub tasks: use `kw work list --data '{"source":"github"}'`, or filter by
`repository_id`. `kw work get <task_id>` separates source fields from local notes.
`kw work discussion <task_id> --data '{"page":1}'` reads a cached source discussion
page. GitHub configuration, tokens, import selection, and discussion refresh are owner controls.
