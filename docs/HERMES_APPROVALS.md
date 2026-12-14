# Hermes and Hermex approval pilot

The person who owns the broker makes the decision. The plugin can show a notice or open a
review; it cannot authorize an operation. The original `kw` process waits as usual. If the
process has exited, opening a review does **not** restart it.

## Choose a surface

| Surface | While `kw` waits | Human confirmation |
| --- | --- | --- |
| Hermex with a compatible Hermes Webapp connection | Optional local host notice with one unsigned review link | Open Keywright, sign in if needed and review the request. Guarded approvals require your passkey. |
| Hermes Desktop / browser Webapp with the composer plugin | Existing card and optional **Allow once…** and **Deny…** shortcuts for eligible requests | The shortcuts open the selected review on the broker. Check the details and choose the passkey button. |
| Other clients, unavailable gateway features or disabled plugin | Use the usual Keywright notification or admin dashboard | The broker enforces the same guard, independent of the client. |

Hermes tool execution permission is a separate question. Neither replying in chat nor
visiting a link, dismissing a notice or receiving an event approves or denies access.
No broker credential or signed action goes to the plugin. Session notices contain the
broker origin and request ID; updates contain the ID and outcome, not the command, reason,
arguments or results. Treat all notices as untrusted hints, even from a local process.

## Opt in independently

1. Use a **disposable** broker and the client from this branch. Follow the
   [Hermes installer instructions](../client/README.md#hermes-agent) on the gateway host.
   Set `broker_url` to the bare HTTPS origin of **Keywright**, not the Hermes Webapp.
   For example, the event fingerprint for `https://broker.example.org` must match the
   CLI endpoint `https://broker.example.org/mcp` exactly.
2. For a review notice, turn on **Local chat notices (Hermex pilot)** (`local_notices`).
   This requires no broker changes for an existing authenticated request page. It does
   not require installing a Desktop extension on a phone. Restart the gateway that owns
   the profile when changing the plugin. Use a fresh local chat and verify `kw session`
   reports `hermes:… (KW_SESSION)`. Do not copy session IDs between chats.
3. For passkey confirmation, install the optional `passkeys` extra on the broker
   (from a checkout, install `./client` and `.[passkeys]` together). This does **not**
   add the extra to standard container images. Set `KW_APPROVAL_ORIGIN` on that broker
   to its exact canonical HTTPS origin, e.g. `https://broker.example.org`, with no path,
   trailing slash or explicit default port. Preserve the external Host and scheme through
   a trusted reverse proxy. Leave it unset to disable the endpoints. No origin is derived
   from a notification, a request header or the editable public URL.
4. On a device **outside the agent's control**, open that trusted broker, sign in as an
   administrator, and use **Settings → Manage approval passkeys → Register a passkey**.
   Use a browser with WebAuthn JSON support and an authenticator that verifies the user.
   The broker stores public credential data, not a biometric or private key. A passkey
   may sync; revocation disables all copies of that credential for future decisions,
   not previously issued grants. Revoke those separately. Registration is not device
   attestation and does not make the normal admin session safe to share with the agent.
5. In **Manage approval passkeys → Require a passkey by connection**, enable only the
   connections you want to protect. The list includes SSH hosts, MCP servers (including
   built-in adapters) and LLM gateways. Every new and upgraded connection starts **off**.
   Use **Disable** on that same page to return to ordinary approvals. This is an audited
   administrator setting, not protection against someone who controls broker administration.
6. Optionally enable **Passkey decision shortcuts** (`passkey_actions`) on Desktop. This
   only changes navigation. The broker decides which choices are available. For example,
   **Allow once…** cannot issue an LLM lease; choose a duration on the request page instead.
   Leave shortcuts off on older brokers. No client change is necessary for enforcement.

## What the connection guard protects

- A new positive **access request decision** involving any guarded resource requires a
  verified passkey, even for requests already pending when you enable the setting. Select
  the normal scope and duration, choose **Review with passkey**, check the confirmation
  and explicitly confirm. Mixed requests and captures are reviewed together. Ordinary
  allow forms, signed links, phone actions and Jev auto-approval cannot substitute for it.
  You can still deny without a passkey. Revoking the last credential or unsetting the
  approval origin does **not** disable the guard: approval stays blocked until restored.
- This is not a prompt before every use. Existing grants, standing rules and open
  defaults still apply. An administrator can still edit resource settings and policy
  rules separately. To ask for each operation, also use **Ask for approval**, remove
  existing allows and choose exact, one-use approvals. Existing denials, hazard limits
  and purchase checks still apply. Shopping access does not approve a priced order.
- On a guarded LLM gateway, an active lease still works until expiry or revocation.
  **Every new lease** requires passkey approval, even when a rule or open default
  ordinarily allows a key to be minted automatically. Review the models, duration
  and per-lease limits. Requests using that lease do not prompt again. If a client
  lists models before requesting one, ask for the model first; listing cannot mint
  an unconfirmed key. No real provider or gateway key is exposed to the agent.

## What is bound to a confirmation

On **unguarded** resources the optional passkey shortcut remains limited to one
unflagged, printable ASCII SSH command with a known target, explicit account and no
wildcard classification. Other requests retain standard review. On guarded resources,
check the destinations, selected duration and **exact operation vs. listed patterns**.
A pattern can cover other arguments. A standing allow can suppress future prompts.
**Allow once** means each missing permission is good once; when the request has a
session ID the one-use grant can only be consumed in that session, not necessarily by
the original process. **Deny** uses the normal denial cooldown.

The signed challenge lasts 60 seconds. The broker checks the admin cookie, pinned origin,
request, choice, reviewed revision, active credential, user presence and verification.
A changed request or target, a revoked credential or an earlier decision invalidates the
open review. The normal decision path enforces policy and records the winning decision.
As with other exact grants, after issuance the target is the configured resource identity,
not a frozen network address. Revoke outstanding access before repointing a resource.
The plugin never executes the operation. If an outcome is unclear, check the request
and audit before considering any retry. `kw status` only observes.

## Compatibility and test boundaries

- The [Hermex chat router](https://github.com/chigkim/hermex/blob/c6ffcabdb1bb964383d04f7f22577ac0866821ed/HermesMobile/Features/Chat/HermesChatTurnCoordinator.swift#L1075-L1079)
  and [host notices](https://github.com/chigkim/hermex/blob/c6ffcabdb1bb964383d04f7f22577ac0866821ed/HermesMobile/Features/Chat/HermesChatRequests.swift#L546-L668)
  support `notification.show`, keyed updates and HTTP(S) link detection. That is not a
  renderer for `plugin.keywright.*`. No native Keywright buttons, background iOS push
  or legacy Web UI support are implied. A real phone still needs a foreground test.
- On Hermes `2e0157dd`, `post_message` can deliver a keyed notice in-process. Hosting
  the plugin in isolation does not provide that handle. Do not change isolation for this
  pilot. Only a gateway-bound local conversation may be used; the plugin keeps at most
  32 recent local routing contexts for 60 seconds. If the gateway changes its context
  representation or the viewer/segment does not match, the notice is skipped. Keep the
  normal notification channel available. A timeout, disconnect, unload or missing update
  can leave a stale notice. Check the broker for current status. Delivery is scoped to
  the originating session, not to a particular viewer: an attached Hermes Desktop may
  show the notice as an application-wide toast even while another chat has focus.
- Run `python -m pytest -q tests/test_approval_devices.py tests/test_passkey_guard.py client/tests/test_hermes.py`
  with the development dependencies and `node --test client/tests/hermes_desktop.mjs`.
  With Playwright and Chromium installed, set `KW_TEST_CHROMIUM=chromium` for the mobile
  viewport and virtual authenticator test. Browser requests are intercepted by the test
  server; the test does not contact a live broker or a real authenticator.
- For a supervised phone test on a test broker, use one **request-only** `kw request`
  for an ungranted test pattern, keep the originating chat open and a second chat separate,
  and verify that only the first shows an unsigned link to the expected host. Deny at the
  broker and check that the same notice updates. This tests delivery, not passkey eligibility:
  test passkeys separately with an exact command against a disposable target.
