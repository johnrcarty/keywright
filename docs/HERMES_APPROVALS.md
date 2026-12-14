# Hermes and Hermex approval pilot

The person who owns the broker makes the decision. The plugin can show a notice or open a
review; it cannot authorize an operation. The original `kw` process waits as usual. If the
process has exited, opening a review does **not** restart it.

## Choose a surface

| Surface | While `kw` waits | Human confirmation |
| --- | --- | --- |
| Hermex with a compatible Hermes Webapp connection | Optional local host notice with one unsigned review link | Open Keywright, sign in if needed and review the request. Choose a standard decision or review a passkey decision. |
| Hermes Desktop / browser Webapp with the composer plugin | Existing card and optional **Allow once…** and **Deny…** shortcuts for SSH commands | The shortcuts open the selected review on the broker. Check the details and choose the passkey button. |
| Other clients, unavailable gateway features or disabled plugin | Use the usual Keywright notification or admin dashboard | No change to existing approval methods. |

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
3. For passkey confirmation, install the optional `passkeys` extra with the pilot server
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
5. Only after configuring that broker, optionally enable **Passkey decision shortcuts**
   (`passkey_actions`) for Desktop. The client cannot tell whether a device is paired or
   a command has flags. The broker checks eligibility, offers registration or redirects
   to ordinary review. Leave the option off on older brokers. Standard review remains
   available; this pilot is not a requirement for all administrators to use a second factor.

## What is bound to a confirmation

The pilot accepts only one unflagged SSH command with a known target, explicit account
and no wildcard classification. Check the displayed SSH host and port as well as the
resource alias. Commands outside printable ASCII use standard review. No batches,
pattern-only requests, output captures, file transfers, purchases,
leases, timed, session or permanent grants. Confirming **once** uses the existing broker
semantics: each missing permission is good once for this agent and exact operation. When
the request has a session ID, the grant can only be consumed in that session. It is not
reserved to a particular process. **Deny** uses the normal denial cooldown.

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
- Run `python -m pytest -q tests/test_approval_devices.py client/tests/test_hermes.py`
  with the development dependencies and `node --test client/tests/hermes_desktop.mjs`.
  With Playwright and Chromium installed, set `KW_TEST_CHROMIUM=chromium` for the mobile
  viewport and virtual authenticator test. Browser requests are intercepted by the test
  server; the test does not contact a live broker or a real authenticator.
- For a supervised phone test on a test broker, use one **request-only** `kw request`
  for an ungranted test pattern, keep the originating chat open and a second chat separate,
  and verify that only the first shows an unsigned link to the expected host. Deny at the
  broker and check that the same notice updates. This tests delivery, not passkey eligibility:
  test passkeys separately with an exact command against a disposable target.
