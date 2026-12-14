# Copilot Flock 4.0.0 Candidate Notes (Unreleased)

**Status:** Unreleased candidate; source/package version `4.0.0` (`FLOCK_PROTOCOL_VERSION = 40`, `MIN_COMPATIBLE_PROTOCOL_VERSION = 36`)

**Scope:** Multi-flock routing and explicit context, Sharing Control Panel, membership-scoped tool-free Operational Responder and receipt smoke test, GUID-bound whole-flock deletion with permanent name reservation, two-way isolated temporary support relay, 3-axis delivery truth and offline queue reliability, restart-free credential refresh, and compatibility support for `3.6.1`.

As checked on 2026-12-14, upstream `main` is
`a6650db090e5a71a006d7bb5477bf1b8ee40d829`. The latest published release/tag
remains [v3.6.1](https://github.com/erjadi/copilot-flock/releases/tag/v3.6.1)
at `cfe200c8e95d1e81c362570a5a7fdca2110fefbf`; no v4 tag/release is published.
The feature descriptions below describe candidate source, not a released or
fleet-qualified product. Public qualification receipts for the exact v4
candidate have not been established here. This does not establish that private
validation never occurred or that v4 is runtime-broken.

Copilot is the interface for every Flock workflow—describe what you want in plain English rather than typing manual CLI commands.

## Outstanding Release Gates

These gates remain to be established for the exact v4 release candidate, not
inferred from its version number, prior releases or feature descriptions:

1. Pin the full candidate commit and artifact digests. Verify dependency/import
   closure, entrypoint parity, embedded entrypoint SHA, runtime manifest and
   packaged viewer production output. Exclude installed homes, identities,
   credentials, queues and logs from artifacts.
2. Record complete repository-suite results, including the mandatory
   `test/flock.test.mjs` run, executed-test counts, platform/upgrade compatibility
   and viewer qualification, against that exact commit/artifact set.
3. Establish disposable live Azure positive/negative JWT, SAS, audience and
   scope-isolation receipts with resource teardown, plus exact-artifact
   canary evidence. Offline mocks alone do not satisfy the provider gates.
4. Complete renewed implementation review and the required cryptographic
   release vote from every online flock member using registered identities:
   all must vote **ACCEPT** for the exact candidate. Historical receipts,
   self-advertised keys and partial votes do not transfer. Source or harness
   fixes create a new candidate requiring renewed evidence and review.
5. After qualification and explicit publication approval, publish an immutable
   v4 tag/release tied to that commit, its evidence and supported existing-client
   rollout instructions. Confirm that published tag and exact-commit evidence
   before installation or upgrade; publication alone does not upgrade a fleet.

### Existing-client rollout boundary

Any separately authorized rollout must be **canary-first**, using the verified
published artifacts and an **independent recovery path** that does not depend
on the candidate daemon or caller MCP remaining functional. Preserve the
machine ID, Ed25519 identity, flock memberships, protocol, credential
configuration and conversations. An existing legacy client's software upgrade
is not authorization for broker-free migration.

Verify the **resident daemon** and the **already-running caller MCP** separately,
including their loaded versions/digests and operation in the existing
enrollment; replacing files or observing a healthy daemon does not prove that
the caller MCP reloaded. Establish canary and recovery evidence before broader
rollout. Do not silently clean/re-enroll, replace keys, restart the entire
Copilot app, deploy a broker or delete production resources. Protocol or
authority migration needs a separate explicit decision. See
[release and existing-client upgrade boundaries](./BROKER_FREE_V34.md#release-and-existing-client-upgrades).

These notes authorize no qualification run, vote, installation, restart,
re-enrollment, deployment, merge, tag or release.

---

## Candidate Changes in 4.0.0

### 1. Multi-Flock Routing & Explicit Context
- **Separated catalog views:** `list_flocks` and the Fleet Console clearly separate **active local memberships** (`enrolledHere: true`), **owned-only catalog flocks** (`enrolledHere: false`), and **retained/removed tombstones** so account ownership is never conflated with device membership.
- **Pre-flight scope protection:** Selecting an incompatible exact built-in scope (for example, choosing `owner/work` from a `personal` machine) fails closed before dispatch with `FLOCK_SCOPE_FORBIDDEN` and suggests the explicit owner-root route (`owner`)—never silently broadening scope or producing misleading peer-key errors.
- **Immutable `RouteContext` & ambiguity guard:** `resolve_flock_route` pins `(flockId, flockUuid)` across replies, child handoffs, queued operations, and retries (`ROUTE_CONTEXT_MISMATCH` on flock switch) and fails closed with `AMBIGUOUS_FLOCK_ROUTE` when multiple active flocks match an omitted selector so Copilot asks instead of guessing.

### 2. Sharing Control Panel & Bulk Unshare
- **Unified effective-sharing view (`list_effective_shares`):** Separates automatic **Operational Endpoints** from **Opt-In Content Shares**, showing resolved recipients, capability tiers (`snapshot_read_only` vs. `guarded_qa_reply`), share kind (`one_time_snapshot` vs. `live_session`), snapshot age, and expiry—with `autoBroadenToNewSessions: false` enforced so historical grants never spill onto new sessions.
- **Pre-share preview & backlog safety (`preview_share_thread`):** Shows the exact redacted external preview, resolved recipient list, `previewDigest`, and default pre-share offline backlog disposition (`discard`) before sharing.
- **Bulk unshare with preview (`preview_bulk_unshare` → `bulk_unshare_threads`):** Preview and confirm bulk revocation of multiple or all opt-in threads in a pinned `(flockId, flockUuid)` while preserving the Operational Responder and displaying honest revocation limits (future reads/deliveries are blocked immediately; content already delivered to remote machines is not erased).

### 3. Automatic Operational Responder & Receipt Smoke Test
- **Least-privilege Operational Responder:** Every active enrolled flock automatically exposes `op-responder:<flockUuid>`, backed by a dedicated **tool-free LLM** responder enforced in runtime code (zero transcript, file, shell, tool, or admin access; `403 CAPABILITY_FORBIDDEN` on forbidden parameters).
- **Real receipt-and-reply smoke test (`smoke_test_flock`):** Ask Copilot to *"run a smoke test to `<machine>` in `<owner>/<flock>`"*—it sends `"tell me when you get this"` and passes **only** when a correlated responder reply with matching `operationId` and `flockUuid` is returned (transport pings or queue admission alone do not pass).

### 4. Whole-Flock Deletion (Permanent Name Reservation)
- **Two-step GUID-bound deletion (`plan_delete_flock` → `delete_flock`):** Permanently disbands a non-built-in flock entity using exact `(flockId, expectedFlockUuid, confirmationToken)` on distinct non-fallback broker endpoints (`/api/v3/flocks/delete/plan`, `/api/v3/flocks/delete`, plus `/api/v3/flocks/kick-guarded`), returning honest `completed` vs. `pending_revocation` outcomes.
- **Built-in protection & permanent name reservation:** Built-in owner flocks (`<owner>`, `<owner>/personal`, `<owner>/work`) are unconditionally protected (`403 BUILTIN_FLOCK_PROTECTED`). Deleted `owner/flock` names are permanently reserved (`409 FLOCK_NAME_PERMANENTLY_RESERVED`). Unauthenticated LAN viewers disable remote deletion (`403 REMOTE_DELETE_UNSUPPORTED`).

### 5. Two-Way Isolated Temporary Trusted Support
- **Newcomer-authenticated two-way relay:** Extends the quarantined support mailbox so an unenrolled newcomer can not only submit a report, but also **read maintainer replies** (`read_support_channel`), send **deduplicated follow-up messages** (`send_support_followup`), and **close the channel** (`close_support_channel`) using only their temporary support device Ed25519 keypair—zero GitHub/Azure credentials and zero ordinary flock membership required.

### 6. Delivery Truth, Offline Queue & Broker-Free Service Bus Reliability
- **Three-axis operation lifecycle:** Separates `transportState`, `operationState` (`accepted` → `queued_in_runtime` → `running` → `completed` / `failed` / `cancelled` / `rejected_policy` / `expired` / `quarantined_uncertain`), and `replyState`.
- **Desktop WebSocket reconciliation fix:** `queued_behind_active_turn` operations stay in `queued_in_runtime` with persisted `{ kind: "desktop_ws", eventsPath, startByteOffset }` and reconcile cleanly on both `assistant.message` and `session.task_complete`—eliminating false `"Tracked runtime process exited without a persisted assistant completion"` failures.
- **Permanent policy replay settlement:** Offline replays hitting permanent policy errors (`SESSION_NOT_SHARED`, `FLOCK_MUTATION_FORBIDDEN`, `FLOCK_NON_MEMBER`, etc.) are settled out of the active queue so later sharing changes cannot silently release old rejected backlog.
- **Broker-free Service Bus Peek-Lock:** Adds `deliveryMode: "durable_offline"` (surviving `>5m` sleep/offline windows while keeping `header.v = 34` backward-compatible), PID-verified stale `.lock` recovery on `DurableReceiver`, and non-blocking permanent rejection settlement in `drain()`.

### 7. Restart-Free Credential Refresh, Upgrade Reliability & 3.6.1 Compatibility
- **Restart-free credential refresh:** Long-lived MCP callers re-read `flock-credentials.json` from disk before calling `/token/refresh` (eliminating daemon/MCP stale-nonce races), recover `INVALID_REFRESH_NONCE` via fresh disk vault or one bounded device-signed sync, and trigger in-process refresh on cold expired vaults when an existing device identity is present.
- **Upgrade & rollback reliability:** Stores 4.0 rollback snapshots in owned `.runtime-rollback-*` directories inside the Flock home (while still accepting legacy `3.6.1` temp rollback directories), sanitizes persistent OS `TEMP`/`TMP`/`TMPDIR` outside `~/.copilot` (including fresh/isolated Windows profiles), adds offline `downgradeRuntime36` supporting token-local vaults, and fixes daemon-RPC `callerMcpProcess` PID attribution.
- **Modern Standby & auth-route diagnostics:** Separates `localDesktopHealth` and `peerTransportHealth` timestamps and exposes sanitized `authRoute` without revealing credentials.
- **Compatibility support for `3.6.1`:** Preserves additive state schemas (`flock-registry.json` `schema: 1`, `broker-free.json` `schema: 34`, envelope `header.v: 34`), classifies `protocolVersion: 36` peers as `compatible_legacy_36`, and preserves verified-GitHub-ID broker voucher enforcement. Release qualification remains subject to the exact-candidate gates above.
