# Copilot Flock 4.0.0 Release Notes

**Release:** `4.0.0` (`FLOCK_PROTOCOL_VERSION = 40`, `MIN_COMPATIBLE_PROTOCOL_VERSION = 36`)  
**Scope:** Multi-flock routing and explicit context, Sharing Control Panel, membership-scoped tool-free Operational Responder and receipt smoke test, GUID-bound whole-flock deletion with permanent name reservation, two-way isolated temporary support relay, 3-axis delivery truth and offline queue reliability, restart-free credential refresh, and 100% backwards compatibility with `3.6.1`.

Copilot is the interface for every Flock workflow—describe what you want in plain English rather than typing manual CLI commands.

---

## What's New in 4.0.0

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
- **100% backwards compatible with `3.6.1`:** Preserves additive state schemas (`flock-registry.json` `schema: 1`, `broker-free.json` `schema: 34`, envelope `header.v: 34`), classifies `protocolVersion: 36` peers as `compatible_legacy_36`, and preserves verified-GitHub-ID broker voucher enforcement.
