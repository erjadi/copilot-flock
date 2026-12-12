import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { atomicJson, inspectProcess, redactDiagnosticText } from "./flock-lifecycle.mjs";

export function noninteractiveCredentialEnv(env = process.env) {
  const result = { ...env, GIT_TERMINAL_PROMPT: "0", GCM_INTERACTIVE: "Never",
    GIT_ASKPASS: "", SSH_ASKPASS: "", GH_PROMPT_DISABLED: "1", GCM_GUI_PROMPT: "0" };
  delete result.NODE_OPTIONS;
  delete result.NODE_PATH;
  return result;
}

// The worker cannot invoke a helper until its parent has assigned the Windows job.
const CREDENTIAL_WORKER = `
  let input = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", chunk => input += chunk);
  process.stdin.on("end", () => {
    const request = JSON.parse(input);
    const result = require("node:child_process").spawnSync(request.file, request.args, {
      input: request.input, encoding: "utf8", windowsHide: true,
      timeout: request.timeoutMs, maxBuffer: 65536, stdio: ["pipe", "pipe", "pipe"]
    });
    process.stdout.write(JSON.stringify({
      ok: !result.error && result.status === 0, stdout: result.status === 0 ? result.stdout : "",
      code: result.error?.code || (result.status === 0 ? null : "CREDENTIAL_HELPER_FAILED")
    }));
  });
`;

const WINDOWS_CREDENTIAL_JOB = `
$ErrorActionPreference = 'Stop'
$request = [Console]::In.ReadToEnd()
$config = $request | ConvertFrom-Json
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class FlockCredentialJob {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  public static extern IntPtr CreateJobObject(IntPtr attributes, string name);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool SetInformationJobObject(IntPtr job, int type, IntPtr info, uint length);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
}
'@
$job = [FlockCredentialJob]::CreateJobObject([IntPtr]::Zero, $null)
if ($job -eq [IntPtr]::Zero) { throw 'Credential containment unavailable' }
$child = $null
try {
  $size = if ([IntPtr]::Size -eq 8) { 144 } else { 112 }
  $info = [Runtime.InteropServices.Marshal]::AllocHGlobal($size)
  try {
    for ($i=0; $i -lt $size; $i++) { [Runtime.InteropServices.Marshal]::WriteByte($info, $i, 0) }
    [Runtime.InteropServices.Marshal]::WriteInt32($info, 16, 0x2000)
    if (-not [FlockCredentialJob]::SetInformationJobObject($job, 9, $info, $size)) { throw 'Credential containment unavailable' }
  } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($info) }
  $start = New-Object Diagnostics.ProcessStartInfo
  $start.FileName = $config.node
  $start.Arguments = '-e "eval(Buffer.from(''${Buffer.from(CREDENTIAL_WORKER).toString("base64")}'',''base64'').toString())"'
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardInput = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  $child = New-Object Diagnostics.Process
  $child.StartInfo = $start
  if (-not $child.Start()) { throw 'Credential worker unavailable' }
  if (-not [FlockCredentialJob]::AssignProcessToJobObject($job, $child.Handle)) {
    $child.Kill()
    throw 'Credential containment unavailable'
  }
  $output = $child.StandardOutput.ReadToEndAsync()
  $errors = $child.StandardError.ReadToEndAsync()
  $child.StandardInput.Write($request)
  $child.StandardInput.Close()
  $finished = $child.WaitForExit([int]$config.timeoutMs)
  [void][FlockCredentialJob]::CloseHandle($job)
  $job = [IntPtr]::Zero
  if (-not $finished) {
    [Console]::Out.Write('{"ok":false,"code":"ETIMEDOUT"}')
    return
  }
  if ($child.ExitCode -ne 0) { throw 'Credential worker failed' }
  [Console]::Out.Write($output.Result)
} finally {
  if ($job -ne [IntPtr]::Zero) { [void][FlockCredentialJob]::CloseHandle($job) }
  if ($null -ne $child) { $child.Dispose() }
}
`;

export function runCredentialHelperSync(file, args, {
  input = "", timeoutMs = 8000, env = process.env, platform = process.platform,
  run = spawnSync, kill = process.kill,
} = {}) {
  const request = JSON.stringify({ node: process.execPath, file, args, input, timeoutMs });
  const windows = platform === "win32";
  const result = run(windows ? "powershell.exe" : process.execPath,
    windows ? ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(WINDOWS_CREDENTIAL_JOB, "utf16le").toString("base64")]
      : ["-e", CREDENTIAL_WORKER], {
      input: request, encoding: "utf8", windowsHide: true, detached: !windows,
      timeout: timeoutMs + (windows ? 12000 : 1000), maxBuffer: 65536,
      env: noninteractiveCredentialEnv(env), stdio: ["pipe", "pipe", "pipe"],
    });
  if (!windows && result.pid) {
    try { kill(-result.pid, "SIGKILL"); }
    catch (error) { if (error.code !== "ESRCH") throw error; }
  }
  // Helper stderr/output may contain credentials; only fixed error codes escape.
  if (result.error || result.status !== 0) {
    throw Object.assign(new Error("Noninteractive credential helper failed or timed out"), {
      code: result.error?.code === "ETIMEDOUT" ? "CREDENTIAL_HELPER_TIMEOUT" : "CREDENTIAL_HELPER_FAILED",
    });
  }
  let response;
  try { response = JSON.parse(result.stdout); }
  catch { throw Object.assign(new Error("Invalid credential helper response"), { code: "CREDENTIAL_HELPER_FAILED" }); }
  if (!response.ok) throw Object.assign(new Error("Noninteractive credential unavailable"), {
    code: response.code === "ETIMEDOUT" ? "CREDENTIAL_HELPER_TIMEOUT" : "CREDENTIAL_HELPER_FAILED",
  });
  return response.stdout;
}

const TERMINAL_STATES = new Set([
  "completed",
  "failed",
  "cancelled",
  "rejected_policy",
  "expired",
  "quarantined_uncertain",
]);
const TRANSITIONS = Object.freeze({
  accepted: new Set([
    "delivered",
    "queued_in_runtime",
    "running",
    "completed",
    "failed",
    "cancelled",
    "rejected_policy",
    "expired",
    "quarantined_uncertain",
  ]),
  delivered: new Set([
    "queued_in_runtime",
    "running",
    "completed",
    "failed",
    "cancelled",
    "rejected_policy",
    "expired",
    "quarantined_uncertain",
  ]),
  queued_in_runtime: new Set([
    "running",
    "completed",
    "failed",
    "cancelled",
    "expired",
    "quarantined_uncertain",
  ]),
  running: new Set([
    "completed",
    "failed",
    "cancelled",
    "quarantined_uncertain",
  ]),
  completed: new Set(),
  failed: new Set(),
  cancelled: new Set(),
  rejected_policy: new Set(),
  expired: new Set(),
  quarantined_uncertain: new Set(),
});

function clone(value) {
  return value == null ? value : structuredClone(value);
}

function boundedText(value, max = 4096) {
  const text = String(value || "");
  return text.length <= max ? text : `${text.slice(0, max)}...`;
}

function requesterKey({
  flockId = null,
  requesterMachine,
  requesterSession = null,
  requesterGitHubUser = null,
  requesterPeerId = null,
}) {
  return [
    String(flockId || "").toLowerCase(),
    String(requesterMachine || "").toLowerCase(),
    String(requesterSession || "").toLowerCase(),
    String(requesterGitHubUser || "").toLowerCase(),
    String(requesterPeerId || "").toLowerCase(),
  ].join("|");
}

function redactOperationContent(value, max = 8192) {
  return boundedText(redactDiagnosticText(value), max);
}

function terminateVerifiedProcessTree(identity, inspectProcessFn = inspectProcess, platform = process.platform) {
  if (!identity?.pid || identity.start == null) return false;
  const live = inspectProcessFn(identity.pid);
  if (!live || live.start !== identity.start) return false;
  if (platform === "win32") {
    execFileSync("taskkill.exe", ["/PID", String(identity.pid), "/T", "/F"], {
      windowsHide: true,
      stdio: "ignore",
    });
    return true;
  }
  const rows = execFileSync("ps", ["-eo", "pid=,ppid="], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
  });
  const childrenByParent = new Map();
  for (const line of String(rows).split(/\r?\n/)) {
    const match = line.trim().match(/^(\d+)\s+(\d+)$/);
    if (!match) continue;
    const pid = Number(match[1]);
    const ppid = Number(match[2]);
    const children = childrenByParent.get(ppid) || [];
    children.push(pid);
    childrenByParent.set(ppid, children);
  }
  const descendants = [];
  const visit = (pid) => {
    for (const childPid of childrenByParent.get(pid) || []) {
      visit(childPid);
      descendants.push(childPid);
    }
  };
  visit(Number(identity.pid));
  for (const pid of [...descendants, Number(identity.pid)]) {
    try {
      process.kill(pid, "SIGTERM");
    } catch (error) {
      if (error?.code !== "ESRCH") throw error;
    }
  }
  return true;
}

export class PersistentOperationStore {
  constructor(root, { clock = Date.now, maxOperations = 500 } = {}) {
    this.root = path.resolve(root);
    this.filename = path.join(this.root, "operations.json");
    this.clock = clock;
    this.maxOperations = Math.max(50, Number(maxOperations) || 500);
  }

  read() {
    if (!fs.existsSync(this.filename)) {
      return { type: "copilot-flock-operations-v1", operations: {} };
    }
    const data = JSON.parse(fs.readFileSync(this.filename, "utf8"));
    if (data?.type !== "copilot-flock-operations-v1" || !data.operations) {
      throw new Error("Invalid remote operation state");
    }
    return data;
  }

  save(data) {
    fs.mkdirSync(this.root, { recursive: true });
    const ordered = Object.values(data.operations || {}).sort(
      (a, b) => Number(b.updatedAtMs) - Number(a.updatedAtMs)
    );
    data.operations = Object.fromEntries(
      ordered.slice(0, this.maxOperations).map((operation) => [operation.operationId, operation])
    );
    data.updatedAt = new Date(this.clock()).toISOString();
    atomicJson(this.filename, data);
  }

  admit({
    operationId = crypto.randomUUID(),
    correlationId = operationId,
    action,
    flockId = null,
    requesterMachine,
    requesterSession = null,
    requesterGitHubUser = null,
    requesterPeerId = null,
    cancelOnTimeout = false,
    targetMachine,
    targetSession = null,
    metadata = null,
  }) {
    const data = this.read();
    const existing = data.operations[operationId];
    const ownerKey = requesterKey({
      flockId,
      requesterMachine,
      requesterSession,
      requesterGitHubUser,
      requesterPeerId,
    });
    if (existing) {
      if (
        existing.requesterKey !== ownerKey ||
        existing.action !== action ||
        Boolean(existing.cancelOnTimeout) !== Boolean(cancelOnTimeout) ||
        existing.targetMachine !== targetMachine ||
        existing.targetSession !== targetSession
      ) {
        const error = new Error(`Operation ID "${operationId}" was replayed with different authorization or dispatch parameters`);
        error.code = "OPERATION_REPLAY_CONFLICT";
        throw error;
      }
      return { operation: clone(existing), replayed: true };
    }
    const now = this.clock();
    const operation = {
      operationId,
      correlationId,
      action,
      flockId,
      requesterMachine,
      requesterSession,
      requesterGitHubUser,
      requesterPeerId,
      requesterKey: ownerKey,
      targetMachine,
      targetSession,
      state: "accepted",
      transportState: metadata?.transportState || "realtime_sent",
      replyState: metadata?.replyState || "none",
      inReplyToOperationId: metadata?.inReplyToOperationId || null,
      queueBackend: metadata?.queueBackend || null,
      priorRealtimeAttemptUncertain: Boolean(metadata?.priorRealtimeAttemptUncertain),
      waitState: null,
      cancellationRequested: false,
      cancelOnTimeout: Boolean(cancelOnTimeout),
      createdAt: new Date(now).toISOString(),
      createdAtMs: now,
      updatedAt: new Date(now).toISOString(),
      updatedAtMs: now,
      metadata: metadata ? clone(metadata) : null,
      history: [{ state: "accepted", at: new Date(now).toISOString() }],
    };
    data.operations[operationId] = operation;
    this.save(data);
    return { operation: clone(operation), replayed: false };
  }

  get(operationId) {
    const operation = this.read().operations[String(operationId || "")];
    return operation ? clone(operation) : null;
  }

  transition(operationId, state, detail = {}) {
    const data = this.read();
    const operation = data.operations[operationId];
    if (!operation) throw new Error(`Unknown operation "${operationId}"`);
    if (operation.state === state) return clone(operation);
    if (!TRANSITIONS[operation.state]?.has(state)) {
      throw new Error(`Invalid operation transition ${operation.state} -> ${state}`);
    }
    const now = this.clock();
    operation.state = state;
    operation.updatedAt = new Date(now).toISOString();
    operation.updatedAtMs = now;
    if (detail.processIdentity !== undefined) operation.processIdentity = clone(detail.processIdentity);
    if (detail.result !== undefined) operation.result = clone(detail.result);
    if (detail.error !== undefined) operation.error = redactOperationContent(detail.error, 4096);
    if (detail.deliveryStage !== undefined) operation.deliveryStage = detail.deliveryStage;
    if (detail.runtime !== undefined) operation.runtime = clone(detail.runtime);
    if (detail.transportState !== undefined) operation.transportState = detail.transportState;
    if (detail.replyState !== undefined) operation.replyState = detail.replyState;
    if (detail.inReplyToOperationId !== undefined) operation.inReplyToOperationId = detail.inReplyToOperationId;
    if (detail.queueBackend !== undefined) operation.queueBackend = detail.queueBackend;
    if (detail.priorRealtimeAttemptUncertain !== undefined) {
      operation.priorRealtimeAttemptUncertain = Boolean(detail.priorRealtimeAttemptUncertain);
    }
    if (detail.failureClass !== undefined) operation.failureClass = detail.failureClass;
    operation.history = [
      ...(operation.history || []),
      {
        state,
        at: operation.updatedAt,
        ...(detail.deliveryStage ? { deliveryStage: detail.deliveryStage } : {}),
      },
    ].slice(-24);
    data.operations[operationId] = operation;
    this.save(data);
    return clone(operation);
  }

  markWaitTimedOut(operationId) {
    const data = this.read();
    const operation = data.operations[operationId];
    if (!operation) throw new Error(`Unknown operation "${operationId}"`);
    const now = this.clock();
    operation.waitState = "timed_out_waiting";
    operation.waitTimedOutAt = new Date(now).toISOString();
    operation.updatedAt = operation.waitTimedOutAt;
    operation.updatedAtMs = now;
    data.operations[operationId] = operation;
    this.save(data);
    return clone(operation);
  }

  reconcile(operationId, { inspectProcessFn = inspectProcess } = {}) {
    const operation = this.get(operationId);
    if (!operation || (operation.state !== "running" && operation.state !== "queued_in_runtime")) {
      return operation;
    }
    const isDesktopWs =
      operation.runtime?.kind === "desktop_ws" ||
      operation.deliveryStage === "queued_behind_active_turn" ||
      operation.deliveryStage === "admitted_to_events_jsonl";
    if (operation.processIdentity?.pid && operation.processIdentity.start != null) {
      const live = inspectProcessFn(operation.processIdentity.pid);
      if (live && live.start === operation.processIdentity.start) return operation;
    }
    const eventPath = operation.runtime?.eventsPath;
    const startOffset = Math.max(0, Number(operation.runtime?.startByteOffset) || 0);
    if (eventPath && fs.existsSync(eventPath)) {
      const bytes = fs.readFileSync(eventPath);
      const text = bytes.subarray(Math.min(startOffset, bytes.length)).toString("utf8");
      const events = text.split(/\r?\n/).filter(Boolean).flatMap((line) => {
        try {
          return [JSON.parse(line)];
        } catch {
          return [];
        }
      });
      const completion = [...events].reverse().find(
        (event) => event?.type === "assistant.message" || event?.type === "session.task_complete"
      );
      if (completion) {
        const content =
          completion.data?.content ??
          completion.content ??
          completion.data?.summary ??
          completion.summary ??
          "";
        return this.transition(operationId, "completed", {
          deliveryStage: "assistant_completed_after_reconciliation",
          replyState: operation.replyState === "async_delivered" ? "async_delivered" : "inline_returned",
          result: { completed: true, content: boundedText(content, 16384) },
        });
      }
      if (isDesktopWs && operation.state === "queued_in_runtime") {
        const userEvent = events.find((event) => event?.type === "user.message");
        if (userEvent) {
          return this.transition(operationId, "running", {
            deliveryStage: "admitted_to_events_jsonl",
            runtime: {
              ...operation.runtime,
              kind: "desktop_ws",
              ...(userEvent.data?.turnId ? { turnId: userEvent.data.turnId } : {}),
            },
          });
        }
      }
    }
    if (isDesktopWs && !operation.processIdentity?.pid) {
      if (operation.cancellationRequested) {
        return this.transition(operationId, "cancelled", {
          error: "Cancelled desktop operation",
        });
      }
      return operation;
    }
    return this.transition(operationId, operation.cancellationRequested ? "cancelled" : "failed", {
      failureClass: operation.cancellationRequested ? "cancelled" : "runtime_exited",
      error: operation.cancellationRequested
        ? "Cancelled operation process exited"
        : "Tracked runtime process exited without a persisted assistant completion",
    });
  }

  assertRequester(operation, requester) {
    if (!operation || operation.requesterKey !== requesterKey(requester)) {
      const error = new Error("Operation cancellation/query is not authorized for this flock requester");
      error.code = "OPERATION_REQUESTER_MISMATCH";
      error.statusCode = 403;
      throw error;
    }
  }

  requestCancellation(operationId, requester) {
    const data = this.read();
    const operation = data.operations[operationId];
    this.assertRequester(operation, requester);
    if (TERMINAL_STATES.has(operation.state)) {
      return { operation: clone(operation), alreadyTerminal: true };
    }
    const now = this.clock();
    operation.cancellationRequested = true;
    operation.cancellationRequestedAt = new Date(now).toISOString();
    operation.updatedAt = operation.cancellationRequestedAt;
    operation.updatedAtMs = now;
    data.operations[operationId] = operation;
    this.save(data);
    return { operation: clone(operation), alreadyTerminal: false };
  }

  list({ offset = 0, limit = 25 } = {}) {
    const safeLimit = Math.min(100, Math.max(1, Number(limit) || 25));
    const safeOffset = Math.max(0, Number(offset) || 0);
    const all = Object.values(this.read().operations || {}).sort(
      (a, b) => Number(b.updatedAtMs) - Number(a.updatedAtMs)
    );
    return {
      total: all.length,
      offset: safeOffset,
      limit: safeLimit,
      operations: clone(all.slice(safeOffset, safeOffset + safeLimit)),
      nextOffset: safeOffset + safeLimit < all.length ? safeOffset + safeLimit : null,
    };
  }
}

export class HeadlessSessionSupervisor {
  constructor(root, {
    clock = Date.now,
    inspectProcessFn = inspectProcess,
    terminateProcessTreeFn = terminateVerifiedProcessTree,
    maxQueueDepth = 32,
    leaseTtlMs = 10 * 60 * 1000,
  } = {}) {
    this.root = path.resolve(root);
    this.clock = clock;
    this.inspectProcess = inspectProcessFn;
    this.terminateProcessTree = terminateProcessTreeFn;
    this.maxQueueDepth = Math.max(1, Number(maxQueueDepth) || 32);
    this.leaseTtlMs = Math.max(1000, Number(leaseTtlMs) || 600000);
    this.leasePath = path.join(this.root, "cli-leases.json");
    this.queues = new Map();
    this.children = new Map();
  }

  readLeases() {
    if (!fs.existsSync(this.leasePath)) return { type: "copilot-flock-headless-leases-v1", leases: {} };
    const data = JSON.parse(fs.readFileSync(this.leasePath, "utf8"));
    if (data?.type !== "copilot-flock-headless-leases-v1" || !data.leases) {
      throw new Error("Invalid headless session lease state");
    }
    return data;
  }

  saveLeases(data) {
    fs.mkdirSync(this.root, { recursive: true });
    atomicJson(this.leasePath, data);
  }

  processIdentityIsLive(identity) {
    if (!identity?.pid || identity.start == null) return false;
    const live = this.inspectProcess(identity.pid);
    return Boolean(live && live.start === identity.start);
  }

  reconcile() {
    const data = this.readLeases();
    let changed = false;
    for (const [sessionId, lease] of Object.entries(data.leases)) {
      if (
        Number(lease.expiresAtMs) <= this.clock() ||
        (lease.processIdentity && !this.processIdentityIsLive(lease.processIdentity))
      ) {
        delete data.leases[sessionId];
        changed = true;
      }
    }
    if (changed) this.saveLeases(data);
    return data;
  }

  activeSessionIds() {
    return new Set(Object.keys(this.reconcile().leases));
  }

  isRunning(sessionId) {
    return this.activeSessionIds().has(String(sessionId));
  }

  acquire(sessionId, operationId) {
    const data = this.reconcile();
    const existing = data.leases[sessionId];
    if (existing && existing.operationId !== operationId) {
      throw new Error(`Session "${sessionId}" already has an active headless turn`);
    }
    const now = this.clock();
    data.leases[sessionId] = {
      sessionId,
      operationId,
      acquiredAt: existing?.acquiredAt || new Date(now).toISOString(),
      renewedAt: new Date(now).toISOString(),
      expiresAtMs: now + this.leaseTtlMs,
      processIdentity: existing?.processIdentity || null,
    };
    this.saveLeases(data);
  }

  bindProcess(sessionId, operationId, processIdentity) {
    const data = this.readLeases();
    const lease = data.leases[sessionId];
    if (!lease || lease.operationId !== operationId) throw new Error("Headless lease ownership changed");
    lease.processIdentity = clone(processIdentity);
    lease.expiresAtMs = this.clock() + this.leaseTtlMs;
    this.saveLeases(data);
  }

  release(sessionId, operationId) {
    const data = this.readLeases();
    if (data.leases[sessionId]?.operationId === operationId) {
      delete data.leases[sessionId];
      this.saveLeases(data);
    }
    this.children.delete(operationId);
  }

  enqueue(sessionId, operationId, task) {
    const key = String(sessionId);
    const current = this.queues.get(key) || { tail: Promise.resolve(), depth: 0 };
    if (current.depth >= this.maxQueueDepth) {
      const error = new Error(`Headless session queue is full for "${key}"`);
      error.code = "HEADLESS_QUEUE_FULL";
      throw error;
    }
    current.depth++;
    const run = current.tail.then(async () => {
      this.acquire(key, operationId);
      try {
        return await task({
          bindProcess: (identity, child = null) => {
            this.bindProcess(key, operationId, identity);
            if (child) this.children.set(operationId, { child, identity });
          },
        });
      } finally {
        this.release(key, operationId);
      }
    });
    current.tail = run.catch(() => {}).finally(() => {
      current.depth--;
      if (current.depth === 0) this.queues.delete(key);
    });
    this.queues.set(key, current);
    return run;
  }

  cancel(operationId) {
    const active = this.children.get(operationId);
    if (!active || !this.processIdentityIsLive(active.identity)) return false;
    return Boolean(this.terminateProcessTree(active.identity, this.inspectProcess));
  }
}

export class PresenceStateTracker {
  constructor({ clock = Date.now, reconnectGraceMs = 20000, expiryMs = 90000 } = {}) {
    this.clock = clock;
    this.reconnectGraceMs = Math.max(0, Number(reconnectGraceMs) || 0);
    this.expiryMs = Math.max(this.reconnectGraceMs + 1, Number(expiryMs) || 90000);
  }

  classify({
    transportOnline,
    lastSeenAt = null,
    desktopReachable = null,
    headlessCliAvailable = null,
    coordinatorHealthy = null,
    trackerHealthy = null,
    reason = null,
    removed = false,
    revoked = false,
    tombstoned = false,
    membershipExpiresAtMs = null,
  }) {
    const now = this.clock();
    const seenMs = lastSeenAt == null
      ? null
      : typeof lastSeenAt === "number"
        ? lastSeenAt
        : Date.parse(String(lastSeenAt));
    const ageMs = Number.isFinite(seenMs) ? Math.max(0, now - seenMs) : null;
    const expired = membershipExpiresAtMs != null && Number(membershipExpiresAtMs) <= now;
    if (removed || revoked || tombstoned || expired) {
      const stateReason = removed || tombstoned
        ? "membership_removed"
        : revoked
          ? "membership_revoked"
          : "membership_expired";
      return {
        state: "offline",
        lastSeenAt: seenMs == null ? null : new Date(seenMs).toISOString(),
        ageMs,
        reason: stateReason,
        layer: "authorization",
      };
    }
    if (!transportOnline) {
      if (ageMs != null && ageMs <= this.reconnectGraceMs) {
        return { state: "reconnecting", lastSeenAt: new Date(seenMs).toISOString(), ageMs, reason: reason || "signalr_reconnect_grace", layer: "transport" };
      }
      return { state: "offline", lastSeenAt: seenMs == null ? null : new Date(seenMs).toISOString(), ageMs, reason: reason || (ageMs != null && ageMs > this.expiryMs ? "presence_expired" : "transport_unavailable"), layer: "transport" };
    }
    const runtimeViable = desktopReachable === true || headlessCliAvailable === true;
    const runtimeKnown = desktopReachable !== null || headlessCliAvailable !== null;
    if ((runtimeKnown && !runtimeViable) || coordinatorHealthy === false || trackerHealthy === false) {
      return { state: "degraded", lastSeenAt: seenMs == null ? new Date(now).toISOString() : new Date(seenMs).toISOString(), ageMs, reason: reason || (!runtimeViable ? "desktop_ws_and_cli_unavailable" : "coordination_layer_degraded"), layer: !runtimeViable ? "execution" : "coordination" };
    }
    return { state: "online", lastSeenAt: seenMs == null ? new Date(now).toISOString() : new Date(seenMs).toISOString(), ageMs, reason: null, layer: null };
  }
}

export function compactOperation(operation) {
  if (!operation) return null;
  return {
    operationId: operation.operationId,
    correlationId: operation.correlationId,
    state: operation.state,
    waitState: operation.waitState || null,
    action: operation.action,
    flockId: operation.flockId || null,
    targetMachine: operation.targetMachine,
    targetSession: operation.targetSession || null,
    deliveryStage: operation.deliveryStage || null,
    cancellationRequested: Boolean(operation.cancellationRequested),
    cancelOnTimeout: Boolean(operation.cancelOnTimeout),
    createdAt: operation.createdAt,
    updatedAt: operation.updatedAt,
    ...(operation.result !== undefined
      ? {
          result: {
            completed: Boolean(operation.result?.completed),
            ...(typeof operation.result?.content === "string"
              ? { content: redactOperationContent(operation.result.content) }
              : {}),
            contentBytes:
              typeof operation.result?.content === "string"
                ? Buffer.byteLength(operation.result.content, "utf8")
                : 0,
          },
        }
      : {}),
    ...(operation.error ? { error: redactOperationContent(operation.error, 4096) } : {}),
  };
}
