import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

import { PersistentOperationStore } from "../flock-operations.mjs";
import {
  createDeviceIdentity,
  createOwnerState,
  encryptEnvelope,
  decryptEnvelope,
  DurableReceiver,
} from "../flock-protocol.mjs";
import {
  SupportMailbox,
  ensureSupportDeviceKey,
  createSupportTicket,
  validateSupportReport,
} from "../flock-support.mjs";
import {
  planDeleteV3Flock,
  deleteV3Flock,
  kickV3FlockMemberGuarded,
  createV3FlockInvite,
  loadV3FlockStore,
  saveV3FlockStore,
} from "../bootstrap-server.mjs";
import { separateFlockCatalog } from "../viewer/flock-roster.mjs";
import {
  BRIDGE_VERSION,
  FLOCK_PROTOCOL_VERSION,
  MIN_COMPATIBLE_PROTOCOL_VERSION,
  authorizeCallerFlockSelection,
  resolveFlockRoute,
  previewShareThread,
  listEffectiveShares,
  shareThreadWithFlock,
  resolvePersistentOsTempDir,
  handleRpcAction,
  signRpcRequest,
  ensureTokenLocalTransportCredentials,
  assertVerifiedExecutionAuthorization,
  shouldGrantRemoteAllowAll,
  sanitizeSpecsForFlockPolicy,
  resolveSelfTestSendTarget,
  resolveLocalSession,
  voteReleaseAcrossFlock,
} from "../flock.mjs";

function mkTemp(t, prefix = "flock40-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("4.0 version and protocol compatibility constants", () => {
  assert.equal(BRIDGE_VERSION, "4.0.1");
  assert.equal(FLOCK_PROTOCOL_VERSION, 40);
  assert.equal(MIN_COMPATIBLE_PROTOCOL_VERSION, 36);
});

test("F4-03: Desktop WS queued_behind_active_turn is never poisoned to failed by reconcile() and completes on session.task_complete", (t) => {
  const dir = mkTemp(t);
  const store = new PersistentOperationStore(path.join(dir, "operations.json"));
  const eventsPath = path.join(dir, "events.jsonl");
  fs.writeFileSync(eventsPath, "", "utf8");

  const { operation } = store.admit({
    operationId: "op-hnn-regression",
    action: "send_message",
    flockId: "erjadi/kaggle-ple",
    requesterMachine: "DESKTOP-2R3PAUG",
    targetMachine: "DESKTOP-HNNVR3D",
    targetSession: "ca09526c",
  });
  assert.equal(operation.state, "accepted");

  store.transition("op-hnn-regression", "delivered", {
    deliveryStage: "queued_behind_active_turn",
    runtime: { kind: "desktop_ws", eventsPath, startByteOffset: 0 },
  });
  store.transition("op-hnn-regression", "queued_in_runtime", {
    deliveryStage: "queued_behind_active_turn",
    runtime: { kind: "desktop_ws", eventsPath, startByteOffset: 0 },
  });

  // Reconcile while still queued (no processIdentity, no events yet) -> MUST stay queued_in_runtime, NOT failed!
  const stillQueued = store.reconcile("op-hnn-regression");
  assert.equal(stillQueued.state, "queued_in_runtime");

  // Once user.message is written, reconcile advances to running
  fs.appendFileSync(eventsPath, JSON.stringify({ type: "user.message", data: { turnId: "t-1" } }) + "\n");
  const nowRunning = store.reconcile("op-hnn-regression");
  assert.equal(nowRunning.state, "running");
  assert.equal(nowRunning.runtime.turnId, "t-1");

  // Once session.task_complete is written, reconcile advances to completed with summary
  fs.appendFileSync(
    eventsPath,
    JSON.stringify({ type: "session.task_complete", data: { summary: "Feedback collected cleanly" } }) + "\n"
  );
  const completed = store.reconcile("op-hnn-regression");
  assert.equal(completed.state, "completed");
  assert.match(completed.result.content, /Feedback collected cleanly/);
});

test("F4-04: Broker-free durable_offline TTL survives >5min sleep and DurableReceiver recovers stale .lock", async (t) => {
  const dir = mkTemp(t);
  const now = Date.now();
  const identity = createDeviceIdentity();
  const state = createOwnerState({ identity, flockId: "demo/team", scope: "work", machineId: "HOST-A", now });

  // durable_offline survives 10 minutes (600s > 300s realtime cap)
  const offlineEnv = encryptEnvelope({
    state,
    identity,
    cert: state.cert,
    action: "ping",
    payload: { hello: "after-sleep" },
    targetPeerId: "*",
    now,
    deliveryMode: "durable_offline",
    ttlMs: 3600000,
  });
  assert.equal(offlineEnv.header.v, 34);
  const decoded = decryptEnvelope(offlineEnv, state, now + 600000);
  assert.equal(decoded.payload.hello, "after-sleep");

  // realtime still rejects after >5m
  const realtimeEnv = encryptEnvelope({
    state,
    identity,
    cert: state.cert,
    action: "ping",
    payload: { hello: "realtime" },
    targetPeerId: "*",
    now,
  });
  assert.throws(() => decryptEnvelope(realtimeEnv, state, now + 600000), /lifetime rejected/);

  // Stale lock left by dead PID is recovered automatically
  const ledgerPath = path.join(dir, "replay.json");
  fs.writeFileSync(`${ledgerPath}.lock`, JSON.stringify({ pid: 999999, at: now - 60000 }), "utf8");
  const receiver = new DurableReceiver(ledgerPath, () => state, () => now + 600000);
  const res = await receiver.dispatch(offlineEnv, async ({ payload }) => ({ ok: true, echo: payload.hello }));
  assert.equal(res.echo, "after-sleep");
  assert.equal(fs.existsSync(`${ledgerPath}.lock`), false);
});

test("F4-05: Pre-flight built-in scope mismatch fails FLOCK_SCOPE_FORBIDDEN and resolveFlockRoute enforces RouteContext & ambiguity", (t) => {
  const dir = mkTemp(t);
  const flocksPath = path.join(dir, "flocks.json");
  const cfg = {
    machineId: "DESKTOP-2R3PAUG",
    githubUser: "erjadi",
    scope: "personal",
    protocol: "legacy-v3",
    flocksConfigPath: flocksPath,
  };
  fs.writeFileSync(
    flocksPath,
    JSON.stringify({
      ownerGitHubUser: "erjadi",
      scope: "personal",
      flocks: {
        "erjadi/personal": {
          flockId: "erjadi/personal",
          flockUuid: "uuid-personal",
          trustTier: "owner",
          allowedScopes: ["personal"],
          members: [{ machineId: "DESKTOP-2R3PAUG" }, { machineId: "NEXUS-V2" }],
        },
        "erjadi/kaggle-ple": {
          flockId: "erjadi/kaggle-ple",
          flockUuid: "uuid-kaggle",
          trustTier: "owner",
          allowedScopes: ["personal", "work"],
          members: [{ machineId: "DESKTOP-2R3PAUG" }, { machineId: "NEXUS-V2" }],
        },
      },
    }),
    "utf8"
  );

  // Personal PC selecting erjadi/work must fail pre-flight with FLOCK_SCOPE_FORBIDDEN, NOT UNPINNED_PEER_KEY
  assert.throws(
    () => authorizeCallerFlockSelection(cfg, "erjadi/work", { flocksConfigPath: flocksPath }),
    (err) => err.code === "FLOCK_SCOPE_FORBIDDEN" && err.suggestedFlock === "erjadi"
  );

  // Omitted flock when 2 active flocks contain NEXUS-V2 must fail closed with AMBIGUOUS_FLOCK_ROUTE
  assert.throws(
    () => resolveFlockRoute(cfg, { targetMachine: "NEXUS-V2" }, flocksPath),
    (err) => err.code === "AMBIGUOUS_FLOCK_ROUTE" && err.candidates.length === 2
  );

  // RouteContext mismatch rejects flock switching
  assert.throws(
    () =>
      resolveFlockRoute(
        cfg,
        { flock: "erjadi/personal", routeContext: { flockId: "erjadi/kaggle-ple", flockUuid: "uuid-kaggle" } },
        flocksPath
      ),
    (err) => err.code === "ROUTE_CONTEXT_MISMATCH"
  );

  // Catalog separation distinguishes activeLocalMemberships vs ownedCatalogOnly vs retainedAndRemoved
  const catalog = separateFlockCatalog(
    {
      ok: true,
      ownedFlocks: [
        { flockId: "erjadi/personal", flockUuid: "u1", flockType: "owner_scope", ownerGitHubUser: "erjadi", deviceEnrolled: true, members: [{ machineId: "DESKTOP-2R3PAUG", peerId: "p1" }] },
        { flockId: "erjadi/work", flockUuid: "u2", flockType: "owner_scope", ownerGitHubUser: "erjadi", deviceEnrolled: false, members: [{ machineId: "vmEricCopilot", peerId: "p2" }] },
      ],
      joinedFlocks: [
        { flockId: "erjadi/personal", flockUuid: "u1", flockType: "owner_scope", ownerGitHubUser: "erjadi", deviceEnrolled: true, members: [{ machineId: "DESKTOP-2R3PAUG", peerId: "p1" }] },
      ],
      deletedFlocks: [{ flockId: "erjadi/old", flockUuid: "u3", lifecycleState: "deleted" }],
    },
    "erjadi"
  );
  assert.equal(catalog.activeCount, 1);
  assert.equal(catalog.ownedOnlyCount, 1);
  assert.equal(catalog.retainedCount, 1);
});

test("F4-16 & F4-17: Sharing control panel preview, effective shares, and tool-free Operational Responder smoke test", async (t) => {
  const dir = mkTemp(t);
  const flocksPath = path.join(dir, "flocks.json");
  const pair = crypto.generateKeyPairSync("ed25519");
  const pubPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString("utf8");

  const cfg = {
    machineId: "HOST-TARGET",
    githubUser: "erjadi",
    scope: "work",
    protocol: "legacy-v3",
    flocksConfigPath: flocksPath,
    sessionsOverride: [],
  };
  fs.writeFileSync(
    flocksPath,
    JSON.stringify({
      ownerGitHubUser: "erjadi",
      scope: "work",
      flocks: {
        "erjadi/team": {
          flockId: "erjadi/team",
          flockUuid: "uuid-team-1",
          trustTier: "collaborator",
          sessionVisibility: "explicit_opt_in_only",
          allowedScopes: ["personal", "work"],
          sharedSnapshots: {},
          sharedSessionIds: [],
          members: [{ machineId: "CALLER-PC", githubUser: "renepajta", scope: "work", publicKey: pubPem }],
        },
      },
    }),
    "utf8"
  );

  // Preview + effective shares
  const preview = previewShareThread(cfg, { flockId: "erjadi/team", flockUuid: "uuid-team-1", sessionId: "sess-1" }, flocksPath);
  assert.equal(preview.defaultBacklogDisposition, "discard");
  assert.ok(preview.previewDigest);
  assert.equal(preview.effectiveRecipients.length, 1);

  shareThreadWithFlock(
    cfg,
    { flockId: "erjadi/team", sessionId: "sess-1", summarySnapshot: "Safe summary", capability: "guarded_qa_reply", previewDigest: preview.previewDigest },
    flocksPath
  );
  const effective = listEffectiveShares(cfg, { flockId: "erjadi/team" }, flocksPath);
  assert.equal(effective.flocks[0].operationalEndpoints.length, 1);
  assert.equal(effective.flocks[0].operationalEndpoints[0].responderMode, "tool_free_llm_session");
  assert.equal(effective.flocks[0].optInShares.length, 1);

  // Operational Responder smoke test via handleRpcAction
  const reqId = "op-smoke-1";
  const sentAt = new Date().toISOString();
  const params = { flock: "erjadi/team", operationId: reqId, message: "tell me when you get this" };
  const auth = signRpcRequest({
    requestId: reqId,
    sentAt,
    fromMachine: "CALLER-PC",
    toMachine: "HOST-TARGET",
    action: "operational_smoke_test",
    params,
    identity: { privateKey: pair.privateKey, publicKey: pubPem },
  });
  const smokeRes = await handleRpcAction(cfg, {
    requestId: reqId,
    sentAt,
    fromMachine: "CALLER-PC",
    toMachine: "HOST-TARGET",
    action: "operational_smoke_test",
    params,
    auth,
    registryMembers: [{ machineId: "CALLER-PC", githubUser: "renepajta", scope: "work", publicKey: pubPem }],
  });
  assert.equal(smokeRes.passed, true);
  assert.equal(smokeRes.receiptVerified, true);
  assert.equal(smokeRes.responderMode, "tool_free_llm_session");
  assert.equal(smokeRes.toolFree, true);
  assert.match(smokeRes.replyText, /tell me when you get this/);

  // Forbidden capability (filePath) on op-responder fails closed 403 CAPABILITY_FORBIDDEN
  const badParams = { flock: "erjadi/team", targetSession: "op-responder:uuid-team-1", message: "hack", filePath: "/etc/passwd" };
  const badAuth = signRpcRequest({
    requestId: "op-bad-1",
    sentAt,
    fromMachine: "CALLER-PC",
    toMachine: "HOST-TARGET",
    action: "send_message",
    params: badParams,
    identity: { privateKey: pair.privateKey, publicKey: pubPem },
  });
  await assert.rejects(
    () =>
      handleRpcAction(cfg, {
        requestId: "op-bad-1",
        sentAt,
        fromMachine: "CALLER-PC",
        toMachine: "HOST-TARGET",
        action: "send_message",
        params: badParams,
        auth: badAuth,
        registryMembers: [{ machineId: "CALLER-PC", githubUser: "renepajta", scope: "work", publicKey: pubPem }],
      }),
    (err) => err.code === "CAPABILITY_FORBIDDEN" && err.statusCode === 403
  );
});

test("F4-12: Whole-flock deletion binds flockUuid, protects built-ins, permanently reserves names, and kick-guarded checks UUID", async (t) => {
  const dir = mkTemp(t);
  const storePath = path.join(dir, "v3-flocks.json");
  const store = loadV3FlockStore(storePath);
  store.flocks["erjadi/personal"] = {
    flockId: "erjadi/personal",
    flockUuid: "uuid-builtin",
    flockType: "owner_scope",
    ownerGitHubUser: "erjadi",
    ownerGitHubUserId: 26250595,
    rosterEpoch: 1,
    members: {},
    vouchers: {},
  };
  store.flocks["erjadi/disposable"] = {
    flockId: "erjadi/disposable",
    flockUuid: "uuid-disp-1",
    flockType: "shared",
    ownerGitHubUser: "erjadi",
    ownerGitHubUserId: 26250595,
    rosterEpoch: 2,
    members: {},
    vouchers: {},
  };
  saveV3FlockStore(store, storePath);

  // Built-in protected
  await assert.rejects(
    () => planDeleteV3Flock({ callerGitHubUser: "erjadi", callerGitHubUserId: 26250595, flockId: "erjadi/personal", expectedFlockUuid: "uuid-builtin" }, { storePath }),
    (err) => err.code === "BUILTIN_FLOCK_PROTECTED" && err.statusCode === 403
  );

  // Wrong UUID rejected
  await assert.rejects(
    () => planDeleteV3Flock({ callerGitHubUser: "erjadi", callerGitHubUserId: 26250595, flockId: "erjadi/disposable", expectedFlockUuid: "wrong-uuid" }, { storePath }),
    (err) => err.code === "FLOCK_UUID_MISMATCH" && err.statusCode === 409
  );
  await assert.rejects(
    () => kickV3FlockMemberGuarded({ callerGitHubUser: "erjadi", callerGitHubUserId: 26250595, flockId: "erjadi/disposable", expectedFlockUuid: "wrong-uuid", targetMachineId: "M1" }, { storePath }),
    (err) => err.code === "FLOCK_UUID_MISMATCH" && err.statusCode === 409
  );

  // Two-step delete succeeds and permanently reserves name
  const plan = await planDeleteV3Flock(
    { callerGitHubUser: "erjadi", callerGitHubUserId: 26250595, flockId: "erjadi/disposable", expectedFlockUuid: "uuid-disp-1" },
    { storePath }
  );
  assert.equal(plan.deletable, true);
  assert.equal(plan.namePolicy, "reserve_permanently");

  const deleted = await deleteV3Flock(
    {
      callerGitHubUser: "erjadi",
      callerGitHubUserId: 26250595,
      flockId: "erjadi/disposable",
      expectedFlockUuid: "uuid-disp-1",
      confirmationToken: plan.confirmationToken,
    },
    { storePath }
  );
  assert.equal(deleted.status, "completed");
  assert.equal(deleted.nameReservedPermanently, true);

  // Attempting to recreate reserved name fails closed with FLOCK_NAME_PERMANENTLY_RESERVED
  await assert.rejects(
    () =>
      createV3FlockInvite(
        {
          callerGitHubUser: "erjadi",
          callerGitHubUserId: 26250595,
          targetAddress: "erjadi/disposable",
          invitedUser: "alice",
          invitedGitHubUserId: 99999,
        },
        { storePath }
      ),
    (err) => err.code === "FLOCK_NAME_PERMANENTLY_RESERVED" && err.statusCode === 409
  );
});

test("F4-13: Two-way isolated temporary support channel supports newcomer read, deduplicated follow-up, wrong-key rejection, and close", (t) => {
  const dir = mkTemp(t);
  const mailbox = new SupportMailbox(path.join(dir, "mailbox"));
  const maintainerPair = crypto.generateKeyPairSync("ed25519");
  const maintainerPub = maintainerPair.publicKey.export({ type: "spki", format: "pem" }).toString("utf8");
  const maintainerIdentity = {
    publicKey: maintainerPub,
    privateKey: maintainerPair.privateKey,
    deviceId: "maintainer-dev-1",
  };
  const newcomerKey = ensureSupportDeviceKey(path.join(dir, "newcomer-key"));
  const otherKey = ensureSupportDeviceKey(path.join(dir, "other-key"));

  const ticket = createSupportTicket({
    maintainerIdentity,
    flockId: "erjadi/japan-stu",
    supportPublicKey: newcomerKey.publicKey,
  });
  mailbox.issue({
    maintainerIdentity,
    flockId: "erjadi/japan-stu",
    supportPublicKey: newcomerKey.publicKey,
    signedTicket: ticket,
  });

  const report = validateSupportReport({ text: "Hi, enrollment failed on Amit-Surface7", diagnostics: {} });
  const submitSig = crypto
    .sign(null, Buffer.from(JSON.stringify({ ticketId: ticket.body.ticketId, nonce: ticket.body.nonce, report })), newcomerKey.privateKey)
    .toString("base64");
  const submitted = mailbox.submit({ ticket, supportPublicKey: newcomerKey.publicKey, report, signature: submitSig });
  const attemptId = submitted.untrustedData.attemptId;

  // Maintainer replies
  mailbox.reply({ attemptId, maintainerDeviceId: ticket.body.issuerDeviceId, text: "Please check your scope." });

  // Newcomer reads maintainer reply using support device key
  const ts1 = new Date().toISOString();
  const readSig = crypto
    .sign(null, Buffer.from(JSON.stringify({ action: "read", attemptId, timestamp: ts1 })), newcomerKey.privateKey)
    .toString("base64");
  const channel = mailbox.readAsNewcomer({
    attemptId,
    supportPublicKey: newcomerKey.publicKey,
    timestamp: ts1,
    signature: readSig,
  });
  assert.equal(channel.untrustedData.replies.length, 1);
  assert.match(channel.untrustedData.replies[0].text, /check your scope/);
  assert.equal(channel.messages.length, 2);

  // Wrong device key is rejected
  const wrongSig = crypto
    .sign(null, Buffer.from(JSON.stringify({ action: "read", attemptId, timestamp: ts1 })), otherKey.privateKey)
    .toString("base64");
  assert.throws(
    () => mailbox.readAsNewcomer({ attemptId, supportPublicKey: otherKey.publicKey, timestamp: ts1, signature: wrongSig }),
    /does not match attempt/
  );

  // Newcomer sends deduplicated follow-up
  const ts2 = new Date().toISOString();
  const followupPayload = { action: "followup", attemptId, text: "Scope is work, still blocked", messageId: "msg-1", timestamp: ts2 };
  const followupSig = crypto.sign(null, Buffer.from(JSON.stringify(followupPayload)), newcomerKey.privateKey).toString("base64");
  const fu1 = mailbox.followupAsNewcomer({ ...followupPayload, supportPublicKey: newcomerKey.publicKey, signature: followupSig });
  assert.equal(fu1.deduplicated, false);
  assert.equal(fu1.messages.length, 3);
  const fu2 = mailbox.followupAsNewcomer({ ...followupPayload, supportPublicKey: newcomerKey.publicKey, signature: followupSig });
  assert.equal(fu2.deduplicated, true);
  assert.equal(fu2.messages.length, 3);

  // Newcomer closes channel -> subsequent follow-ups fail closed
  const ts3 = new Date().toISOString();
  const closeSig = crypto
    .sign(null, Buffer.from(JSON.stringify({ action: "close", attemptId, timestamp: ts3 })), newcomerKey.privateKey)
    .toString("base64");
  const closed = mailbox.closeAsNewcomer({ attemptId, supportPublicKey: newcomerKey.publicKey, timestamp: ts3, signature: closeSig });
  assert.equal(closed.untrustedData.state, "closed");

  const fu3Payload = { action: "followup", attemptId, text: "After close", messageId: "msg-2", timestamp: ts3 };
  const fu3Sig = crypto.sign(null, Buffer.from(JSON.stringify(fu3Payload)), newcomerKey.privateKey).toString("base64");
  assert.throws(
    () => mailbox.followupAsNewcomer({ ...fu3Payload, supportPublicKey: newcomerKey.publicKey, signature: fu3Sig }),
    /closed/
  );
});

test("F4-18: resolvePersistentOsTempDir returns a writable OS temp directory outside ~/.copilot", () => {
  const safeTemp = resolvePersistentOsTempDir();
  assert.ok(safeTemp);
  assert.equal(fs.existsSync(safeTemp), true);
  assert.equal(safeTemp.toLowerCase().includes(".copilot"), false);
});

test("F4-01 & F4-02: ensureTokenLocalTransportCredentials hot-adopts fresh disk vault and recovers INVALID_REFRESH_NONCE without restart", async (t) => {
  const dir = mkTemp(t);
  const flocksPath = path.join(dir, "flocks.json");
  const vaultPath = path.join(dir, "flock-credentials.json");
  const futureExp = Date.now() + 3600_000;

  // Case 1: Daemon already refreshed disk vault -> long-lived MCP adopts it without even calling refreshFn
  fs.writeFileSync(
    vaultPath,
    JSON.stringify({
      type: "copilot-flock-token-local-credentials-v1",
      credentials: {
        erjadi: {
          flockId: "erjadi",
          flockUuid: "uuid-root",
          endpoint: "https://example.service.signalr.net",
          hubName: "copilotbridge",
          clientToken: "fresh-disk-token",
          credentialExpiresAtMs: futureExp,
          serverNonce: "nonce-2",
        },
      },
    }),
    "utf8"
  );
  let refreshCalls = 0;
  const cfg1 = {
    machineId: "DESKTOP-2R3PAUG",
    tokenLocalAuth: true,
    unconfigured: true,
    credentialFlockId: "erjadi",
    flocksConfigPath: flocksPath,
  };
  await ensureTokenLocalTransportCredentials(cfg1, {
    customPath: flocksPath,
    refreshFn: async () => { refreshCalls++; },
  });
  assert.equal(refreshCalls, 0);
  assert.equal(cfg1.unconfigured, false);
  assert.equal(cfg1.clientToken, "fresh-disk-token");

  // Case 2: Disk vault is expired AND /token/refresh returns INVALID_REFRESH_NONCE -> falls back to one signed sync without restart
  fs.writeFileSync(
    vaultPath,
    JSON.stringify({
      type: "copilot-flock-token-local-credentials-v1",
      credentials: {
        erjadi: {
          flockId: "erjadi",
          flockUuid: "uuid-root",
          endpoint: "https://example.service.signalr.net",
          hubName: "copilotbridge",
          clientToken: null,
          credentialExpiresAtMs: Date.now() - 60_000,
          serverNonce: "stale-nonce",
        },
      },
    }),
    "utf8"
  );
  let syncCalls = 0;
  const cfg2 = {
    machineId: "DESKTOP-2R3PAUG",
    tokenLocalAuth: true,
    unconfigured: true,
    credentialFlockId: "erjadi",
    flocksConfigPath: flocksPath,
  };
  await ensureTokenLocalTransportCredentials(cfg2, {
    customPath: flocksPath,
    refreshFn: async () => {
      const err = new Error("Invalid, expired, or already-consumed refresh serverNonce");
      err.code = "INVALID_REFRESH_NONCE";
      throw err;
    },
    syncFn: async () => {
      syncCalls++;
      fs.writeFileSync(
        vaultPath,
        JSON.stringify({
          type: "copilot-flock-token-local-credentials-v1",
          credentials: {
            erjadi: {
              flockId: "erjadi",
              flockUuid: "uuid-root",
              endpoint: "https://example.service.signalr.net",
              hubName: "copilotbridge",
              clientToken: "synced-fresh-token",
              credentialExpiresAtMs: futureExp,
              serverNonce: "nonce-3",
            },
          },
        }),
        "utf8"
      );
      return { ok: true };
    },
  });
  assert.equal(syncCalls, 1);
  assert.equal(cfg2.unconfigured, false);
  assert.equal(cfg2.clientToken, "synced-fresh-token");
});

test("v4.0.1: collaborator -> owner send_message on shared flock succeeds while Wall 3 blocks mutating RPCs and owner-only flocks still fail closed", async (t) => {
  const dir = mkTemp(t, "flock401-collab-");
  const flocksPath = path.join(dir, "flocks.json");
  const collabKeys = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const sharedSid = "11111111-2222-3333-4444-555555555555";
  const sharedFlock = {
    flockId: "erjadi/kaggle-ple",
    flockUuid: "uuid-kaggle-ple",
    flockType: "shared",
    trustTier: "owner",
    ownerGitHubUser: "erjadi",
    sessionVisibility: "explicit_opt_in_only",
    sharedSessionIds: [sharedSid],
    sharedSnapshots: {},
    members: [
      { machineId: "DESKTOP-2R3PAUG", githubUser: "erjadi", role: "owner", trustTier: "owner" },
      {
        machineId: "DESKTOP-HNNVR3D",
        githubUser: "renepajta",
        role: "collaborator",
        trustTier: "collaborator",
        publicKey: collabKeys.publicKey,
      },
    ],
  };
  fs.writeFileSync(
    flocksPath,
    JSON.stringify({
      flocks: {
        "erjadi/kaggle-ple": sharedFlock,
      },
    }),
    "utf8"
  );

  const ownerCfg = {
    machineId: "DESKTOP-2R3PAUG",
    scope: "work",
    githubUser: "erjadi",
    flocksConfigPath: flocksPath,
    peerPublicKeys: { "DESKTOP-HNNVR3D": collabKeys.publicKey },
    sessionsOverride: [
      { session_id: sharedSid, title: "Shared PLE Dispatch", is_running: false },
      { session_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", title: "Private Unshared Secret", is_running: false },
    ],
  };

  const makeSignedReq = (action, params) => {
    const requestId = crypto.randomUUID();
    const sentAt = new Date().toISOString();
    const auth = signRpcRequest({
      requestId,
      sentAt,
      fromMachine: "DESKTOP-HNNVR3D",
      toMachine: "DESKTOP-2R3PAUG",
      action,
      params,
      identity: {
        machineId: "DESKTOP-HNNVR3D",
        githubUser: "renepajta",
        publicKey: collabKeys.publicKey,
        privateKey: collabKeys.privateKey,
      },
    });
    return {
      requestId,
      sentAt,
      fromMachine: "DESKTOP-HNNVR3D",
      toMachine: "DESKTOP-2R3PAUG",
      flockId: "erjadi/kaggle-ple",
      flock: "erjadi/kaggle-ple",
      action,
      params,
      auth,
    };
  };

  // 1) Collaborator -> Owner send_message to explicitly shared session succeeds (no OWNER_IDENTITY_MISMATCH)
  const okRes = await handleRpcAction(
    ownerCfg,
    makeSignedReq("send_message", {
      flock: "erjadi/kaggle-ple",
      targetSession: sharedSid,
      message: "Hello from Rene",
      fromMachine: "DESKTOP-HNNVR3D",
      fromGitHubUser: "renepajta",
      dryRun: true,
    })
  );
  assert.equal(okRes.status, "dry_run_verified");
  assert.equal(okRes.targetSessionId, sharedSid);

  // 2) Collaborator -> Owner send_message to unshared "latest" still fails with SESSION_NOT_SHARED
  await assert.rejects(
    () =>
      handleRpcAction(
        ownerCfg,
        makeSignedReq("send_message", {
          flock: "erjadi/kaggle-ple",
          targetSession: "latest",
          message: "Should be denied",
          fromMachine: "DESKTOP-HNNVR3D",
          fromGitHubUser: "renepajta",
          dryRun: true,
        })
      ),
    (err) => err.code === "SESSION_NOT_SHARED" && err.statusCode === 403
  );

  // 3) Wall 3 blocks ALL mutating RPCs from collaborator on shared flock even though owner's local trustTier === "owner"
  for (const [action, params] of [
    ["create_session", { flock: "erjadi/kaggle-ple", title: "Evil", fromGitHubUser: "renepajta" }],
    ["self_update", { flock: "erjadi/kaggle-ple", fromGitHubUser: "renepajta" }],
    ["send_file_chunk", { flock: "erjadi/kaggle-ple", fromGitHubUser: "renepajta" }],
    ["acquire_lock", { flock: "erjadi/kaggle-ple", resource: "repo", fromGitHubUser: "renepajta" }],
    ["send_message", { flock: "erjadi/kaggle-ple", targetSession: sharedSid, delegate: true, message: "x", fromGitHubUser: "renepajta" }],
  ]) {
    await assert.rejects(
      () => handleRpcAction(ownerCfg, makeSignedReq(action, params)),
      (err) => err.code === "FLOCK_MUTATION_FORBIDDEN" && err.statusCode === 403,
      `Expected FLOCK_MUTATION_FORBIDDEN for ${action}`
    );
  }

  // 4) Owner-only flock still enforces OWNER_IDENTITY_MISMATCH
  assert.throws(
    () =>
      assertVerifiedExecutionAuthorization({
        action: "send_message",
        senderIdentity: { senderVerified: true, isCrossUser: true, fromGitHubUser: "renepajta" },
        hasExplicitFlock: true,
        flockPolicy: { flockId: "erjadi", flockType: "owner_root", trustTier: "owner", sessionVisibility: "all" },
        localGitHubUser: "erjadi",
      }),
    (err) => err.code === "OWNER_IDENTITY_MISMATCH"
  );

  // 5) shouldGrantRemoteAllowAll stays false on shared flocks (even same-owner) and true only on built-in owner flocks
  assert.equal(
    shouldGrantRemoteAllowAll({
      senderIdentity: { senderVerified: true, isCrossUser: false, fromGitHubUser: "erjadi" },
      flockPolicy: sharedFlock,
      localGitHubUser: "erjadi",
    }),
    false
  );
  assert.equal(
    shouldGrantRemoteAllowAll({
      senderIdentity: { senderVerified: true, isCrossUser: true, fromGitHubUser: "renepajta" },
      flockPolicy: sharedFlock,
      localGitHubUser: "erjadi",
    }),
    false
  );
  assert.equal(
    shouldGrantRemoteAllowAll({
      senderIdentity: { senderVerified: true, isCrossUser: false, fromGitHubUser: "erjadi" },
      flockPolicy: { flockId: "erjadi/work", flockType: "owner_scope", trustTier: "owner", sessionVisibility: "all" },
      localGitHubUser: "erjadi",
    }),
    true
  );

  // 6) sanitizeSpecsForFlockPolicy treats owner-tier shared flocks as restricted (summary, not full)
  const sanitized = sanitizeSpecsForFlockPolicy(
    {
      model: "Workstation",
      os: "Windows 11",
      hostname: "PRIVATE-HOST",
      ipAddresses: ["10.0.0.1"],
      disks: [{ mount: "C:", freeGb: 500 }],
    },
    sharedFlock,
    { isCrossUser: false }
  );
  assert.equal(sanitized.hostname, undefined);
  assert.equal(sanitized.ipAddresses, undefined);

  // 7) voteReleaseAcrossFlock rejects shared flocks even when local trustTier === "owner"
  await assert.rejects(
    () => voteReleaseAcrossFlock(ownerCfg, { flock: "erjadi/kaggle-ple" }),
    (err) => err.code === "RELEASE_REVIEW_FORBIDDEN"
  );
});

test("v4.0.1: collaborator-only self-test targets op-responder and succeeds with zero shared sessions", async (t) => {
  const dir = mkTemp(t, "flock401-selftest-");
  const flocksPath = path.join(dir, "flocks.json");
  const collabKeys = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  // Single collaborator flock with ZERO shared sessions (René's DESKTOP-HNNVR3D scenario)
  fs.writeFileSync(
    flocksPath,
    JSON.stringify({
      flocks: {
        "erjadi/kaggle-ple": {
          flockId: "erjadi/kaggle-ple",
          flockUuid: "uuid-kaggle-ple",
          flockType: "shared",
          trustTier: "collaborator",
          ownerGitHubUser: "erjadi",
          sessionVisibility: "explicit_opt_in_only",
          sharedSessionIds: [],
          sharedSnapshots: {},
          members: [
            {
              machineId: "DESKTOP-HNNVR3D",
              githubUser: "renepajta",
              role: "collaborator",
              trustTier: "collaborator",
              publicKey: collabKeys.publicKey,
            },
          ],
        },
      },
    }),
    "utf8"
  );

  const collabCfg = {
    machineId: "DESKTOP-HNNVR3D",
    scope: "work",
    githubUser: "renepajta",
    flocksConfigPath: flocksPath,
    peerPublicKeys: { "DESKTOP-HNNVR3D": collabKeys.publicKey },
    identity: {
      machineId: "DESKTOP-HNNVR3D",
      githubUser: "renepajta",
      publicKey: collabKeys.publicKey,
      privateKey: collabKeys.privateKey,
    },
  };

  const target = resolveSelfTestSendTarget(collabCfg);
  assert.equal(target.flockId, "erjadi/kaggle-ple");
  assert.equal(target.targetSession, "op-responder:uuid-kaggle-ple");

  const makeLoopbackReq = (action, params) => {
    const requestId = crypto.randomUUID();
    const sentAt = new Date().toISOString();
    const auth = signRpcRequest({
      requestId,
      sentAt,
      fromMachine: "DESKTOP-HNNVR3D",
      toMachine: "DESKTOP-HNNVR3D",
      action,
      params,
      identity: collabCfg.identity,
    });
    return {
      requestId,
      sentAt,
      fromMachine: "DESKTOP-HNNVR3D",
      toMachine: "DESKTOP-HNNVR3D",
      flockId: target.flockId,
      flock: target.flockId,
      action,
      params,
      auth,
    };
  };

  const listRes = await handleRpcAction(
    collabCfg,
    makeLoopbackReq("list_sessions", { limit: 5, flock: target.flockId })
  );
  assert.equal(listRes.flockId, "erjadi/kaggle-ple");
  assert.equal(listRes.count, 0);
  assert.equal(listRes.operationalEndpoint.session_id, "op-responder:uuid-kaggle-ple");

  const sendRes = await handleRpcAction(
    collabCfg,
    makeLoopbackReq("send_message", {
      flock: target.flockId,
      targetSession: target.targetSession,
      message: "Self-test over Azure SignalR copilot-flock",
      fromMachine: "DESKTOP-HNNVR3D",
      fromScope: "work",
      fromGitHubUser: "renepajta",
      fromSessionId: "self-test",
      fromSessionName: "Self Test",
      dryRun: true,
    })
  );
  assert.equal(sendRes.status, "replied");
  assert.equal(sendRes.passed, true);
  assert.equal(sendRes.toolFree, true);

  // Multi-flock collaborator-only machine (2 external flocks, 0 owner flocks) also resolves cleanly
  fs.writeFileSync(
    flocksPath,
    JSON.stringify({
      flocks: {
        "erjadi/kaggle-ple": {
          flockId: "erjadi/kaggle-ple",
          flockUuid: "uuid-kaggle-ple",
          flockType: "shared",
          trustTier: "collaborator",
          ownerGitHubUser: "erjadi",
          sessionVisibility: "explicit_opt_in_only",
          members: [{ machineId: "DESKTOP-HNNVR3D", githubUser: "renepajta", role: "collaborator" }],
        },
        "alice/team": {
          flockId: "alice/team",
          flockUuid: "uuid-alice-team",
          flockType: "shared",
          trustTier: "collaborator",
          ownerGitHubUser: "alice",
          sessionVisibility: "explicit_opt_in_only",
          members: [{ machineId: "DESKTOP-HNNVR3D", githubUser: "renepajta", role: "collaborator" }],
        },
      },
    }),
    "utf8"
  );
  const multiTarget = resolveSelfTestSendTarget(collabCfg);
  assert.equal(multiTarget.flockId, "alice/team");
  assert.equal(multiTarget.targetSession, "op-responder:uuid-alice-team");
});

test("v4.0.1: snapshot-only shared session returns SESSION_SNAPSHOT_ONLY and never leaks unshared local session titles/UUIDs", async (t) => {
  const dir = mkTemp(t, "flock401-snap-");
  const flocksPath = path.join(dir, "flocks.json");
  const callerKeys = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const snapshotId = "b4f10c92-2026-4e16-9a77-plecollab0001";
  const secretTitle = "TOP_SECRET_UNSHARED_SESSION_TITLE";
  const secretId = "99999999-8888-7777-6666-555555555555";

  fs.writeFileSync(
    flocksPath,
    JSON.stringify({
      flocks: {
        "erjadi/kaggle-ple": {
          flockId: "erjadi/kaggle-ple",
          flockUuid: "uuid-kaggle-ple",
          flockType: "shared",
          trustTier: "collaborator",
          ownerGitHubUser: "erjadi",
          sessionVisibility: "explicit_opt_in_only",
          sharedSessionIds: [snapshotId],
          sharedSnapshots: {
            [snapshotId]: {
              sessionId: snapshotId,
              title: "Kaggle PLE Snapshot",
              mode: "approved-snapshot",
              summarySnapshot: "Static approved summary",
              sharedAt: new Date().toISOString(),
            },
          },
          members: [
            {
              machineId: "DESKTOP-2R3PAUG",
              githubUser: "erjadi",
              role: "owner",
              trustTier: "owner",
              publicKey: callerKeys.publicKey,
            },
            { machineId: "ple-ghcp-runner", githubUser: "renepajta", role: "collaborator", trustTier: "collaborator" },
          ],
        },
      },
    }),
    "utf8"
  );

  const runnerCfg = {
    machineId: "ple-ghcp-runner",
    scope: "work",
    githubUser: "renepajta",
    flocksConfigPath: flocksPath,
    peerPublicKeys: { "DESKTOP-2R3PAUG": callerKeys.publicKey },
    sessionsOverride: [{ session_id: secretId, title: secretTitle, is_running: false }],
  };

  const requestId = crypto.randomUUID();
  const sentAt = new Date().toISOString();
  const params = {
    flock: "erjadi/kaggle-ple",
    targetSession: snapshotId,
    message: "Ping snapshot",
    fromMachine: "DESKTOP-2R3PAUG",
    fromGitHubUser: "erjadi",
    dryRun: true,
  };
  const auth = signRpcRequest({
    requestId,
    sentAt,
    fromMachine: "DESKTOP-2R3PAUG",
    toMachine: "ple-ghcp-runner",
    action: "send_message",
    params,
    identity: {
      machineId: "DESKTOP-2R3PAUG",
      githubUser: "erjadi",
      publicKey: callerKeys.publicKey,
      privateKey: callerKeys.privateKey,
    },
  });

  await assert.rejects(
    () =>
      handleRpcAction(runnerCfg, {
        requestId,
        sentAt,
        fromMachine: "DESKTOP-2R3PAUG",
        toMachine: "ple-ghcp-runner",
        flockId: "erjadi/kaggle-ple",
        flock: "erjadi/kaggle-ple",
        action: "send_message",
        params,
        auth,
      }),
    (err) => {
      assert.equal(err.code, "SESSION_SNAPSHOT_ONLY");
      assert.equal(err.statusCode, 409);
      assert.equal(err.message.includes("Available recent sessions"), false);
      assert.equal(err.message.includes(secretTitle), false);
      assert.equal(err.message.includes(secretId), false);
      return true;
    }
  );

  // Also verify resolveLocalSession with includeAvailableSessions: false never leaks session lists
  assert.throws(
    () => resolveLocalSession("definitely-missing-session-id-9999", { includeAvailableSessions: false }),
    (err) => {
      assert.equal(err.code, "SESSION_NOT_FOUND");
      assert.equal(err.statusCode, 404);
      assert.equal(err.message.includes("Available recent sessions"), false);
      return true;
    }
  );
});

