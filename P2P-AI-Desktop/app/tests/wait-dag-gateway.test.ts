import assert from "node:assert/strict";
import test from "node:test";
import {
  initialPreviewSubtasks,
  initialPreviewTimers,
} from "../src/components/WaitDagPhysicsModel.ts";
import {
  DUAL_LEDGER_CHAINS,
  DUAL_LEDGER_EXCHANGES,
  samplePreviewReceipts,
} from "../src/dualLedger.ts";
import {
  buildCanaryProbeRequest,
  buildDualLedgerRequest,
  buildOpenLifeEvalRequest,
  buildResidencyHhiRequest,
  buildSnapshotFromPreview,
  buildWaitDagExportRequest,
  buildWaitDagImportRequest,
  CANARY_PROBE_PATH,
  DUAL_LEDGER_PATH,
  invokeCheckpointFileRoute,
  invokeGatewayRoute,
  IPC_UNAVAILABLE_MESSAGE,
  isValidDagId,
  mapGatewayHttpError,
  mapIpcOutcomeError,
  MAX_DAG_ACTIVE_TIMERS,
  MAX_DAG_SUBTASKS,
  OPENLIFE_EVAL_PATH,
  parseCanaryProbeResponse,
  parseDualLedgerResponse,
  parseOpenLifeEvalResponse,
  parseResidencyHhiResponse,
  parseWaitDagExportResponse,
  parseWaitDagImportResponse,
  RESIDENCY_HHI_PATH,
  snapshotToPreviewState,
  UNIFORM_NOT_FOUND_MESSAGE,
  validateSessionId,
  validateWaitDagSnapshot,
  WAIT_DAG_EXPORT_PATH,
  WAIT_DAG_FIXTURE_PRESETS,
  WAIT_DAG_IMPORT_PATH,
  WAIT_DAG_SESSION_PRESETS,
  WAIT_STATE_SCHEMA_V1,
  type WaitDagSnapshotWire,
} from "../src/waitDagGateway.ts";

const VALID_SHA256 = "a".repeat(64);

test("session_id validation enforces ASCII allow-list and rejects traversal/injection", () => {
  assert.equal(isValidDagId("session-wave7_01.ok"), true);
  assert.equal(isValidDagId("A".repeat(128)), true);

  for (const bad of [
    "",
    "A".repeat(129),
    ".",
    "..",
    "a..b",
    "../secret",
    "sess/1",
    "sess\\1",
    "sess&admin=1",
    "sess?x=1",
    "sess#frag",
    "sess%20id",
    "sess id",
    "sess\nid",
    "sess\u0000id",
  ]) {
    assert.equal(isValidDagId(bad), false, `expected invalid id: ${JSON.stringify(bad)}`);
    const res = validateSessionId(bad);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "invalid_session_id");
  }
});

test("all preset nexus.wait_state.v1 fixtures and session presets validate cleanly", () => {
  assert.ok(WAIT_DAG_SESSION_PRESETS.length >= 3);
  for (const preset of WAIT_DAG_SESSION_PRESETS) {
    assert.equal(isValidDagId(preset.id), true);
  }
  assert.ok(WAIT_DAG_FIXTURE_PRESETS.length >= 3);
  for (const fixture of WAIT_DAG_FIXTURE_PRESETS) {
    assert.equal(fixture.snapshot.schema, WAIT_STATE_SCHEMA_V1);
    const checked = validateWaitDagSnapshot(fixture.snapshot);
    assert.equal(checked.ok, true, `fixture ${fixture.id} failed validation`);
    const req = buildWaitDagImportRequest(fixture.snapshot);
    assert.equal(req.ok, true);
    if (req.ok) {
      assert.equal(req.method, "POST");
      assert.equal(req.path, WAIT_DAG_IMPORT_PATH);
      assert.equal(req.headers["Content-Type"], "application/json");
      assert.ok(req.byteLength > 0);
    }
  }
});

test("validateWaitDagSnapshot rejects unknown fields, bounds violations, bad refs, and cycles", () => {
  const base: WaitDagSnapshotWire = WAIT_DAG_FIXTURE_PRESETS[0].snapshot;

  assert.equal(validateWaitDagSnapshot({ ...base, schema: "wrong.v1" }).ok, false);
  assert.equal(validateWaitDagSnapshot({ ...base, extra: true }).ok, false);
  assert.equal(
    validateWaitDagSnapshot({
      ...base,
      timers: [{ ...base.timers[0], unknown_field: 1 }],
      subtasks: [],
    }).ok,
    false,
  );
  assert.equal(
    validateWaitDagSnapshot({
      ...base,
      timers: [{ ...base.timers[0], duration_secs: 0, remaining_secs: 0 }],
      subtasks: [],
    }).ok,
    false,
  );
  assert.equal(
    validateWaitDagSnapshot({
      ...base,
      timers: [{ ...base.timers[0], duration_secs: 901, remaining_secs: 10 }],
      subtasks: [],
    }).ok,
    false,
  );
  assert.equal(
    validateWaitDagSnapshot({
      ...base,
      timers: [{ ...base.timers[0], duration_secs: 30, remaining_secs: 31 }],
      subtasks: [],
    }).ok,
    false,
  );

  const tooManyActive = Array.from({ length: MAX_DAG_ACTIVE_TIMERS + 1 }, (_, i) => ({
    timer_id: `t-${i}`,
    duration_secs: 60,
    remaining_secs: 60,
    wake_on: [],
    active: true,
  }));
  const activeRes = validateWaitDagSnapshot({ ...base, timers: tooManyActive, subtasks: [] });
  assert.equal(activeRes.ok, false);
  if (!activeRes.ok) assert.equal(activeRes.error.code, "parallel_timer_limit_exceeded_32");

  const tooManySubtasks = Array.from({ length: MAX_DAG_SUBTASKS + 1 }, (_, i) => ({
    subtask_id: `s-${i}`,
    kind: "dag_route" as const,
    depends_on: [],
    blocked_by_timers: [],
    priority: 1,
    interrupts_foreground: false,
    completed: false,
  }));
  const subRes = validateWaitDagSnapshot({ ...base, timers: [], subtasks: tooManySubtasks });
  assert.equal(subRes.ok, false);
  if (!subRes.ok) assert.equal(subRes.error.code, "subtask_limit_exceeded_128");

  const badRef = validateWaitDagSnapshot({
    ...base,
    timers: [],
    subtasks: [{ ...base.subtasks[0], blocked_by_timers: ["missing-timer"] }],
  });
  assert.equal(badRef.ok, false);
  if (!badRef.ok) assert.equal(badRef.error.code, "wait_dag_unknown_reference");

  const cycle = validateWaitDagSnapshot({
    ...base,
    timers: [],
    subtasks: [
      {
        subtask_id: "a",
        kind: "dag_route",
        depends_on: ["b"],
        blocked_by_timers: [],
        priority: 1,
        interrupts_foreground: false,
        completed: false,
      },
      {
        subtask_id: "b",
        kind: "dag_route",
        depends_on: ["a"],
        blocked_by_timers: [],
        priority: 1,
        interrupts_foreground: false,
        completed: false,
      },
    ],
  });
  assert.equal(cycle.ok, false);
  if (!cycle.ok) assert.equal(cycle.error.code, "wait_dag_cycle_detected");
});

test("buildWaitDagImportRequest enforces 64 KiB cap (413) and buildWaitDagExportRequest encodes session_id", () => {
  const exp = buildWaitDagExportRequest("session-wave7-demo");
  assert.equal(exp.ok, true);
  if (exp.ok) {
    assert.equal(exp.method, "GET");
    assert.equal(exp.path, `${WAIT_DAG_EXPORT_PATH}?session_id=session-wave7-demo`);
  }
  assert.equal(buildWaitDagExportRequest("../bad").ok, false);

  const hugeTimers = Array.from({ length: 128 }, (_, i) => ({
    timer_id: `t-${"x".repeat(120)}-${i}`,
    duration_secs: 60,
    remaining_secs: 60,
    wake_on: Array.from({ length: 8 }, (__, j) => `ev-${"w".repeat(120)}-${j}`),
    active: false,
  }));
  const tooLarge = buildWaitDagImportRequest({
    schema: WAIT_STATE_SCHEMA_V1,
    session_id: "session-large",
    timers: hugeTimers,
    subtasks: [],
  });
  assert.equal(tooLarge.ok, false);
  if (!tooLarge.ok) {
    assert.equal(tooLarge.error.kind, "too_large");
    assert.equal(tooLarge.error.status, 413);
    assert.equal(tooLarge.error.code, "too_large");
  }
});

test("uniform 404 prevents existence leakage and 400/401/413/429 map cleanly", () => {
  const missing = mapGatewayHttpError(404, {
    error: { message: "session missing completely", code: "not_found" },
  });
  const crossTenant = mapGatewayHttpError(404, {
    error: { message: "belongs to tenant-beta", code: "forbidden" },
  });
  assert.deepEqual(missing, crossTenant);
  assert.equal(missing.kind, "not_found");
  assert.equal(missing.status, 404);
  assert.equal(missing.code, "not_found");
  assert.equal(missing.message, UNIFORM_NOT_FOUND_MESSAGE);

  const e400 = mapGatewayHttpError(400, {
    error: { message: "bad\nline\tpayload", code: "bad_request" },
  });
  assert.equal(e400.kind, "bad_request");
  assert.equal(e400.status, 400);
  assert.equal(e400.message, "bad line payload");

  const e401 = mapGatewayHttpError(401, { error: { message: "detail hidden" } });
  assert.equal(e401.kind, "unauthorized");
  assert.equal(e401.status, 401);
  assert.equal(e401.message, "Authentication required");

  const e413 = mapGatewayHttpError(413, { error: { message: "request too large", code: "too_large" } });
  assert.equal(e413.kind, "too_large");
  assert.equal(e413.status, 413);

  const e429 = mapGatewayHttpError(429, { error: { message: "limit hit", code: "wait_dag_limit_exceeded" } }, "999");
  assert.equal(e429.kind, "rate_limited");
  assert.equal(e429.status, 429);
  assert.equal(e429.retryAfterSecs, 60);
  assert.equal(e429.code, "wait_dag_limit_exceeded");
});

test("parseWaitDagImportResponse and parseWaitDagExportResponse validate payloads and errors", () => {
  const snap = WAIT_DAG_FIXTURE_PRESETS[0].snapshot;
  const imported = parseWaitDagImportResponse(200, {
    ok: true,
    session_id: snap.session_id,
    schema: WAIT_STATE_SCHEMA_V1,
    snapshot: snap,
    schedule: {
      selected_subtask_id: "sub-ready-docs",
      active_timer_count: 2,
      skipped_interrupting: 1,
      ready_subtask_ids: ["sub-ready-docs"],
    },
    interrupts_foreground: false,
  });
  assert.equal(imported.ok, true);
  if (imported.ok) assert.equal(imported.value.schedule.selected_subtask_id, "sub-ready-docs");

  const badInterrupt = parseWaitDagImportResponse(200, {
    ok: true,
    session_id: snap.session_id,
    schema: WAIT_STATE_SCHEMA_V1,
    snapshot: snap,
    schedule: {
      selected_subtask_id: null,
      active_timer_count: 0,
      skipped_interrupting: 0,
      ready_subtask_ids: [],
    },
    interrupts_foreground: true,
  });
  assert.equal(badInterrupt.ok, false);

  const exported = parseWaitDagExportResponse(200, JSON.stringify(snap));
  assert.equal(exported.ok, true);
  if (exported.ok) assert.equal(exported.value.session_id, snap.session_id);

  const exported404 = parseWaitDagExportResponse(404, { error: { message: "cross-tenant" } });
  assert.equal(exported404.ok, false);
  if (!exported404.ok) {
    assert.equal(exported404.error.kind, "not_found");
    assert.equal(exported404.error.message, UNIFORM_NOT_FOUND_MESSAGE);
  }
});

test("mapIpcOutcomeError and invokeGatewayRoute degrade cleanly when bridge is absent", async () => {
  const missingBridge = mapIpcOutcomeError("TypeError: Cannot read properties of undefined (reading 'invoke')");
  assert.equal(missingBridge.kind, "unavailable");
  assert.equal(missingBridge.message, IPC_UNAVAILABLE_MESSAGE);

  const missingCmd = mapIpcOutcomeError("Command wait_dag_import not found");
  assert.equal(missingCmd.kind, "unavailable");

  const embedded404 = mapIpcOutcomeError("gateway HTTP 404: wait dag session not found");
  assert.equal(embedded404.kind, "not_found");
  assert.equal(embedded404.message, UNIFORM_NOT_FOUND_MESSAGE);

  const unavailableRes = await invokeGatewayRoute(
    async () => ({ ok: false, error: "Command wait_dag_export not found" }),
    parseWaitDagExportResponse,
  );
  assert.equal(unavailableRes.ok, false);
  if (!unavailableRes.ok) assert.equal(unavailableRes.error.kind, "unavailable");

  const snap = WAIT_DAG_FIXTURE_PRESETS[2].snapshot;
  const envelopeRes = await invokeGatewayRoute(
    async () => ({ ok: true, value: { status: 200, body: snap } }),
    parseWaitDagExportResponse,
  );
  assert.equal(envelopeRes.ok, true);
  if (envelopeRes.ok) assert.equal(envelopeRes.value.session_id, snap.session_id);

  const envelope404 = await invokeGatewayRoute(
    async () => ({ ok: true, value: { status: 404, body: { error: { message: "hidden" } } } }),
    parseWaitDagExportResponse,
  );
  assert.equal(envelope404.ok, false);
  if (!envelope404.ok) {
    assert.equal(envelope404.error.kind, "not_found");
    assert.equal(envelope404.error.message, UNIFORM_NOT_FOUND_MESSAGE);
  }
});

test("invokeCheckpointFileRoute handles export/restore, cancel, uniform 404, malformed replies, and missing bridge", async () => {
  const snap = WAIT_DAG_FIXTURE_PRESETS[0].snapshot;

  const cancelled = await invokeCheckpointFileRoute(
    async () => ({ ok: true, value: { cancelled: true } }),
    parseWaitDagExportResponse,
  );
  assert.deepEqual(cancelled, { ok: true, cancelled: true });

  const exported = await invokeCheckpointFileRoute(
    async () => ({ ok: true, value: { cancelled: false, reply: { status: 200, body: snap } } }),
    parseWaitDagExportResponse,
  );
  assert.equal(exported.ok, true);
  if (exported.ok && !exported.cancelled) {
    assert.equal(exported.value.session_id, snap.session_id);
    assert.equal(exported.value.timers.length, 2);
  }

  const restored = await invokeCheckpointFileRoute(
    async () => ({
      ok: true,
      value: {
        cancelled: false,
        reply: {
          status: 200,
          body: {
            ok: true,
            session_id: snap.session_id,
            schema: WAIT_STATE_SCHEMA_V1,
            snapshot: snap,
            schedule: {
              selected_subtask_id: "sub-ready-docs",
              active_timer_count: 2,
              skipped_interrupting: 1,
              ready_subtask_ids: ["sub-ready-docs"],
            },
            interrupts_foreground: false,
          },
        },
      },
    }),
    parseWaitDagImportResponse,
  );
  assert.equal(restored.ok, true);
  if (restored.ok && !restored.cancelled) {
    assert.equal(restored.value.schedule.skipped_interrupting, 1);
    assert.equal(restored.value.interrupts_foreground, false);
  }

  const denied404 = await invokeCheckpointFileRoute(
    async () => ({
      ok: true,
      value: { cancelled: false, reply: { status: 404, body: { error: { message: "tenant secret" } } } },
    }),
    parseWaitDagExportResponse,
  );
  assert.equal(denied404.ok, false);
  if (!denied404.ok) {
    assert.equal(denied404.error.kind, "not_found");
    assert.equal(denied404.error.message, UNIFORM_NOT_FOUND_MESSAGE);
  }

  const malformed = await invokeCheckpointFileRoute(
    async () => ({ ok: true, value: { cancelled: false } }),
    parseWaitDagExportResponse,
  );
  assert.equal(malformed.ok, false);
  if (!malformed.ok) assert.equal(malformed.error.kind, "invalid_response");

  const missingCmd = await invokeCheckpointFileRoute(
    async () => ({ ok: false, error: "Command wait_dag_restore_checkpoint_file not found" }),
    parseWaitDagImportResponse,
  );
  assert.equal(missingCmd.ok, false);
  if (!missingCmd.ok) assert.equal(missingCmd.error.kind, "unavailable");
});

test("preview WaitDAG state round-trips through nexus.wait_state.v1 wire format", () => {
  const timers = initialPreviewTimers();
  const subtasks = initialPreviewSubtasks();
  const built = buildSnapshotFromPreview("session-roundtrip", timers, subtasks);
  assert.equal(built.ok, true);
  if (!built.ok) return;
  const round = snapshotToPreviewState(built.snapshot);
  assert.equal(round.sessionId, "session-roundtrip");
  assert.equal(round.timers.length, timers.length);
  assert.equal(round.subtasks.length, subtasks.length);
});

test("wave4 governance request builders and response parsers validate schemas and digests", () => {
  const olReq = buildOpenLifeEvalRequest({
    default_enabled: false,
    wake_interval_secs: 300,
    daily_spend_cap_micro_credits: 5_000_000,
    spent_today_micro_credits: 0,
    proposed_spend_micro_credits: 500_000,
    unsolicited_tokens: ["airdrop-1"],
  });
  assert.equal(olReq.ok, true);
  if (olReq.ok) assert.equal(olReq.path, OPENLIFE_EVAL_PATH);

  const olBadClaim = parseOpenLifeEvalResponse(200, {
    ok: true,
    evaluation: {
      allowed: false,
      state: "QUARANTINED_UNSOLICITED_TOKEN",
      reason: "blocked",
      requires_human: true,
      effective_wake_secs: 300,
      remaining_daily_micro_credits: 5_000_000,
      auto_claimed: true,
      quarantined_tokens: ["airdrop-1"],
    },
  });
  assert.equal(olBadClaim.ok, false);

  const cpReq = buildCanaryProbeRequest({
    service_id: "svc-infer",
    last_known_good: "v1.2.0",
    max_failed_probes: 2,
    max_drift: 0.15,
    probe: { candidate_version: "v1.3.0-rc1", status_code: 200, drift_score: 0.02, has_nan: false },
  });
  assert.equal(cpReq.ok, true);
  if (cpReq.ok) assert.equal(cpReq.path, CANARY_PROBE_PATH);

  const cpBadDigest = parseCanaryProbeResponse(200, {
    ok: true,
    decision: {
      service_id: "svc-infer",
      active_version: "v1.3.0-rc1",
      candidate_version: "v1.3.0-rc1",
      last_known_good: "v1.2.0",
      failed_probes: 0,
      max_failed_probes: 2,
      probe_seq: 1,
      demoted: false,
      state: "canary_healthy",
      receipt_sha256: "not-hex",
    },
  });
  assert.equal(cpBadDigest.ok, false);

  const cpOk = parseCanaryProbeResponse(200, {
    ok: true,
    decision: {
      service_id: "svc-infer",
      active_version: "v1.3.0-rc1",
      candidate_version: "v1.3.0-rc1",
      last_known_good: "v1.2.0",
      failed_probes: 0,
      max_failed_probes: 2,
      probe_seq: 1,
      demoted: false,
      state: "canary_healthy",
      receipt_sha256: VALID_SHA256,
    },
  });
  assert.equal(cpOk.ok, true);

  const resReq = buildResidencyHhiRequest({
    data_residency: "private",
    target_residency: "private",
    provider_shares: [25, 25, 25, 25],
  });
  assert.equal(resReq.ok, true);
  if (resReq.ok) assert.equal(resReq.path, RESIDENCY_HHI_PATH);

  const resOk = parseResidencyHhiResponse(200, {
    ok: true,
    evaluation: {
      allowed: true,
      data_residency: "private",
      target_residency: "private",
      reason: "residency_route_permitted",
      hhi: 0.25,
      hhi_threshold: 0.25,
      hhi_alert: false,
      hhi_status: "healthy",
      alerts: [],
      policy_digest_sha256: VALID_SHA256,
    },
  });
  assert.equal(resOk.ok, true);
});

test("dual ledger manual sync validates 13 chains / 12 exchanges BigInt parity, 429 shed, FLM-05, and offline fallback", async () => {
  const req = buildDualLedgerRequest();
  assert.equal(req.method, "GET");
  assert.equal(req.path, DUAL_LEDGER_PATH);

  const chains = DUAL_LEDGER_CHAINS.map((c) => c.id);
  const exchanges = DUAL_LEDGER_EXCHANGES.map((e) => e.id);
  const samples = samplePreviewReceipts();

  const adminOk = parseDualLedgerResponse(200, {
    supported_chains: chains,
    supported_exchanges: exchanges,
    receipt_count: samples.length,
    receipts: samples,
    utilization_rho: 0.84,
    free_os_ram_mib: 512,
  });
  assert.equal(adminOk.ok, true);
  if (adminOk.ok) {
    assert.equal(adminOk.value.chainCount, 13n);
    assert.equal(adminOk.value.exchangeCount, 12n);
    assert.equal(adminOk.value.chainParityOk, true);
    assert.equal(adminOk.value.exchangeParityOk, true);
    assert.equal(adminOk.value.freeByDefault, true);
    assert.equal(adminOk.value.defaultWallets, 0);
    assert.equal(adminOk.value.receiptsAdminVisible, true);
    assert.equal(adminOk.value.totalCreditsDelta, 350n);
    assert.equal(adminOk.value.totalCryptoMicroUsd, 2250n);
    assert.equal(adminOk.value.rhoLoadShed, true);
    assert.equal(adminOk.value.flm05LowRam, true);
  }

  const nonAdminNullReceipts = parseDualLedgerResponse(200, {
    supported_chains: chains,
    supported_exchanges: exchanges,
    receipt_count: 5,
    receipts: null,
  });
  assert.equal(nonAdminNullReceipts.ok, true);
  if (nonAdminNullReceipts.ok) {
    assert.equal(nonAdminNullReceipts.value.receiptsAdminVisible, true);
    assert.equal(nonAdminNullReceipts.value.receipts.length, 0);
    assert.equal(nonAdminNullReceipts.value.receiptCount, 5);
    assert.equal(nonAdminNullReceipts.value.flm05LowRam, false);
    assert.equal(nonAdminNullReceipts.value.freeOsRamMiB, null);
  }

  const countOnly = parseDualLedgerResponse(200, {
    supported_chains: chains,
    supported_exchanges: exchanges,
    receipt_count: 2,
  });
  assert.equal(countOnly.ok, true);
  if (countOnly.ok) {
    assert.equal(countOnly.value.receiptsAdminVisible, false);
  }

  const badParity = parseDualLedgerResponse(200, {
    supported_chains: chains.slice(0, 12),
    supported_exchanges: exchanges,
    receipt_count: 0,
  });
  assert.equal(badParity.ok, false);

  const extraField = parseDualLedgerResponse(200, {
    supported_chains: chains,
    supported_exchanges: exchanges,
    receipt_count: 0,
    unexpected: true,
  });
  assert.equal(extraField.ok, false);

  const shed429 = await invokeGatewayRoute(
    async () => ({ ok: true, value: { status: 429, body: { error: { message: "busy" } }, retry_after_secs: 9 } }),
    parseDualLedgerResponse,
  );
  assert.equal(shed429.ok, false);
  if (!shed429.ok) {
    assert.equal(shed429.error.kind, "rate_limited");
    assert.equal(shed429.error.retryAfterSecs, 9);
  }

  const offline = await invokeGatewayRoute(
    async () => ({ ok: false, error: "Command dual_ledger not found" }),
    parseDualLedgerResponse,
  );
  assert.equal(offline.ok, false);
  if (!offline.ok) {
    assert.equal(offline.error.kind, "unavailable");
    assert.equal(offline.error.message, IPC_UNAVAILABLE_MESSAGE);
  }
});
