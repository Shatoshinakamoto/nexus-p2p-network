/**
 * components/WaitDagPhysicsCard.tsx -- NXH-CON-03/07 & NXH-PROD-03/04:
 * Picker-first WaitDAG parallel timer lane board (15s/30s/1m/5m/15m presets,
 * <= 32 parallel timers, non-interrupting subtask dispatch per CCR-1),
 * Black-Hole v7.1 M/G/1 rho + FLM-05 1024 MiB RAM-floor meter + 4-bucket KV
 * breakdown, and DualLedger free-by-default (0-wallet) status summary.
 *
 * Security:
 *   - Calls gateway routes POST /v1/agent/waits/dag/import and
 *     GET /v1/agent/waits/dag/export?session_id= strictly through the existing
 *     src/ipc.ts Tauri IPC wrapper and src/waitDagGateway.ts validators; degrades
 *     cleanly to local preview when no setup folder or live IPC bridge is connected.
 *   - Never fabricates live node metrics or wallet balances; surfaces a uniform
 *     "Session not found" state on HTTP 404 (CWE-203, CWE-639).
 *   - Renders all IDs, labels, and events as React text only (CWE-79), with no
 *     inline styles (CSP style-src 'self'), no <img>, and no <i> elements.
 *   - Enforces CCR-1 (skipping interrupts_foreground subtasks), CCR-2 (no
 *     CLI-only switches), CCR-3 (pickers before text boxes, no free-form JSON
 *     textbox), and CCR-5 (zero polling timers; explicit button press only).
 */
import { useMemo, useState } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import {
  buildSnapshotFromPreview,
  buildWaitDagExportRequest,
  buildWaitDagImportRequest,
  invokeCheckpointFileRoute,
  invokeGatewayRoute,
  parseWaitDagExportResponse,
  parseWaitDagImportResponse,
  snapshotToPreviewState,
  UNIFORM_NOT_FOUND_MESSAGE,
  validateWaitDagSnapshot,
  WAIT_DAG_FIXTURE_PRESETS,
  WAIT_DAG_SESSION_PRESETS,
  WAIT_STATE_SCHEMA_V1,
  type GatewayClientError,
} from "../waitDagGateway.ts";
import { Badge, Button, Checkbox, Field, Panel, Select } from "./ui/index.tsx";
import {
  addParallelTimer,
  DUAL_LEDGER_COUNTS,
  evaluatePhysicsPreview,
  formatDurationLabel,
  formatGiBFromBytes,
  initialPreviewSubtasks,
  initialPreviewTimers,
  MAX_PARALLEL_TIMERS,
  MIN_FREE_OS_RAM_MIB,
  MIN_NVME_FREE_GIB,
  RHO_LOAD_SHED_THRESHOLD,
  scheduleNonInterruptingSubtask,
  TIMER_PRESETS_SECS,
  triggerWakeEvent,
  WAKE_EVENT_PRESETS,
  type TimerPresetSecs,
  type WaitDagTimer,
} from "./WaitDagPhysicsModel.ts";

const RHO_PRESETS = [
  { id: "0.35", label: "Calm (rho = 0.35)", value: 0.35 },
  { id: "0.55", label: "Healthy (rho = 0.55)", value: 0.55 },
  { id: "0.78", label: "Near knee (rho = 0.78)", value: 0.78 },
  { id: "0.82", label: "Load-shed 429 (rho = 0.82)", value: 0.82 },
  { id: "1.05", label: "Saturated (rho = 1.05)", value: 1.05 },
] as const;

const RAM_PRESETS = [
  { id: "4096", label: "4096 MiB free (healthy)", value: 4096 },
  { id: "1536", label: "1536 MiB free (tight)", value: 1536 },
  { id: "512", label: "512 MiB free (FLM-05 pause)", value: 512 },
] as const;

const K_POOL_PRESETS = [
  { id: "homogeneous", label: "Homogeneous [2, 2, 2]", counts: [2, 2, 2] },
  { id: "mixed", label: "Mixed [2, 4, 2] (rejected)", counts: [2, 4, 2] },
] as const;

const SAMPLE_KV_BUCKETS = {
  weights: 2147483648n,
  ssm: 33554432n,
  hotKv: 268435456n,
  coldSsd: 1073741824n,
} as const;

type SyncBadgeState = "preview" | "synced" | "not_found" | "error";

export function WaitDagPhysicsCard() {
  const app = useApp();
  const dir = app.dir.trim();

  const [timers, setTimers] = useState<WaitDagTimer[]>(() => initialPreviewTimers());
  const [subtasks, setSubtasks] = useState(() => initialPreviewSubtasks());
  const [nextIndex, setNextIndex] = useState(1);
  const [presetSecs, setPresetSecs] = useState<TimerPresetSecs>(300);
  const [wakeEvent, setWakeEvent] = useState<string>(WAKE_EVENT_PRESETS[0]);
  const [timerError, setTimerError] = useState<string | null>(null);

  const [selectedSessionId, setSelectedSessionId] = useState<string>(WAIT_DAG_SESSION_PRESETS[0].id);
  const [selectedFixtureId, setSelectedFixtureId] = useState<string>(WAIT_DAG_FIXTURE_PRESETS[0].id);
  const [syncBusy, setSyncBusy] = useState(false);
  const [syncState, setSyncState] = useState<SyncBadgeState>("preview");
  const [syncMessage, setSyncMessage] = useState<string>("");
  const [syncError, setSyncError] = useState<string | null>(null);
  const [lastSyncedSession, setLastSyncedSession] = useState<string | null>(null);

  const [rhoChoice, setRhoChoice] = useState("0.55");
  const [ramChoice, setRamChoice] = useState("4096");
  const [nvmeFreeGiB, setNvmeFreeGiB] = useState(64);
  const [kPoolChoice, setKPoolChoice] = useState("homogeneous");
  const [autoPayEnabled, setAutoPayEnabled] = useState(false);

  const decision = useMemo(
    () => scheduleNonInterruptingSubtask(timers, subtasks),
    [timers, subtasks],
  );

  const physics = useMemo(() => {
    const rho = RHO_PRESETS.find((r) => r.id === rhoChoice)?.value ?? 0.55;
    const ram = RAM_PRESETS.find((r) => r.id === ramChoice)?.value ?? 4096;
    const loops = K_POOL_PRESETS.find((k) => k.id === kPoolChoice)?.counts ?? [2, 2, 2];
    return evaluatePhysicsPreview({
      utilizationRho: rho,
      freeOsRamMiB: ram,
      nvmeFreeGiB,
      loopCountsInBatch: [...loops],
      kvBuckets: SAMPLE_KV_BUCKETS,
      providerShares: [25, 25, 25, 25],
      flowInGbPerDay: 25,
      flowOutGbPerDay: 10,
    });
  }, [rhoChoice, ramChoice, nvmeFreeGiB, kPoolChoice]);

  function handleAddTimer() {
    const timerId = `t-preset-${nextIndex}`;
    const result = addParallelTimer(timers, {
      timerId,
      durationSecs: presetSecs,
      remainingSecs: presetSecs,
      wakeOn: [wakeEvent],
      active: true,
    });
    if (!result.ok) {
      setTimerError(result.error);
      return;
    }
    setTimers(result.timers);
    setNextIndex((n) => n + 1);
    setTimerError(null);
  }

  function handleWakeEvent(ev: string) {
    const { timers: updated } = triggerWakeEvent(timers, ev);
    setTimers(updated);
    setTimerError(null);
  }

  function handleCancelTimer(timerId: string) {
    setTimers((prev) =>
      prev.map((t) => (t.timerId === timerId ? { ...t, active: false, remainingSecs: 0 } : t)),
    );
  }

  function applyGatewayError(err: GatewayClientError) {
    if (err.kind === "not_found") {
      setSyncState("not_found");
      setSyncError(UNIFORM_NOT_FOUND_MESSAGE);
      setSyncMessage("");
      return;
    }
    if (err.kind === "unavailable") {
      setSyncState("preview");
      setSyncError(null);
      setSyncMessage(err.message);
      return;
    }
    setSyncState("error");
    setSyncError(err.message);
    setSyncMessage("");
  }

  async function runImportSnapshot(candidate: unknown, sourceLabel: string) {
    const req = buildWaitDagImportRequest(candidate);
    if (!req.ok) {
      applyGatewayError(req.error);
      return;
    }
    if (!dir) {
      setSyncState("preview");
      setSyncError(null);
      setSyncMessage("Open a gateway setup folder on the Setup page to call /v1/agent/waits/dag/import; showing local preview only.");
      return;
    }
    const parsed = validateWaitDagSnapshot(JSON.parse(req.body));
    if (!parsed.ok) {
      applyGatewayError(parsed.error);
      return;
    }
    setSyncBusy(true);
    const res = await invokeGatewayRoute(
      () => ipc.waitDagImport(dir, parsed.snapshot),
      parseWaitDagImportResponse,
    );
    setSyncBusy(false);
    if (!res.ok) {
      applyGatewayError(res.error);
      return;
    }
    const next = snapshotToPreviewState(res.value.snapshot);
    setTimers(next.timers);
    setSubtasks(next.subtasks);
    setLastSyncedSession(res.value.session_id);
    setSyncState("synced");
    setSyncError(null);
    setSyncMessage(
      `${sourceLabel} imported to ${res.value.session_id} (${res.value.schema}): ${res.value.schedule.active_timer_count} active timer(s), skipped interrupting ${res.value.schedule.skipped_interrupting}.`,
    );
  }

  async function handleImportFixture() {
    const fixture = WAIT_DAG_FIXTURE_PRESETS.find((f) => f.id === selectedFixtureId) ?? WAIT_DAG_FIXTURE_PRESETS[0];
    await runImportSnapshot(
      { ...fixture.snapshot, session_id: selectedSessionId },
      `Fixture "${fixture.id}"`,
    );
  }

  async function handleImportCurrentPreview() {
    const built = buildSnapshotFromPreview(selectedSessionId, timers, subtasks);
    if (!built.ok) {
      applyGatewayError(built.error);
      return;
    }
    await runImportSnapshot(built.snapshot, "Current preview");
  }

  async function handleExportSession() {
    const req = buildWaitDagExportRequest(selectedSessionId);
    if (!req.ok) {
      applyGatewayError(req.error);
      return;
    }
    if (!dir) {
      setSyncState("preview");
      setSyncError(null);
      setSyncMessage("Open a gateway setup folder on the Setup page to call /v1/agent/waits/dag/export; showing local preview only.");
      return;
    }
    setSyncBusy(true);
    const res = await invokeGatewayRoute(
      () => ipc.waitDagExport(dir, req.sessionId),
      parseWaitDagExportResponse,
    );
    setSyncBusy(false);
    if (!res.ok) {
      applyGatewayError(res.error);
      return;
    }
    const next = snapshotToPreviewState(res.value);
    setTimers(next.timers);
    setSubtasks(next.subtasks);
    setLastSyncedSession(res.value.session_id);
    setSyncState("synced");
    setSyncError(null);
    setSyncMessage(
      `Exported ${res.value.session_id} (${res.value.schema}): ${res.value.timers.length} timer(s), ${res.value.subtasks.length} subtask(s).`,
    );
  }

  async function handleExportCheckpointFile() {
    const req = buildWaitDagExportRequest(selectedSessionId);
    if (!req.ok) {
      applyGatewayError(req.error);
      return;
    }
    if (!dir) {
      setSyncState("preview");
      setSyncError(null);
      setSyncMessage("Open a gateway setup folder on the Setup page to export a checkpoint file; showing local preview only.");
      return;
    }
    setSyncBusy(true);
    const res = await invokeCheckpointFileRoute(
      () => ipc.waitDagExportCheckpointFile(dir, req.sessionId),
      parseWaitDagExportResponse,
    );
    setSyncBusy(false);
    if (!res.ok) {
      applyGatewayError(res.error);
      return;
    }
    if (res.cancelled) {
      setSyncError(null);
      setSyncMessage("Checkpoint export cancelled.");
      return;
    }
    const next = snapshotToPreviewState(res.value);
    setTimers(next.timers);
    setSubtasks(next.subtasks);
    setLastSyncedSession(res.value.session_id);
    setSyncState("synced");
    setSyncError(null);
    setSyncMessage(
      `Exported checkpoint for ${res.value.session_id} (${res.value.schema}): ${res.value.timers.length} timer(s), ${res.value.subtasks.length} subtask(s).`,
    );
  }

  async function handleRestoreCheckpointFile() {
    if (!dir) {
      setSyncState("preview");
      setSyncError(null);
      setSyncMessage("Open a gateway setup folder on the Setup page to restore a checkpoint file; showing local preview only.");
      return;
    }
    setSyncBusy(true);
    const res = await invokeCheckpointFileRoute(
      () => ipc.waitDagRestoreCheckpointFile(dir),
      parseWaitDagImportResponse,
    );
    setSyncBusy(false);
    if (!res.ok) {
      applyGatewayError(res.error);
      return;
    }
    if (res.cancelled) {
      setSyncError(null);
      setSyncMessage("Checkpoint restore cancelled.");
      return;
    }
    const next = snapshotToPreviewState(res.value.snapshot);
    setTimers(next.timers);
    setSubtasks(next.subtasks);
    setLastSyncedSession(res.value.session_id);
    if (WAIT_DAG_SESSION_PRESETS.some((p) => p.id === res.value.session_id)) {
      setSelectedSessionId(res.value.session_id);
    }
    setSyncState("synced");
    setSyncError(null);
    setSyncMessage(
      `Restored checkpoint for ${res.value.session_id} (${res.value.schema}): ${res.value.schedule.active_timer_count} active timer(s), skipped interrupting ${res.value.schedule.skipped_interrupting}.`,
    );
  }

  function handleResetPreview() {
    setTimers(initialPreviewTimers());
    setSubtasks(initialPreviewSubtasks());
    setNextIndex(1);
    setTimerError(null);
    setSyncState("preview");
    setSyncError(null);
    setSyncMessage("");
    setLastSyncedSession(null);
  }

  const syncTone =
    syncState === "synced" ? "ok" : syncState === "not_found" || syncState === "error" ? "err" : "info";
  const syncBadgeLabel =
    syncState === "synced"
      ? "Live synced"
      : syncState === "not_found"
        ? UNIFORM_NOT_FOUND_MESSAGE
        : syncState === "error"
          ? "Sync error"
          : "Preview only";

  return (
    <Panel
      title="WaitDAG timers, M/G/1 physics & free-by-default status"
      note={`Bounded non-interrupting parallel waits (1..=900 s, max 32 active) run alongside background DAG/P2P subtasks while skipping foreground-interrupting work (CCR-1). Explicit import/export calls ${WAIT_STATE_SCHEMA_V1} via Tauri IPC with zero polling (CCR-5); physics & DualLedger meters remain local preview.`}
      actions={
        <div className="flex flex-wrap gap-2">
          <Badge round tone={syncTone}>{syncBadgeLabel}</Badge>
          <Button onClick={handleResetPreview}>Reset preview</Button>
        </div>
      }
    >
      <div className="grid gap-3 rounded-lg border border-line bg-well p-3 md:grid-cols-3">
        <Field label="Gateway session picker">
          <Select value={selectedSessionId} onChange={(e) => setSelectedSessionId(e.target.value)}>
            {WAIT_DAG_SESSION_PRESETS.map((s) => (
              <option key={s.id} value={s.id}>{s.label}</option>
            ))}
          </Select>
        </Field>
        <Field label={`Preset ${WAIT_STATE_SCHEMA_V1} fixture`}>
          <Select value={selectedFixtureId} onChange={(e) => setSelectedFixtureId(e.target.value)}>
            {WAIT_DAG_FIXTURE_PRESETS.map((f) => (
              <option key={f.id} value={f.id}>{f.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="Manual gateway sync (no polling)">
          <div className="flex flex-wrap gap-1.5">
            <Button
              variant="primary"
              className="min-h-8 px-2.5 text-xs"
              disabled={syncBusy}
              onClick={() => void handleImportFixture()}
            >
              Import fixture
            </Button>
            <Button
              className="min-h-8 px-2.5 text-xs"
              disabled={syncBusy}
              onClick={() => void handleExportSession()}
            >
              Export session
            </Button>
            <Button
              className="min-h-8 px-2.5 text-xs"
              disabled={syncBusy}
              onClick={() => void handleImportCurrentPreview()}
            >
              Import preview
            </Button>
            <Button
              className="min-h-8 px-2.5 text-xs"
              disabled={syncBusy}
              onClick={() => void handleExportCheckpointFile()}
            >
              Export checkpoint
            </Button>
            <Button
              className="min-h-8 px-2.5 text-xs"
              disabled={syncBusy}
              onClick={() => void handleRestoreCheckpointFile()}
            >
              Restore checkpoint
            </Button>
          </div>
        </Field>
        {(syncError || syncMessage || lastSyncedSession) && (
          <div className="md:col-span-3">
            {syncError && (
              <div role="alert" className="rounded-md border border-line bg-err-soft px-3 py-2 text-xs text-err">
                {syncError}
              </div>
            )}
            {!syncError && syncMessage && (
              <div role="status" className="rounded-md border border-line bg-panel px-3 py-2 text-xs text-muted">
                {syncMessage}
              </div>
            )}
          </div>
        )}
      </div>
      <div className="grid gap-3 md:grid-cols-4">
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Active timers</div>
          <div className="text-lg font-bold">{`${decision.activeTimerCount} / ${MAX_PARALLEL_TIMERS}`}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Next non-interrupting route</div>
          <div className="truncate font-mono text-sm font-bold">
            {decision.selectedSubtaskId ?? "none ready"}
          </div>
          <div className="text-xs text-muted">{`Skipped interrupting: ${decision.skippedInterrupting}`}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">{`M/G/1 rho (shed >= ${RHO_LOAD_SHED_THRESHOLD})`}</div>
          <div className="text-lg font-bold">{physics.utilizationRho.toFixed(2)}</div>
          <div className="text-xs text-muted">
            {physics.loadShed429
              ? `429 Retry-After: ${physics.retryAfterSecs}s`
              : `W_q/E[S]: ${(physics.queueWaitFactor ?? 0).toFixed(2)}x`}
          </div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">{`FLM-05 RAM floor (>= ${MIN_FREE_OS_RAM_MIB} MiB)`}</div>
          <div className="text-lg font-bold">{physics.flm05Paused ? "Paused" : "Healthy"}</div>
          <div className="text-xs text-muted">{`NVMe >= ${MIN_NVME_FREE_GIB} GiB: ${physics.nvmeThrottle ? "throttled" : "ok"}`}</div>
        </div>
      </div>

      <div className="grid gap-3 border-t border-line pt-3 md:grid-cols-3">
        <Field label="Timer duration preset (max 15m)">
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Timer duration presets">
            {TIMER_PRESETS_SECS.map((secs) => (
              <Button
                key={secs}
                variant={presetSecs === secs ? "primary" : "default"}
                className="min-h-8 px-2.5 text-xs"
                onClick={() => setPresetSecs(secs)}
              >
                {formatDurationLabel(secs)}
              </Button>
            ))}
          </div>
        </Field>
        <Field label="wake_on event picker">
          <Select value={wakeEvent} onChange={(e) => setWakeEvent(e.target.value)}>
            {WAKE_EVENT_PRESETS.map((ev) => (
              <option key={ev} value={ev}>{ev}</option>
            ))}
          </Select>
        </Field>
        <Field label="Schedule parallel timer">
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={handleAddTimer}>
              {`Add ${formatDurationLabel(presetSecs)} timer`}
            </Button>
            <Button onClick={() => handleWakeEvent(wakeEvent)}>
              {`Wake ${wakeEvent}`}
            </Button>
          </div>
        </Field>
      </div>

      {timerError && (
        <div role="alert" className="rounded-lg border border-line bg-err-soft px-3 py-2 text-xs text-err">
          {`Rejected timer: ${timerError}`}
        </div>
      )}

      <div className="grid gap-3 md:grid-cols-2">
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="mb-2 text-xs font-semibold text-fg">Parallel WaitTimers</div>
          <ul className="m-0 flex list-none flex-col gap-2 p-0 text-xs">
            {timers.map((t) => (
              <li key={t.timerId} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line bg-panel px-2.5 py-2">
                <span className="font-mono">{t.timerId}</span>
                <span className="text-muted">{`${formatDurationLabel(t.remainingSecs)} / ${formatDurationLabel(t.durationSecs)}`}</span>
                <Badge round tone={t.active ? "info" : "ok"}>
                  {t.active ? "ticking" : "resolved"}
                </Badge>
                {t.active && (
                  <Button className="min-h-7 px-2 text-xs" onClick={() => handleCancelTimer(t.timerId)}>
                    Cancel
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="mb-2 text-xs font-semibold text-fg">Subtasks (CCR-1 non-interrupting)</div>
          <ul className="m-0 flex list-none flex-col gap-2 p-0 text-xs">
            {subtasks.map((s) => {
              const isSelected = decision.selectedSubtaskId === s.subtaskId;
              const isReady = decision.readySubtaskIds.includes(s.subtaskId);
              const tone = s.interruptsForeground ? "warn" : isSelected ? "ok" : isReady ? "info" : "muted";
              const statusText = s.interruptsForeground ? "skipped (interrupts FG)" : isSelected ? "selected" : isReady ? "ready" : "waiting timer";
              return (
                <li key={s.subtaskId} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line bg-panel px-2.5 py-2">
                  <span className="font-mono">{s.subtaskId}</span>
                  <span className="text-muted">{`${s.kind} · p${s.priority}`}</span>
                  <Badge round tone={tone}>{statusText}</Badge>
                </li>
              );
            })}
          </ul>
        </div>
      </div>

      <div className="grid gap-3 border-t border-line pt-3 md:grid-cols-3">
        <Field label="M/G/1 load scenario">
          <Select value={rhoChoice} onChange={(e) => setRhoChoice(e.target.value)}>
            {RHO_PRESETS.map((p) => (
              <option key={p.id} value={p.id}>{p.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="Free OS RAM scenario (FLM-05)">
          <Select value={ramChoice} onChange={(e) => setRamChoice(e.target.value)}>
            {RAM_PRESETS.map((p) => (
              <option key={p.id} value={p.id}>{p.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="Dory 2.0 loop-count batch & NVMe">
          <Select value={kPoolChoice} onChange={(e) => setKPoolChoice(e.target.value)}>
            {K_POOL_PRESETS.map((p) => (
              <option key={p.id} value={p.id}>{p.label}</option>
            ))}
          </Select>
          <div className="mt-1 flex gap-1.5">
            <Button className="min-h-7 px-2 text-xs" variant={nvmeFreeGiB >= MIN_NVME_FREE_GIB ? "primary" : "default"} onClick={() => setNvmeFreeGiB(64)}>
              NVMe 64 GiB
            </Button>
            <Button className="min-h-7 px-2 text-xs" variant={nvmeFreeGiB < MIN_NVME_FREE_GIB ? "danger" : "default"} onClick={() => setNvmeFreeGiB(12)}>
              NVMe 12 GiB
            </Button>
          </div>
        </Field>
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs" aria-live="polite">
        <Badge round tone={physics.admitted ? "ok" : "err"}>
          {physics.admitted ? "Square Gate: admitted" : "Square Gate: shed / paused"}
        </Badge>
        <span className="text-muted">
          {`4-bucket KV total: ${formatGiBFromBytes(physics.totalKvBytes)} (weights ${formatGiBFromBytes(SAMPLE_KV_BUCKETS.weights)}, ssm ${formatGiBFromBytes(SAMPLE_KV_BUCKETS.ssm)}, hot ${formatGiBFromBytes(SAMPLE_KV_BUCKETS.hotKv)}, cold ${formatGiBFromBytes(SAMPLE_KV_BUCKETS.coldSsd)})`}
        </span>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-3 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <Badge round tone="ok">{`DualLedger: ${DUAL_LEDGER_COUNTS.defaultWallets}-wallet free-by-default`}</Badge>
          <span className="text-muted">
            {`${DUAL_LEDGER_COUNTS.chains} chains / ${DUAL_LEDGER_COUNTS.exchanges} exchanges ready for opt-in settlement`}
          </span>
        </div>
        <Checkbox
          label="Opt-in auto-pay (disabled by default)"
          hint="Always off by default; requires explicit wallet connection and spending caps."
          checked={autoPayEnabled}
          onChange={setAutoPayEnabled}
        />
      </div>
    </Panel>
  );
}
