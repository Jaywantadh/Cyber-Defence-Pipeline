"use client";

import { AppShell } from "@/components/AppShell";
import type { QueryCardState } from "@/components/charts/CommandCenterCharts";
import { useSmoothScroll } from "@/components/scroll/SmoothScrollProvider";
import { EmptyState, ErrorState, PageHeader, Panel, RelativeTime, Skeleton, useToast } from "@/components/ui/LayoutPrimitives";
import { ApiClientError } from "@/lib/api/client";
import {
  useAutonomy,
  useMe,
  useNotificationsLog,
  usePolicy,
  usePolicyVersions,
  useResetBreaker,
  useRollbackPolicy,
  useUpdatePolicy,
} from "@/lib/api/hooks";
import type { AutonomyStatusResponse } from "@/lib/api/types";
import { Lock, RotateCcw, ShieldCheck, ShieldOff } from "lucide-react";
import dynamic from "next/dynamic";
import { useEffect, useMemo, useState } from "react";

const AutonomyGaugeCard = dynamic(
  () => import("@/components/charts/CommandCenterCharts").then((m) => m.AutonomyGaugeCard),
  { ssr: false, loading: () => <Skeleton height="220px" withLogo label="Loading autonomy gauge…" /> }
);

const NOTIFY_EVENTS = [
  "ESCALATION_HIGH",
  "AUTONOMOUS_ACTION",
  "CIRCUIT_BREAKER_TRIPPED",
  "CHAIN_VERIFY_FAILED",
  "POLICY_CHANGED",
] as const;

const PROTECTED_INVARIANTS = [
  { key: "ISOLATE_FLOW / TERMINATE_PROCESS / RESET_CREDENTIALS", value: "severity 1.0", reason: "Destructive actions always require human review." },
  { key: "fail_open_unknown_action", value: "false (locked)", reason: "Unknown or missing actions fail closed to ASSIST." },
  { key: "allow_human_decision_overwrite", value: "false (locked)", reason: "Recorded human decisions cannot be overwritten." },
];

export default function AutonomyPolicyPage() {
  const { pushToast } = useToast();
  const { stop, start } = useSmoothScroll();
  const me = useMe();
  const policyQ = usePolicy();
  const versionsQ = usePolicyVersions();
  const autonomyQ = useAutonomy();
  const notifQ = useNotificationsLog();

  const updatePolicy = useUpdatePolicy();
  const rollbackMut = useRollbackPolicy();
  const resetBreaker = useResetBreaker();

  const isAdmin = (me.data?.role || "").toUpperCase() === "ADMIN";
  const active = useMemo(
    () => ((policyQ.data as { policy?: Record<string, unknown> } | undefined)?.policy ?? policyQ.data ?? {}) as Record<string, unknown>,
    [policyQ.data]
  );

  const [draft, setDraft] = useState<Record<string, unknown>>({});
  const [reason, setReason] = useState("");
  const [formErr, setFormErr] = useState<string | null>(null);

  const [enableModalOpen, setEnableModalOpen] = useState(false);
  const [enableTyped, setEnableTyped] = useState("");
  const [enableReason, setEnableReason] = useState("");

  const [breakerReason, setBreakerReason] = useState("");
  const [diffA, setDiffA] = useState<number>(0);
  const [diffB, setDiffB] = useState<number>(0);
  const [rollbackReason, setRollbackReason] = useState("");

  useEffect(() => {
    if (active && Object.keys(active).length > 0) {
      setDraft({
        observe_threshold: Number(active.observe_threshold ?? 0.3),
        high_risk_band: Number(active.high_risk_band ?? 0.7),
        autonomous_min_confidence: Number(active.autonomous_min_confidence ?? 0.9),
        autonomous_max_per_hour: Number(active.autonomous_max_per_hour ?? 20),
        circuit_breaker_max_false_actions: Number(active.circuit_breaker_max_false_actions ?? 3),
        reversible_proposal_min_confidence: Number(active.reversible_proposal_min_confidence ?? 0.9),
        asset_aware_risk: Boolean(active.asset_aware_risk ?? false),
        criticality_weight: Number(active.criticality_weight ?? 0.15),
        blast_weight: Number(active.blast_weight ?? 0.15),
        severity_weights: {
          RATE_LIMIT_FLOW: Number((active.severity_weights as Record<string, number> | undefined)?.RATE_LIMIT_FLOW ?? 0.6),
          SANDBOX_PROCESS: Number((active.severity_weights as Record<string, number> | undefined)?.SANDBOX_PROCESS ?? 0.6),
          REQUIRE_MFA_STEPUP: Number((active.severity_weights as Record<string, number> | undefined)?.REQUIRE_MFA_STEPUP ?? 0.6),
          FLAG_FOR_REVIEW: Number((active.severity_weights as Record<string, number> | undefined)?.FLAG_FOR_REVIEW ?? 0.5),
        },
        notify_on: Array.isArray(active.notify_on) ? active.notify_on : [...NOTIFY_EVENTS],
      });
    }
  }, [active]);

  useEffect(() => {
    if (enableModalOpen) {
      stop();
      return () => start();
    }
    return undefined;
  }, [enableModalOpen, stop, start]);

  const changes = useMemo(() => {
    const out: Record<string, { oldVal: unknown; newVal: unknown }> = {};
    for (const [k, v] of Object.entries(draft)) {
      if (k === "severity_weights" && v && typeof v === "object") {
        const oldSw = (active.severity_weights as Record<string, number> | undefined) ?? {};
        const newSw = v as Record<string, number>;
        const diffOld: Record<string, number> = {};
        const diffNew: Record<string, number> = {};
        for (const [sk, sv] of Object.entries(newSw)) {
          if (Number(oldSw[sk]) !== Number(sv)) {
            diffOld[sk] = Number(oldSw[sk]);
            diffNew[sk] = Number(sv);
          }
        }
        if (Object.keys(diffNew).length > 0) {
          out[k] = { oldVal: diffOld, newVal: diffNew };
        }
        continue;
      }
      const oldV = active[k];
      if (JSON.stringify(oldV) !== JSON.stringify(v)) {
        out[k] = { oldVal: oldV, newVal: v };
      }
    }
    return out;
  }, [draft, active]);

  const versions = useMemo(() => versionsQ.data?.versions ?? [], [versionsQ.data]);

  useEffect(() => {
    if (versions.length >= 2) {
      setDiffA(Number(versions[1].version));
      setDiffB(Number(versions[0].version));
    } else if (versions.length === 1) {
      setDiffA(0);
      setDiffB(Number(versions[0].version));
    }
  }, [versions]);

  const verCompare = useMemo(() => {
    const cfgA = (versions.find((v) => Number(v.version) === diffA)?.config ?? {}) as Record<string, unknown>;
    const cfgB = (versions.find((v) => Number(v.version) === diffB)?.config ?? {}) as Record<string, unknown>;
    const keys = Array.from(new Set([...Object.keys(cfgA), ...Object.keys(cfgB)])).filter((k) => k !== "version");
    return keys
      .filter((k) => JSON.stringify(cfgA[k]) !== JSON.stringify(cfgB[k]))
      .map((k) => ({ key: k, a: cfgA[k], b: cfgB[k] }));
  }, [versions, diffA, diffB]);

  const savePolicy = () => {
    setFormErr(null);
    if (Object.keys(changes).length === 0) {
      setFormErr("No policy fields changed.");
      return;
    }
    if (!reason.trim()) {
      setFormErr("A change reason is required.");
      return;
    }
    const payloadChanges: Record<string, unknown> = {};
    for (const [k, pair] of Object.entries(changes)) payloadChanges[k] = pair.newVal;

    updatePolicy.mutate(
      { changes: payloadChanges, reason: reason.trim() },
      {
        onSuccess: () => {
          setReason("");
          pushToast("Policy updated", "success");
        },
        onError: (e) => {
          setFormErr(e.message);
          pushToast(e.message, "error", e instanceof ApiClientError ? e.requestId : null);
        },
      }
    );
  };

  const aut = autonomyQ.data;
  const autOn = Boolean(aut?.allow_autonomous_act);
  const autCardState: QueryCardState<AutonomyStatusResponse> = {
    data: aut,
    isLoading: autonomyQ.isLoading,
    isError: autonomyQ.isError,
    errorMsg: autonomyQ.error?.message,
    refetch: () => void autonomyQ.refetch(),
  };

  const sev = (draft.severity_weights as Record<string, number> | undefined) ?? {};
  const notifyList = Array.isArray(draft.notify_on) ? (draft.notify_on as string[]) : [];

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <PageHeader
          title="Autonomy & Policy"
          summary="Control when IRIS is allowed to act automatically, set safety limits, and review policy versions."
          guide={{
            title: "Autonomy & Policy",
            whatItIs: "Governs the rules for risk scoring, autonomous containment (ACT tier), and notification triggers. Safety invariants stay locked so destructive actions always need a human.",
            howItWorks: "Edit any threshold below to preview a live diff, enter a reason, and click Save Policy. Every change creates a new version recorded on the audit chain.",
            buttons: [
              { label: "Enable / Disable Autonomy", effect: "Turns automatic reversible containment on or off (requires typing ENABLE AUTONOMY)." },
              { label: "Reset Breaker", effect: "Re-enables autonomy after too many false-positive auto-actions tripped the safety breaker." },
              { label: "Save Policy / Rollback", effect: "Saves a new policy version or restores an older one with a required reason." },
            ],
          }}
        />
        {!isAdmin && (
          <div data-testid="autonomy-readonly-notice" className="t-12" style={{ padding: "0.55rem 0.9rem", borderRadius: "0.375rem", backgroundColor: "var(--accent-soft)", border: "1px solid var(--chip-pending-border)", color: "var(--text-info)" }}>
            Read-only view. Policy edits, autonomy toggles, and breaker resets require ADMIN role.
          </div>
        )}

        {/* Master Switch + Circuit Breaker + Gauge */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <Panel title="Autonomy Master Switch" subtitle="Controls whether eligible reversible actions execute in ACT tier">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.75rem" }}>
              <span data-testid="autonomy-master-status" className="t-16 mono" style={{ fontWeight: 700, color: autOn ? "var(--text-lime)" : "var(--text-secondary)" }}>
                {autOn ? "AUTONOMY ON" : "AUTONOMY OFF"}
              </span>
              {autOn ? (
                <button
                  type="button"
                  data-testid="disable-autonomy-btn"
                  disabled={!isAdmin || updatePolicy.isPending}
                  onClick={() =>
                    updatePolicy.mutate(
                      { changes: { allow_autonomous_act: false }, reason: "Operator disabled autonomy" },
                      { onSuccess: () => pushToast("Autonomy disabled", "info") }
                    )
                  }
                  className="t-12"
                  style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.38rem 0.75rem", borderRadius: "0.375rem", border: "1px solid rgba(239,68,68,0.5)", backgroundColor: "rgba(239,68,68,0.14)", color: "var(--text-danger)", cursor: isAdmin ? "pointer" : "not-allowed", fontWeight: 700 }}
                >
                  <ShieldOff size={13} /> Disable Autonomy
                </button>
              ) : (
                <button
                  type="button"
                  data-testid="enable-autonomy-btn"
                  disabled={!isAdmin || updatePolicy.isPending}
                  onClick={() => {
                    setEnableTyped("");
                    setEnableReason("");
                    setEnableModalOpen(true);
                  }}
                  className="t-12"
                  style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.38rem 0.75rem", borderRadius: "0.375rem", border: "none", backgroundColor: isAdmin ? "#a3e635" : "#334155", color: isAdmin ? "#070b14" : "#94a3b8", cursor: isAdmin ? "pointer" : "not-allowed", fontWeight: 700 }}
                >
                  <ShieldCheck size={13} /> Enable Autonomy
                </button>
              )}
            </div>
            <div className="t-12" style={{ color: "var(--text-secondary)" }}>
              Policy version v{String(active.version ?? 0)}. Autonomy requires reversible action, heuristic verdict SUPPORTS, confidence &gt;= {String(active.autonomous_min_confidence ?? 0.9)}, and non-Tier-2 asset.
            </div>
          </Panel>

          <Panel title="Circuit Breaker" subtitle="Trips when autonomous false-positive disruptions reach the hourly limit">
            <div className="t-13" style={{ display: "grid", gap: "0.35rem" }}>
              <div>
                State:{" "}
                <strong data-testid="breaker-state" className="mono" style={{ color: aut?.circuit_breaker_open ? "var(--text-danger)" : "var(--text-success)" }}>
                  {aut?.circuit_breaker_open ? "OPEN (TRIPPED)" : "CLOSED"}
                </strong>
              </div>
              <div className="t-12 mono" style={{ color: "var(--text-secondary)" }}>
                Executions last hour: {aut?.autonomous_last_hour ?? 0} / {aut?.autonomous_max_per_hour ?? 20}
              </div>
              {aut?.circuit_breaker_reason && (
                <div className="t-12" style={{ color: "var(--text-danger)" }}>{aut.circuit_breaker_reason}</div>
              )}
            </div>
            {isAdmin && (
              <div style={{ display: "flex", gap: "0.45rem", marginTop: "0.25rem" }}>
                <input
                  data-testid="breaker-reset-reason"
                  placeholder="Breaker reset reason (required)..."
                  value={breakerReason}
                  onChange={(e) => setBreakerReason(e.target.value)}
                  className="flex-1 rounded border border-slate-700 bg-[#070b14] px-2.5 py-1 text-xs"
                />
                <button
                  type="button"
                  data-testid="breaker-reset-btn"
                  disabled={!breakerReason.trim() || resetBreaker.isPending}
                  onClick={() =>
                    resetBreaker.mutate(breakerReason.trim(), {
                      onSuccess: () => {
                        setBreakerReason("");
                        pushToast("Circuit breaker reset", "success");
                      },
                      onError: (e) => pushToast(e.message, "error"),
                    })
                  }
                  className="t-12"
                  style={{ padding: "0.32rem 0.65rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", backgroundColor: "var(--bg-raised)", color: "var(--text-primary)", cursor: breakerReason.trim() ? "pointer" : "not-allowed" }}
                >
                  Reset
                </button>
              </div>
            )}
          </Panel>

          <AutonomyGaugeCard query={autCardState} />
        </div>

        {/* Policy Configuration + Protected Invariants */}
        <Panel title="Policy Configuration" subtitle="Grouped thresholds, weights, and notification triggers with diff preview">
          {policyQ.isLoading ? (
            <Skeleton height="220px" />
          ) : policyQ.isError ? (
            <ErrorState message={policyQ.error?.message || "Failed to load policy."} onRetry={() => void policyQ.refetch()} />
          ) : (
            <div style={{ display: "grid", gap: "1rem" }}>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 t-12">
                <div style={{ display: "grid", gap: "0.45rem", padding: "0.75rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-ink)" }}>
                  <strong>Thresholds &amp; Asset Weights</strong>
                  <label>
                    observe_threshold
                    <input type="number" step="0.05" min={0} max={1} disabled={!isAdmin} value={Number(draft.observe_threshold ?? 0.3)} onChange={(e) => setDraft((d) => ({ ...d, observe_threshold: Number(e.target.value) }))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs mt-1" />
                  </label>
                  <label>
                    high_risk_band
                    <input type="number" step="0.05" min={0} max={1} disabled={!isAdmin} value={Number(draft.high_risk_band ?? 0.7)} onChange={(e) => setDraft((d) => ({ ...d, high_risk_band: Number(e.target.value) }))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs mt-1" />
                  </label>
                  <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <input type="checkbox" disabled={!isAdmin} checked={Boolean(draft.asset_aware_risk)} onChange={(e) => setDraft((d) => ({ ...d, asset_aware_risk: e.target.checked }))} />
                    asset_aware_risk
                  </label>
                  <label>
                    criticality_weight / blast_weight
                    <div style={{ display: "flex", gap: 6, marginTop: 4 }}>
                      <input type="number" step="0.05" min={0} max={1} disabled={!isAdmin} value={Number(draft.criticality_weight ?? 0.15)} onChange={(e) => setDraft((d) => ({ ...d, criticality_weight: Number(e.target.value) }))} className="w-1/2 rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs" />
                      <input type="number" step="0.05" min={0} max={1} disabled={!isAdmin} value={Number(draft.blast_weight ?? 0.15)} onChange={(e) => setDraft((d) => ({ ...d, blast_weight: Number(e.target.value) }))} className="w-1/2 rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs" />
                    </div>
                  </label>
                </div>

                <div style={{ display: "grid", gap: "0.45rem", padding: "0.75rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-ink)" }}>
                  <strong>Autonomy Guardrails</strong>
                  <label>
                    autonomous_min_confidence
                    <input type="number" step="0.01" min={0.5} max={1} disabled={!isAdmin} value={Number(draft.autonomous_min_confidence ?? 0.9)} onChange={(e) => setDraft((d) => ({ ...d, autonomous_min_confidence: Number(e.target.value) }))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs mt-1" />
                  </label>
                  <label>
                    autonomous_max_per_hour
                    <input data-testid="policy-max-per-hour" type="number" min={1} max={1000} disabled={!isAdmin} value={Number(draft.autonomous_max_per_hour ?? 20)} onChange={(e) => setDraft((d) => ({ ...d, autonomous_max_per_hour: Number(e.target.value) }))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs mt-1" />
                  </label>
                  <label>
                    circuit_breaker_max_false_actions
                    <input type="number" min={1} max={100} disabled={!isAdmin} value={Number(draft.circuit_breaker_max_false_actions ?? 3)} onChange={(e) => setDraft((d) => ({ ...d, circuit_breaker_max_false_actions: Number(e.target.value) }))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs mt-1" />
                  </label>
                  <label>
                    reversible_proposal_min_confidence
                    <input type="number" step="0.01" min={0.5} max={1} disabled={!isAdmin} value={Number(draft.reversible_proposal_min_confidence ?? 0.9)} onChange={(e) => setDraft((d) => ({ ...d, reversible_proposal_min_confidence: Number(e.target.value) }))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs mt-1" />
                  </label>
                </div>

                <div style={{ display: "grid", gap: "0.45rem", padding: "0.75rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-ink)" }}>
                  <strong>Severity Weights &amp; Notifications</strong>
                  {(["RATE_LIMIT_FLOW", "SANDBOX_PROCESS", "REQUIRE_MFA_STEPUP", "FLAG_FOR_REVIEW"] as const).map((ak) => (
                    <label key={ak} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                      <span className="mono">{ak}</span>
                      <input
                        type="number"
                        step="0.05"
                        min={0}
                        max={1}
                        disabled={!isAdmin}
                        value={Number(sev[ak] ?? 0.6)}
                        onChange={(e) =>
                          setDraft((d) => ({
                            ...d,
                            severity_weights: { ...sev, [ak]: Number(e.target.value) },
                          }))
                        }
                        className="w-20 rounded border border-slate-700 bg-[#0c1322] px-2 py-0.5 text-xs"
                      />
                    </label>
                  ))}
                  <div style={{ marginTop: 4 }}>
                    <div style={{ color: "var(--text-secondary)", marginBottom: 4 }}>notify_on</div>
                    {NOTIFY_EVENTS.map((ev) => (
                      <label key={ev} style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        <input
                          type="checkbox"
                          disabled={!isAdmin}
                          checked={notifyList.includes(ev)}
                          onChange={(e) => {
                            const next = e.target.checked
                              ? [...notifyList, ev]
                              : notifyList.filter((x) => x !== ev);
                            setDraft((d) => ({ ...d, notify_on: next }));
                          }}
                        />
                        <span className="mono">{ev}</span>
                      </label>
                    ))}
                  </div>
                </div>
              </div>

              {/* Protected Invariants (always locked) */}
              <div data-testid="protected-invariants" style={{ padding: "0.75rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)", border: "1px solid var(--border-hairline)" }}>
                <div className="t-12" style={{ fontWeight: 700, marginBottom: "0.4rem", display: "flex", alignItems: "center", gap: 5 }}>
                  <Lock size={13} color="#f59e0b" /> Protected Invariants (Immutable)
                </div>
                <div style={{ display: "grid", gap: "0.35rem" }} className="t-12">
                  {PROTECTED_INVARIANTS.map((inv) => (
                    <div key={inv.key} style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                      <span className="mono" style={{ color: "var(--text-warning)" }}>{inv.key} = {inv.value}</span>
                      <span style={{ color: "var(--text-secondary)" }}>{inv.reason}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Diff preview + save */}
              {Object.keys(changes).length > 0 && (
                <div data-testid="policy-diff-preview" className="t-12 mono" style={{ padding: "0.7rem", borderRadius: "0.375rem", backgroundColor: "rgba(56,189,248,0.08)", border: "1px solid rgba(56,189,248,0.35)" }}>
                  <div style={{ fontWeight: 700, marginBottom: 4 }}>Pending Diff Preview</div>
                  {Object.entries(changes).map(([k, pair]) => (
                    <div key={k}>
                      {k}: <span style={{ color: "var(--text-danger)" }}>{JSON.stringify(pair.oldVal)}</span> →{" "}
                      <span style={{ color: "var(--text-success)" }}>{JSON.stringify(pair.newVal)}</span>
                    </div>
                  ))}
                </div>
              )}

              {formErr && <div data-testid="policy-form-error" className="t-12" style={{ color: "var(--text-danger)" }}>{formErr}</div>}

              {isAdmin && (
                <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
                  <input
                    data-testid="policy-change-reason"
                    placeholder="Change reason (required)..."
                    value={reason}
                    onChange={(e) => {
                      setReason(e.target.value);
                      setFormErr(null);
                    }}
                    className="flex-1 rounded border border-slate-700 bg-[#070b14] px-3 py-1.5 text-xs"
                    style={{ minWidth: "240px" }}
                  />
                  <button
                    type="button"
                    data-testid="policy-save-btn"
                    disabled={updatePolicy.isPending}
                    onClick={savePolicy}
                    className="t-12"
                    style={{ padding: "0.4rem 0.95rem", borderRadius: "0.375rem", border: "none", backgroundColor: "var(--accent)", color: "var(--accent-contrast)", fontWeight: 700, cursor: "pointer" }}
                  >
                    {updatePolicy.isPending ? "Saving…" : "Save Policy"}
                  </button>
                </div>
              )}
            </div>
          )}
        </Panel>

        {/* Version History + Diff + Rollback */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Panel title="Policy Version History & Rollback" subtitle="Immutable version ledger recorded in audit_chain">
            {versions.length === 0 ? (
              <EmptyState title="Version 0 (Default)" description="No custom policy versions saved yet." />
            ) : (
              <div style={{ display: "grid", gap: "0.6rem" }}>
                <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap", alignItems: "center" }} className="t-12">
                  <span>Compare v</span>
                  <select aria-label="Diff version A" value={diffA} onChange={(e) => setDiffA(Number(e.target.value))} className="rounded border border-slate-700 bg-[#070b14] px-2 py-1 text-xs">
                    {versions.map((v) => <option key={String(v.version)} value={Number(v.version)}>v{String(v.version)}</option>)}
                  </select>
                  <span>vs v</span>
                  <select aria-label="Diff version B" value={diffB} onChange={(e) => setDiffB(Number(e.target.value))} className="rounded border border-slate-700 bg-[#070b14] px-2 py-1 text-xs">
                    {versions.map((v) => <option key={String(v.version)} value={Number(v.version)}>v{String(v.version)}</option>)}
                  </select>
                </div>
                {verCompare.length > 0 && (
                  <div className="t-12 mono" style={{ padding: "0.5rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                    {verCompare.map((c) => (
                      <div key={c.key}>{c.key}: {JSON.stringify(c.a)} → {JSON.stringify(c.b)}</div>
                    ))}
                  </div>
                )}
                {isAdmin && (
                  <input
                    data-testid="rollback-reason-input"
                    placeholder="Rollback reason (required before clicking Rollback)..."
                    value={rollbackReason}
                    onChange={(e) => setRollbackReason(e.target.value)}
                    className="rounded border border-slate-700 bg-[#070b14] px-2.5 py-1 text-xs"
                  />
                )}
                <div data-lenis-prevent style={{ maxHeight: "220px", overflowY: "auto", display: "grid", gap: "0.4rem" }}>
                  {versions.map((v) => (
                    <div key={String(v.version)} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, padding: "0.5rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-ink)" }} className="t-12">
                      <div>
                        <span className="mono" style={{ fontWeight: 700, color: "var(--text-info)" }}>v{String(v.version)}</span>{" "}
                        <span>by {String(v.changed_by)} — {String(v.reason)}</span>
                      </div>
                      {isAdmin && (
                        <button
                          type="button"
                          data-testid={`rollback-v${String(v.version)}`}
                          disabled={!rollbackReason.trim() || rollbackMut.isPending}
                          onClick={() =>
                            rollbackMut.mutate(
                              { version: Number(v.version), reason: rollbackReason.trim() },
                              {
                                onSuccess: () => {
                                  setRollbackReason("");
                                  pushToast(`Rolled back to v${String(v.version)}`, "success");
                                },
                                onError: (e) => pushToast(e.message, "error"),
                              }
                            )
                          }
                          className="t-12"
                          style={{ display: "inline-flex", alignItems: "center", gap: 3, padding: "0.22rem 0.5rem", borderRadius: "0.3rem", border: "1px solid var(--border-subtle)", backgroundColor: "transparent", color: rollbackReason.trim() ? "var(--text-primary)" : "#64748b", cursor: rollbackReason.trim() ? "pointer" : "not-allowed" }}
                        >
                          <RotateCcw size={11} /> Rollback
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </Panel>

          <Panel title="Notification Delivery Log" subtitle="Recent webhook, email, and console dispatches">
            {(notifQ.data?.items?.length ?? 0) === 0 ? (
              <EmptyState title="No notifications logged" description="Escalation and governance alerts appear here." />
            ) : (
              <div data-lenis-prevent style={{ maxHeight: "260px", overflowY: "auto", display: "grid", gap: "0.35rem" }}>
                {(notifQ.data?.items ?? []).map((n, i) => (
                  <div key={i} className="t-12 mono" style={{ display: "flex", justifyContent: "space-between", gap: 8, padding: "0.4rem 0.6rem", borderRadius: "0.35rem", backgroundColor: "var(--bg-ink)" }}>
                    <span>{String(n.event_type)} · {String(n.channel)}</span>
                    <span style={{ color: n.ok ? "var(--text-success)" : "var(--text-danger)" }}>{n.ok ? "OK" : String(n.error || "ERR")}</span>
                    <RelativeTime iso={String(n.ts || "")} />
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      </div>

      {/* Typed confirmation modal for enabling autonomy */}
      {enableModalOpen && (
        <div role="dialog" aria-modal="true" aria-label="Enable Autonomy" data-testid="enable-autonomy-dialog" data-lenis-prevent style={{ position: "fixed", inset: 0, zIndex: 80, backgroundColor: "rgba(3,7,18,0.8)", display: "flex", alignItems: "center", justifyContent: "center", padding: "1rem" }}>
          <div style={{ backgroundColor: "var(--bg-panel)", border: "1px solid rgba(163,230,53,0.45)", borderRadius: "0.5rem", padding: "1.25rem", maxWidth: "430px", width: "100%", display: "grid", gap: "0.75rem" }}>
            <h3 className="t-16" style={{ margin: 0, fontWeight: 700 }}>Enable Autonomous ACT Tier</h3>
            <p className="t-12" style={{ margin: 0, color: "var(--text-secondary)" }}>
              Type <strong className="mono" style={{ color: "#bef264" }}>ENABLE AUTONOMY</strong> and provide a reason to activate autonomous execution for eligible reversible actions.
            </p>
            <input data-testid="enable-autonomy-type-input" placeholder="ENABLE AUTONOMY" value={enableTyped} onChange={(e) => setEnableTyped(e.target.value)} className="rounded border border-slate-700 bg-[#070b14] px-3 py-1.5 text-xs mono" />
            <input data-testid="enable-autonomy-reason-input" placeholder="Reason..." value={enableReason} onChange={(e) => setEnableReason(e.target.value)} className="rounded border border-slate-700 bg-[#070b14] px-3 py-1.5 text-xs" />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
              <button type="button" onClick={() => setEnableModalOpen(false)} className="t-12" style={{ padding: "0.35rem 0.75rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", background: "transparent", color: "var(--text-primary)", cursor: "pointer" }}>Cancel</button>
              <button
                type="button"
                data-testid="enable-autonomy-confirm"
                disabled={enableTyped !== "ENABLE AUTONOMY" || !enableReason.trim() || updatePolicy.isPending}
                onClick={() =>
                  updatePolicy.mutate(
                    { changes: { allow_autonomous_act: true }, reason: enableReason.trim() },
                    {
                      onSuccess: () => {
                        setEnableModalOpen(false);
                        pushToast("Autonomy enabled", "success");
                      },
                      onError: (e) => pushToast(e.message, "error"),
                    }
                  )
                }
                className="t-12"
                style={{ padding: "0.35rem 0.85rem", borderRadius: "0.375rem", border: "none", backgroundColor: enableTyped === "ENABLE AUTONOMY" && enableReason.trim() ? "#a3e635" : "#334155", color: enableTyped === "ENABLE AUTONOMY" && enableReason.trim() ? "#070b14" : "#f1f5f9", fontWeight: 700, cursor: "pointer" }}
              >
                Confirm Enable
              </button>
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
