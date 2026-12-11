"use client";

import {
  DecisionBadge,
  RiskBadge,
  SourceBadge,
  TierBadge,
} from "@/components/ui/Badges";
import {
  CopyableMono,
  EmptyState,
  ErrorState,
  Panel,
  RelativeTime,
  Skeleton,
  useToast,
} from "@/components/ui/LayoutPrimitives";
import { DESTRUCTIVE_ACTIONS } from "@/config";
import { ApiClientError } from "@/lib/api/client";
import {
  useChallengeDecision,
  useDecideDecision,
  useDecisionDetail,
  useExplainDecision,
  useMe,
  useUndoDecision,
} from "@/lib/api/hooks";
import { Printer, RefreshCw, ShieldAlert, Sparkles, Undo2 } from "lucide-react";
import dynamic from "next/dynamic";
import { useState } from "react";
import { DestructiveApproveDialog, NoteActionDialog } from "./DecisionModals";

const RiskWaterfallChart = dynamic(
  () => import("./RiskWaterfallChart").then((m) => m.RiskWaterfallChart),
  { ssr: false, loading: () => <Skeleton height="220px" /> }
);

const SECTIONS = [
  { id: "trace", label: "Trace" },
  { id: "risk", label: "Risk" },
  { id: "evidence", label: "Evidence" },
  { id: "mitre", label: "ATT&CK / D3FEND" },
  { id: "redteam", label: "Red-Team" },
  { id: "counterfactual", label: "Counterfactual" },
  { id: "explain", label: "AI Explanation" },
  { id: "history", label: "History & Outcome" },
  { id: "chain", label: "Chain Proof" },
];

export function DecisionDetailView({
  auditId,
  inDrawer = false,
}: {
  auditId: number;
  inDrawer?: boolean;
}) {
  const { pushToast } = useToast();
  const me = useMe();
  const detail = useDecisionDetail(auditId);
  const decide = useDecideDecision();
  const undo = useUndoDecision();
  const challenge = useChallengeDecision();
  const explain = useExplainDecision();

  const [destOpen, setDestOpen] = useState(false);
  const [noteMode, setNoteMode] = useState<"REJECTED" | "OVERRIDDEN" | "UNDO" | null>(null);

  if (detail.isLoading) {
    return (
      <div style={{ display: "grid", gap: "0.75rem" }}>
        <Skeleton height="96px" />
        <Skeleton height="220px" />
        <Skeleton height="200px" />
      </div>
    );
  }

  if (detail.isError || !detail.data) {
    const err = detail.error instanceof ApiClientError ? detail.error : null;
    return (
      <ErrorState
        message={detail.error?.message || "Failed to load decision detail."}
        requestId={err?.requestId}
        onRetry={() => void detail.refetch()}
      />
    );
  }

  const d = detail.data;
  const row = d.decision as Record<string, unknown>;
  const role = (me.data?.role || "VIEWER").toUpperCase();
  const canAct = role === "ANALYST" || role === "ADMIN";
  const humanDec = String(d.human_decision?.decision || row.human_decision || "PENDING").toUpperCase();
  const isPending = humanDec === "PENDING";
  const actionStr = String(row.final_action || row.proposed_action || "NO_ACTION");
  const isDestructive = DESTRUCTIVE_ACTIONS.has(actionStr);
  const isExecuted = Boolean(d.execution);
  const isReversible = new Set(["RATE_LIMIT_FLOW", "SANDBOX_PROCESS", "REQUIRE_MFA_STEPUP"]).has(
    actionStr
  );

  const assetCtx = (d.asset_context || {}) as Record<string, unknown>;
  const redTeamList = d.red_team ?? [];
  const cfList = d.counterfactual ?? [];
  const featList = d.feature_contribution ?? [];
  const chainList = d.chain_events ?? [];
  const rtLatest = redTeamList[redTeamList.length - 1]?.payload as Record<string, unknown> | undefined;
  const cfLatest = cfList[cfList.length - 1]?.payload as Record<string, unknown> | undefined;

  const approveDisabledReason = !canAct
    ? "Requires ANALYST or ADMIN role"
    : !isPending
      ? `Already decided (${humanDec})`
      : null;

  const undoDisabledReason = !canAct
    ? "Requires ANALYST or ADMIN role"
    : !isExecuted
      ? "Not executed yet"
      : !isReversible
        ? "Only reversible actions can be undone"
        : null;

  const handleApproveClick = () => {
    if (isDestructive) {
      setDestOpen(true);
    } else {
      decide.mutate(
        { auditId, body: { decision: "APPROVED" } },
        {
          onSuccess: () => pushToast(`Decision #${auditId} approved`, "success"),
          onError: (e) => pushToast(e.message, "error", e instanceof ApiClientError ? e.requestId : null),
        }
      );
    }
  };

  return (
    <div data-testid="decision-detail" style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
      {/* Header */}
      <Panel>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "0.75rem", flexWrap: "wrap" }}>
          <div style={{ display: "grid", gap: "0.4rem" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
              <span className="t-20 mono tabular" style={{ fontWeight: 700 }}>#{auditId}</span>
              <span className="t-12 mono" style={{ color: "var(--text-secondary)" }}>
                event_id: {String(row.event_id ?? "—")}
              </span>
              <SourceBadge source={String(row.source_agent || "")} />
              <RiskBadge level={String(row.risk_level || "NONE")} />
              <TierBadge tier={String(row.autonomy_tier || "OBSERVE")} />
              <DecisionBadge decision={humanDec} />
            </div>
            <div className="t-13" style={{ display: "flex", gap: "0.9rem", flexWrap: "wrap", color: "var(--text-secondary)" }}>
              <span>
                Target: <strong className="mono" style={{ color: "var(--text-primary)" }}>{String(row.target_entity || row.asset_id || "—")}</strong>
              </span>
              <span>
                Action: <strong className="mono" style={{ color: "var(--text-primary)" }}>{actionStr}</strong>
              </span>
              <span>
                Age: <RelativeTime iso={String(row.timestamp || "")} />
              </span>
            </div>
          </div>

          <div className="no-print" style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
            <button
              type="button"
              data-testid="detail-approve-btn"
              disabled={Boolean(approveDisabledReason) || decide.isPending}
              title={approveDisabledReason || "Approve decision"}
              onClick={handleApproveClick}
              className="t-12"
              style={{
                padding: "0.38rem 0.72rem",
                borderRadius: "0.375rem",
                border: "none",
                backgroundColor: approveDisabledReason ? "#334155" : "#22c55e",
                color: approveDisabledReason ? "#94a3b8" : "#070b14",
                fontWeight: 700,
                cursor: approveDisabledReason ? "not-allowed" : "pointer",
              }}
            >
              Approve
            </button>
            <button
              type="button"
              data-testid="detail-override-btn"
              disabled={Boolean(approveDisabledReason)}
              title={approveDisabledReason || "Override action"}
              onClick={() => setNoteMode("OVERRIDDEN")}
              className="t-12"
              style={{
                padding: "0.38rem 0.72rem",
                borderRadius: "0.375rem",
                border: "1px solid var(--border-subtle)",
                backgroundColor: "transparent",
                color: approveDisabledReason ? "#64748b" : "var(--text-primary)",
                cursor: approveDisabledReason ? "not-allowed" : "pointer",
                fontWeight: 600,
              }}
            >
              Override
            </button>
            <button
              type="button"
              data-testid="detail-reject-btn"
              disabled={Boolean(approveDisabledReason)}
              title={approveDisabledReason || "Reject decision"}
              onClick={() => setNoteMode("REJECTED")}
              className="t-12"
              style={{
                padding: "0.38rem 0.72rem",
                borderRadius: "0.375rem",
                border: "1px solid rgba(239,68,68,0.45)",
                backgroundColor: "rgba(239,68,68,0.12)",
                color: approveDisabledReason ? "var(--text-muted)" : "var(--text-danger)",
                cursor: approveDisabledReason ? "not-allowed" : "pointer",
                fontWeight: 600,
              }}
            >
              Reject
            </button>
            <button
              type="button"
              data-testid="detail-undo-btn"
              disabled={Boolean(undoDisabledReason) || undo.isPending}
              title={undoDisabledReason || "Undo reversible execution"}
              onClick={() => setNoteMode("UNDO")}
              className="t-12"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.3rem",
                padding: "0.38rem 0.65rem",
                borderRadius: "0.375rem",
                border: "1px solid var(--border-subtle)",
                backgroundColor: "transparent",
                color: undoDisabledReason ? "#64748b" : "var(--text-primary)",
                cursor: undoDisabledReason ? "not-allowed" : "pointer",
              }}
            >
              <Undo2 size={12} /> Undo
            </button>
            <button
              type="button"
              disabled={!canAct || challenge.isPending}
              title={canAct ? "Run on-demand red-team challenge" : "Requires ANALYST or ADMIN"}
              onClick={() =>
                challenge.mutate(auditId, {
                  onSuccess: () => pushToast("Red-team challenge updated", "success"),
                  onError: (e) => pushToast(e.message, "error"),
                })
              }
              className="t-12"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.3rem",
                padding: "0.38rem 0.65rem",
                borderRadius: "0.375rem",
                border: "1px solid var(--border-subtle)",
                backgroundColor: "transparent",
                color: canAct ? "var(--text-primary)" : "#64748b",
                cursor: canAct ? "pointer" : "not-allowed",
              }}
            >
              <ShieldAlert size={12} /> Challenge
            </button>
            <button
              type="button"
              disabled={!canAct || explain.isPending}
              title={canAct ? "Enqueue AI explanation" : "Requires ANALYST or ADMIN"}
              onClick={() =>
                explain.mutate(auditId, {
                  onSuccess: () => pushToast("AI explanation queued", "info"),
                  onError: (e) => pushToast(e.message, "error"),
                })
              }
              className="t-12"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.3rem",
                padding: "0.38rem 0.65rem",
                borderRadius: "0.375rem",
                border: "1px solid var(--border-subtle)",
                backgroundColor: "transparent",
                color: canAct ? "var(--text-primary)" : "#64748b",
                cursor: canAct ? "pointer" : "not-allowed",
              }}
            >
              <Sparkles size={12} /> Explain
            </button>
            <button
              type="button"
              data-testid="export-report-btn"
              onClick={() => window.print()}
              className="t-12"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.3rem",
                padding: "0.38rem 0.65rem",
                borderRadius: "0.375rem",
                border: "1px solid var(--border-subtle)",
                backgroundColor: "var(--bg-raised)",
                color: "var(--text-primary)",
                cursor: "pointer",
              }}
            >
              <Printer size={12} /> Export report
            </button>
          </div>
        </div>
      </Panel>

      {/* Sticky in-page nav */}
      {!inDrawer && (
        <nav
          aria-label="Decision sections"
          className="no-print"
          style={{
            position: "sticky",
            top: "52px",
            zIndex: 20,
            display: "flex",
            gap: "0.4rem",
            flexWrap: "wrap",
            padding: "0.45rem 0.75rem",
            backgroundColor: "rgba(12,19,34,0.92)",
            border: "1px solid var(--border-hairline)",
            borderRadius: "0.5rem",
          }}
        >
          {SECTIONS.map((s) => (
            <a
              key={s.id}
              href={`#${s.id}`}
              className="t-12"
              style={{
                color: "var(--text-info)",
                textDecoration: "none",
                padding: "0.2rem 0.45rem",
                borderRadius: "0.25rem",
                backgroundColor: "var(--bg-raised)",
              }}
            >
              {s.label}
            </a>
          ))}
        </nav>
      )}

      {/* 1. Decision Trace */}
      <div id="trace">
        <Panel title="Decision Trace" subtitle="detect → propose → risk → gate → autonomy">
          <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
            {[
              { step: "1. Detect", val: `${String(row.detection_prediction || "—")} (${((Number(row.detection_confidence || 0)) * 100).toFixed(1)}%)` },
              { step: "2. Propose", val: String(row.proposed_action || "—") },
              { step: "3. Risk", val: `${Number(row.risk_score || 0).toFixed(3)} (${String(row.risk_level || "NONE")})` },
              { step: "4. Gate", val: String(row.gate_decision || "—") },
              { step: "5. Autonomy", val: String(row.autonomy_tier || "OBSERVE") },
            ].map((item) => (
              <div
                key={item.step}
                style={{
                  padding: "0.6rem 0.75rem",
                  borderRadius: "0.375rem",
                  backgroundColor: "var(--bg-raised)",
                  border: "1px solid var(--border-hairline)",
                }}
              >
                <div className="t-12" style={{ color: "var(--text-secondary)" }}>{item.step}</div>
                <div className="t-13 mono tabular" style={{ fontWeight: 600, marginTop: "0.2rem" }}>{item.val}</div>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      {/* 2. Risk Breakdown */}
      <div id="risk">
        <Panel title="Risk Breakdown" subtitle="Confidence × asset factor vs OBSERVE (0.35) and HIGH (0.70) thresholds">
          <RiskWaterfallChart
            confidence={Number(row.detection_confidence || 0)}
            assetFactor={Number(assetCtx.factor || row.asset_factor || 1)}
            finalScore={Number(row.risk_score || 0)}
          />
        </Panel>
      </div>

      {/* 3. Evidence */}
      <div id="evidence">
        <Panel title="Evidence & Feature Contribution" subtitle="Copyable entity identifiers and top model feature signals">
          <div style={{ display: "flex", gap: "0.75rem", flexWrap: "wrap" }} className="t-12">
            {row.target_entity ? <CopyableMono value={String(row.target_entity)} truncate={36} /> : null}
            {row.asset_id ? <CopyableMono value={String(row.asset_id)} truncate={24} /> : null}
            {row.campaign_id ? <CopyableMono value={String(row.campaign_id)} truncate={24} /> : null}
          </div>
          {featList.length === 0 ? (
            <div className="t-12" style={{ color: "var(--text-secondary)" }}>
              No top-feature contribution array recorded for this domain/event.
            </div>
          ) : (
            <div style={{ display: "grid", gap: "0.4rem" }}>
              {featList.slice(0, 8).map((fc, i) => {
                const name = String(fc.feature || fc.name || `feature_${i}`);
                const val = Number(fc.importance ?? fc.value ?? 0);
                return (
                  <div key={name} style={{ display: "grid", gridTemplateColumns: "180px 1fr 70px", alignItems: "center", gap: "0.5rem" }} className="t-12">
                    <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{name}</span>
                    <div style={{ height: "8px", backgroundColor: "var(--bg-raised)", borderRadius: "99px", overflow: "hidden" }}>
                      <div style={{ width: `${Math.min(100, Math.abs(val) * 100)}%`, height: "100%", backgroundColor: "#818cf8" }} />
                    </div>
                    <span className="mono tabular" style={{ textAlign: "right" }}>{val.toFixed(3)}</span>
                  </div>
                );
              })}
            </div>
          )}
        </Panel>
      </div>

      {/* 4. ATT&CK + D3FEND */}
      <div id="mitre">
        <Panel title="MITRE ATT&CK & D3FEND" subtitle="inferred, not ground truth">
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }} className="t-12 mono">
            {d.attck_mapping ? (
              <span style={{ padding: "0.25rem 0.6rem", borderRadius: "9999px", backgroundColor: "rgba(245,158,11,0.14)", border: "1px solid rgba(245,158,11,0.4)", color: "var(--text-warning)" }}>
                ATT&amp;CK: {String((d.attck_mapping as Record<string, unknown>).technique_id || "—")} — {String((d.attck_mapping as Record<string, unknown>).technique_name || "")}
              </span>
            ) : (
              <span style={{ color: "var(--text-secondary)" }}>No ATT&amp;CK mapping</span>
            )}
            {d.d3fend_mapping ? (
              <span style={{ padding: "0.25rem 0.6rem", borderRadius: "9999px", backgroundColor: "var(--accent-soft)", border: "1px solid var(--chip-pending-border)", color: "var(--text-info)" }}>
                D3FEND: {String((d.d3fend_mapping as Record<string, unknown>).technique_id || "unmapped")}
              </span>
            ) : null}
          </div>
        </Panel>
      </div>

      {/* 5. Red-Team */}
      <div id="redteam">
        <Panel title="Red-Team Challenge" subtitle="Deterministic heuristic signals and optional LLM review">
          {redTeamList.length === 0 ? (
            <EmptyState title="No red-team analysis yet" description="Use Challenge to run an on-demand review." />
          ) : (
            <div style={{ display: "grid", gap: "0.5rem" }} className="t-13">
              {redTeamList.map((rt, idx) => {
                const p = rt.payload as Record<string, unknown>;
                const signals = Array.isArray(p.signals) ? (p.signals as string[]) : [];
                return (
                  <div key={idx} style={{ padding: "0.65rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                    <div className="mono t-12" style={{ fontWeight: 700 }}>
                      Verdict: {String(p.verdict || "—")} ({String(rt.source || "heuristic")})
                      {p.benign_prior !== undefined && p.benign_prior !== null
                        ? ` · benign prior: ${(Number(p.benign_prior) * 100).toFixed(1)}%`
                        : ""}
                    </div>
                    {signals.length > 0 && (
                      <ul style={{ margin: "0.35rem 0 0 1.1rem", color: "var(--text-secondary)" }} className="t-12">
                        {signals.map((s, si) => <li key={si}>{s}</li>)}
                      </ul>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </Panel>
      </div>

      {/* 6. Counterfactual */}
      <div id="counterfactual">
        <Panel title="Counterfactual Analysis" subtitle="advisory estimate, not a simulation">
          {!cfLatest ? (
            <EmptyState title="No counterfactual recorded" description="Counterfactuals are generated during pipeline processing." />
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 t-12">
              <div style={{ padding: "0.75rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                <div style={{ fontWeight: 700, marginBottom: "0.3rem" }}>If Executed</div>
                <pre className="mono" style={{ margin: 0, whiteSpace: "pre-wrap", color: "var(--text-secondary)" }}>
                  {JSON.stringify(cfLatest.if_executed ?? {}, null, 2)}
                </pre>
              </div>
              <div style={{ padding: "0.75rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                <div style={{ fontWeight: 700, marginBottom: "0.3rem" }}>If Ignored</div>
                <pre className="mono" style={{ margin: 0, whiteSpace: "pre-wrap", color: "var(--text-secondary)" }}>
                  {JSON.stringify(cfLatest.if_ignored ?? {}, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </Panel>
      </div>

      {/* 7. AI Explanation */}
      <div id="explain">
        <Panel title="AI Explanation (Advisory)" subtitle="Read exclusively from incident_analysis; never from legacy audit_log">
          {d.llm_explanation ? (
            <div style={{ display: "grid", gap: "0.45rem" }}>
              {d.llm_groundedness && (
                <span className="t-12 mono" style={{ color: "var(--text-success)" }}>
                  Groundedness: {JSON.stringify(d.llm_groundedness)}
                </span>
              )}
              <p className="t-13" style={{ margin: 0, whiteSpace: "pre-wrap" }}>{d.llm_explanation}</p>
            </div>
          ) : (
            <EmptyState
              title="No AI explanation generated"
              description="Click Explain above when LLM is enabled to queue an advisory summary."
              action={
                canAct ? (
                  <button
                    type="button"
                    onClick={() => explain.mutate(auditId)}
                    className="t-12"
                    style={{ padding: "0.35rem 0.7rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", background: "var(--bg-raised)", color: "var(--text-primary)", cursor: "pointer" }}
                  >
                    <RefreshCw size={12} style={{ display: "inline", marginRight: 4 }} />
                    Request Explanation
                  </button>
                ) : undefined
              }
            />
          )}
        </Panel>
      </div>

      {/* 8. History & Outcome */}
      <div id="history">
        <Panel title="Human Decision, Execution & Outcome" subtitle="Recorded governance state and simulated infrastructure effect">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 t-12">
            <div style={{ padding: "0.7rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
              <div style={{ fontWeight: 700, marginBottom: "0.25rem" }}>Human Decision</div>
              <div>Status: <span className="mono">{humanDec}</span></div>
              <div>Analyst: <span className="mono">{String(d.human_decision?.analyst_id || "—")}</span></div>
              <div>Note: {String(d.human_decision?.note || "—")}</div>
            </div>
            <div style={{ padding: "0.7rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
              <div style={{ fontWeight: 700, marginBottom: "0.25rem" }}>Execution</div>
              <pre className="mono" style={{ margin: 0, whiteSpace: "pre-wrap", color: "var(--text-secondary)" }}>
                {d.execution ? JSON.stringify(d.execution, null, 2) : "Not executed"}
              </pre>
            </div>
            <div style={{ padding: "0.7rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
              <div style={{ fontWeight: 700, marginBottom: "0.25rem" }}>Outcome</div>
              <pre className="mono" style={{ margin: 0, whiteSpace: "pre-wrap", color: "var(--text-secondary)" }}>
                {d.outcome ? JSON.stringify(d.outcome, null, 2) : "Pending outcome"}
              </pre>
            </div>
          </div>
        </Panel>
      </div>

      {/* 9. Chain Proof */}
      <div id="chain">
        <Panel title="Audit Chain Proof" subtitle="Tamper-evident hash-linked entries referencing this decision">
          {chainList.length === 0 ? (
            <div className="t-12" style={{ color: "var(--text-secondary)" }}>No chain events linked.</div>
          ) : (
            <div style={{ display: "grid", gap: "0.45rem" }}>
              {chainList.map((ce, idx) => (
                <div
                  key={idx}
                  className="t-12 mono"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "0.6rem",
                    flexWrap: "wrap",
                    padding: "0.5rem 0.7rem",
                    borderRadius: "0.375rem",
                    backgroundColor: "var(--bg-raised)",
                  }}
                >
                  <span>seq #{String(ce.seq)} · {String(ce.event_type)}</span>
                  <span style={{ display: "inline-flex", gap: "0.4rem", alignItems: "center" }}>
                    hash: <CopyableMono value={String(ce.hash || "")} truncate={12} />
                    prev: <CopyableMono value={String(ce.prev_hash || "")} truncate={12} />
                  </span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <DestructiveApproveDialog
        open={destOpen}
        auditId={auditId}
        target={String(row.target_entity || row.asset_id || "—")}
        action={actionStr}
        assetRole={String(assetCtx.role || "")}
        blastRadius={assetCtx.blast_radius as number | undefined}
        redTeamVerdict={rtLatest ? String(rtLatest.verdict || "") : null}
        counterfactualSummary={
          cfLatest?.if_executed ? JSON.stringify(cfLatest.if_executed) : null
        }
        isPending={decide.isPending}
        onCancel={() => setDestOpen(false)}
        onConfirm={(note) => {
          decide.mutate(
            { auditId, body: { decision: "APPROVED", note: note || undefined } },
            {
              onSuccess: () => {
                setDestOpen(false);
                pushToast(`Destructive decision #${auditId} approved`, "success");
              },
              onError: (e) => {
                setDestOpen(false);
                pushToast(e.message, "error", e instanceof ApiClientError ? e.requestId : null);
              },
            }
          );
        }}
      />

      <NoteActionDialog
        open={noteMode !== null}
        mode={noteMode || "REJECTED"}
        domain={String(row.source_agent || "NETWORK")}
        auditId={auditId}
        isPending={decide.isPending || undo.isPending}
        onCancel={() => setNoteMode(null)}
        onSubmit={({ note, overrideAction }) => {
          if (noteMode === "UNDO") {
            undo.mutate(
              { auditId, reason: note },
              {
                onSuccess: () => {
                  setNoteMode(null);
                  pushToast(`Execution #${auditId} undone`, "success");
                },
                onError: (e) => pushToast(e.message, "error"),
              }
            );
            return;
          }
          decide.mutate(
            {
              auditId,
              body: {
                decision: noteMode === "OVERRIDDEN" ? "OVERRIDDEN" : "REJECTED",
                note,
                override_action: overrideAction,
              },
            },
            {
              onSuccess: () => {
                setNoteMode(null);
                pushToast(`Decision #${auditId} ${noteMode?.toLowerCase()}`, "success");
              },
              onError: (e) => pushToast(e.message, "error"),
            }
          );
        }}
      />
    </div>
  );
}
