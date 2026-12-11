"use client";

import { AppShell } from "@/components/AppShell";
import { EmptyState, ErrorState, Panel, Skeleton, useToast } from "@/components/ui/LayoutPrimitives";
import { Timeline } from "@/components/ui/Timeline";
import { ApiClientError } from "@/lib/api/client";
import { useDecideIncident, useIncidentDetail, useMe } from "@/lib/api/hooks";
import type { IncidentDecideResponse } from "@/lib/api/types";
import { ArrowLeft } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useMemo, useState } from "react";

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const incidentId = Number(params?.id || 0);
  const { pushToast } = useToast();
  const me = useMe();
  const detail = useIncidentDetail(incidentId);
  const decideIncident = useDecideIncident();

  const [note, setNote] = useState("");
  const [applyRes, setApplyRes] = useState<IncidentDecideResponse | null>(null);

  const canAct = ["ANALYST", "ADMIN"].includes((me.data?.role || "VIEWER").toUpperCase());

  const inc = detail.data?.incident as Record<string, unknown> | undefined;
  const members = useMemo(() => detail.data?.members ?? [], [detail.data]);
  const executionOrder = useMemo(
    () => (Array.isArray(inc?.execution_order) ? (inc?.execution_order as string[]) : []),
    [inc]
  );

  // Order members by recommended execution_order (domain order)
  const orderedMembers = useMemo(() => {
    if (executionOrder.length === 0) return members;
    const rank = (dom: unknown) => {
      const idx = executionOrder.indexOf(String(dom || "").toUpperCase());
      return idx === -1 ? 999 : idx;
    };
    return [...members].sort((a, b) => rank(a.source_agent) - rank(b.source_agent));
  }, [members, executionOrder]);

  const applyDecision = (decision: "APPROVED" | "REJECTED") => {
    if (!note.trim()) {
      pushToast("A note is required when applying to an incident.", "error");
      return;
    }
    decideIncident.mutate(
      { incidentId, decision, note: note.trim() },
      {
        onSuccess: (res) => {
          setApplyRes(res);
          pushToast(`Applied ${decision} to incident #${incidentId}`, "success");
        },
        onError: (e) => {
          pushToast(e.message, "error", e instanceof ApiClientError ? e.requestId : null);
        },
      }
    );
  };

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <div>
          <Link href="/incidents" className="t-12" style={{ display: "inline-flex", alignItems: "center", gap: 4, color: "#7dd3fc", textDecoration: "none" }}>
            <ArrowLeft size={13} /> Back to Incidents
          </Link>
        </div>

        {detail.isLoading ? (
          <Skeleton height="260px" />
        ) : detail.isError || !inc ? (
          <ErrorState message={detail.error?.message || "Incident not found."} onRetry={() => void detail.refetch()} />
        ) : (
          <>
            <Panel
              title={`Incident INC-${incidentId} (${String(inc.group_key || "")})`}
              subtitle={`Status: ${String(inc.status || "OPEN")} · Recommended execution order: ${executionOrder.join(" → ") || "chronological"}`}
            >
              <div className="t-13" style={{ display: "grid", gap: "0.4rem" }}>
                <div>
                  <strong>Combined decision:</strong>{" "}
                  <span className="mono">{String(inc.combined_decision || "PENDING")}</span>
                </div>
                <div className="t-12" style={{ color: "var(--text-secondary)" }}>
                  Conflict-resolution policy: when both HOST and IAM members are present, the correlator resolves cross-domain ordering so process termination and credential reset run in safe sequence. Applying a decision iterates in the recommended execution order and stops at the first refusal.
                </div>
              </div>

              {canAct && (
                <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center", marginTop: "0.4rem" }}>
                  <input
                    data-testid="incident-note-input"
                    placeholder="Analyst note (required)..."
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    className="rounded-md border border-slate-700/70 bg-[#070b14] px-3 py-1.5 text-xs text-slate-100"
                    style={{ minWidth: "240px" }}
                  />
                  <button
                    type="button"
                    data-testid="incident-approve-btn"
                    disabled={decideIncident.isPending}
                    onClick={() => applyDecision("APPROVED")}
                    className="t-12"
                    style={{ padding: "0.38rem 0.75rem", borderRadius: "0.375rem", border: "none", backgroundColor: "#22c55e", color: "#070b14", fontWeight: 700, cursor: "pointer" }}
                  >
                    Apply Approve to Incident
                  </button>
                  <button
                    type="button"
                    data-testid="incident-reject-btn"
                    disabled={decideIncident.isPending}
                    onClick={() => applyDecision("REJECTED")}
                    className="t-12"
                    style={{ padding: "0.38rem 0.75rem", borderRadius: "0.375rem", border: "1px solid rgba(239,68,68,0.45)", backgroundColor: "rgba(239,68,68,0.12)", color: "#fca5a5", fontWeight: 700, cursor: "pointer" }}
                  >
                    Apply Reject to Incident
                  </button>
                </div>
              )}

              {applyRes && (
                <div data-testid="incident-apply-results" className="t-12 mono" style={{ padding: "0.65rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                  <div>Stopped early: {String(applyRes.stopped_early)}</div>
                  {applyRes.results.map((r) => (
                    <div key={r.audit_id} style={{ color: r.ok ? "#86efac" : "#fca5a5" }}>
                      #{r.audit_id}: {r.ok ? "OK" : "REFUSED"} — {r.reason}
                    </div>
                  ))}
                </div>
              )}
            </Panel>

            <Panel title="Incident Members (Execution Order)" subtitle="Ordered by recommended conflict-resolution sequence">
              {orderedMembers.length === 0 ? (
                <EmptyState title="No member decisions" description="No audit rows linked to this incident." />
              ) : (
                <Timeline
                  entries={orderedMembers.map((m) => ({
                    id: String(m.id),
                    title: `#${String(m.id)} — ${String(m.final_action || m.proposed_action || "—")}`,
                    subtitle: `${String(m.source_agent || "")} · ${String(m.risk_level || "NONE")} · ${String(m.autonomy_tier || "OBSERVE")} · ${String(m.human_decision || "PENDING")}`,
                    ts: m.timestamp ? String(m.timestamp) : null,
                  }))}
                />
              )}
            </Panel>
          </>
        )}
      </div>
    </AppShell>
  );
}
