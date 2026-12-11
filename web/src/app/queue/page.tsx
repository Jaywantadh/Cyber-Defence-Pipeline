"use client";

import { AppShell } from "@/components/AppShell";
import { DecisionDetailView } from "@/components/decisions/DecisionDetailView";
import { DestructiveApproveDialog, NoteActionDialog } from "@/components/decisions/DecisionModals";
import { useSmoothScroll } from "@/components/scroll/SmoothScrollProvider";
import { RiskBadge, SourceBadge, TierBadge } from "@/components/ui/Badges";
import { EmptyState, ErrorState, PageHeader, Panel, RelativeTime, Skeleton, useToast } from "@/components/ui/LayoutPrimitives";
import { DESTRUCTIVE_ACTIONS, SLA_AMBER_MINUTES, SLA_RED_MINUTES } from "@/config";
import { ApiClientError } from "@/lib/api/client";
import {
  queryKeys,
  useBulkDecide,
  useDecideDecision,
  useIncidents,
  useMe,
  useQueue,
} from "@/lib/api/hooks";
import type { BulkDecideResponse, QueueFilters, QueueItem, QueueResponse } from "@/lib/api/types";
import { useEventStream } from "@/lib/sse/EventStreamProvider";
import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckSquare, Layers, X } from "lucide-react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";

function ageMinutes(iso?: string | null): number {
  if (!iso) return 0;
  const ms = Date.now() - new Date(iso).getTime();
  return Number.isNaN(ms) ? 0 : Math.max(0, ms / 60000);
}

function QueueContent() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const qc = useQueryClient();
  const { pushToast } = useToast();
  const { stop, start } = useSmoothScroll();
  const me = useMe();
  const { lastEventAt } = useEventStream();

  const filters: QueueFilters = useMemo(
    () => ({
      source: searchParams.get("source") || undefined,
      risk_level: searchParams.get("risk_level") || undefined,
      asset: searchParams.get("asset") || undefined,
      campaign: searchParams.get("campaign") || undefined,
      incident: searchParams.get("incident") || undefined,
      tier: searchParams.get("tier") || undefined,
    }),
    [searchParams]
  );

  const queue = useQueue(filters);
  const incidents = useIncidents();
  const decide = useDecideDecision();
  const bulkDecide = useBulkDecide();

  const [grouped, setGrouped] = useState(false);
  const [focusedIdx, setFocusedIdx] = useState(0);
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const lastSelectIdxRef = useRef<number | null>(null);
  const [drawerId, setDrawerId] = useState<number | null>(null);
  const [destTarget, setDestTarget] = useState<QueueItem | null>(null);
  const [noteTarget, setNoteTarget] = useState<{ item: QueueItem; mode: "REJECTED" | "OVERRIDDEN" } | null>(null);
  const [bulkNote, setBulkNote] = useState("");
  const [bulkResult, setBulkResult] = useState<BulkDecideResponse | null>(null);
  const [liveMsg, setLiveMsg] = useState("");
  const [newPendingCount, setNewPendingCount] = useState(0);
  const prevIdsRef = useRef<Set<number>>(new Set());

  const items = useMemo(() => queue.data?.items ?? [], [queue.data]);

  // Track new arrivals when scrolled away
  useEffect(() => {
    const currentIds = new Set(items.map((i) => i.id));
    if (prevIdsRef.current.size > 0) {
      let added = 0;
      for (const id of currentIds) {
        if (!prevIdsRef.current.has(id)) added++;
      }
      if (added > 0 && typeof window !== "undefined" && window.scrollY > 40) {
        setNewPendingCount((n) => n + added);
      }
    }
    prevIdsRef.current = currentIds;
  }, [items, lastEventAt]);

  useEffect(() => {
    if (drawerId !== null) {
      stop();
      return () => start();
    }
    return undefined;
  }, [drawerId, stop, start]);

  const setFilter = useCallback(
    (key: keyof QueueFilters, value: string) => {
      const next = new URLSearchParams(searchParams.toString());
      if (value.trim()) next.set(key, value.trim());
      else next.delete(key);
      const qs = next.toString();
      router.replace(qs ? `${pathname}?${qs}` : pathname);
    },
    [pathname, router, searchParams]
  );

  const canAct = ["ANALYST", "ADMIN"].includes((me.data?.role || "VIEWER").toUpperCase());

  const handleOptimisticApprove = useCallback(
    (item: QueueItem, note?: string) => {
      const qKey = queryKeys.queueFiltered(filters);
      const prev = qc.getQueryData<QueueResponse>(qKey);
      if (prev) {
        qc.setQueryData<QueueResponse>(qKey, {
          items: prev.items.filter((x) => x.id !== item.id),
          total: Math.max(0, prev.total - 1),
        });
      }
      decide.mutate(
        { auditId: item.id, body: { decision: "APPROVED", note: note || undefined } },
        {
          onSuccess: () => {
            setLiveMsg(`Approved #${item.id}`);
            pushToast(`Decision #${item.id} approved`, "success");
          },
          onError: (err) => {
            if (prev) qc.setQueryData(qKey, prev);
            if (err instanceof ApiClientError && err.status === 409) {
              const det = (err.details as { analyst?: string } | null)?.analyst || "another analyst";
              pushToast(`already decided by ${det}`, "error", err.requestId);
              void queue.refetch();
            } else {
              pushToast(err.message, "error", err instanceof ApiClientError ? err.requestId : null);
            }
          },
        }
      );
    },
    [decide, filters, pushToast, qc, queue]
  );

  const triggerApprove = useCallback(
    (item: QueueItem) => {
      if (!canAct) return;
      const act = String(item.final_action || item.proposed_action || "");
      if (DESTRUCTIVE_ACTIONS.has(act)) {
        setDestTarget(item);
      } else {
        handleOptimisticApprove(item);
      }
    },
    [canAct, handleOptimisticApprove]
  );

  // Keyboard shortcuts
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (destTarget || noteTarget) return;

      if (e.key === "Escape") {
        setDrawerId(null);
        return;
      }
      if (items.length === 0) return;

      const cur = items[Math.min(focusedIdx, items.length - 1)];
      if (e.key.toLowerCase() === "j") {
        e.preventDefault();
        setFocusedIdx((i) => Math.min(items.length - 1, i + 1));
      } else if (e.key.toLowerCase() === "k") {
        e.preventDefault();
        setFocusedIdx((i) => Math.max(0, i - 1));
      } else if (e.key === "Enter" && cur) {
        e.preventDefault();
        setDrawerId(cur.id);
        setLiveMsg(`Opened decision #${cur.id}`);
      } else if (e.key.toLowerCase() === "x" && cur) {
        e.preventDefault();
        setSelectedIds((prev) => {
          const next = new Set(prev);
          if (e.shiftKey && lastSelectIdxRef.current !== null) {
            const [lo, hi] = [
              Math.min(lastSelectIdxRef.current, focusedIdx),
              Math.max(lastSelectIdxRef.current, focusedIdx),
            ];
            for (let idx = lo; idx <= hi; idx++) {
              if (items[idx]) next.add(items[idx].id);
            }
          } else {
            if (next.has(cur.id)) next.delete(cur.id);
            else next.add(cur.id);
            lastSelectIdxRef.current = focusedIdx;
          }
          return next;
        });
        setLiveMsg(`Toggled selection on #${cur.id}`);
      } else if (e.key.toLowerCase() === "a" && cur && canAct) {
        e.preventDefault();
        triggerApprove(cur);
      } else if (e.key.toLowerCase() === "r" && cur && canAct) {
        e.preventDefault();
        setNoteTarget({ item: cur, mode: "REJECTED" });
      } else if (e.key.toLowerCase() === "o" && cur && canAct) {
        e.preventDefault();
        setNoteTarget({ item: cur, mode: "OVERRIDDEN" });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [items, focusedIdx, canAct, destTarget, noteTarget, triggerApprove]);

  const selectedList = useMemo(
    () => items.filter((i) => selectedIds.has(i.id)),
    [items, selectedIds]
  );
  const anySelectedDestructive = useMemo(
    () => selectedList.some((i) => DESTRUCTIVE_ACTIONS.has(String(i.final_action || i.proposed_action || ""))),
    [selectedList]
  );

  const groups = useMemo(() => {
    const map = new Map<string, QueueItem[]>();
    for (const it of items) {
      const k = it.group_key || "ungrouped";
      const arr = map.get(k) || [];
      arr.push(it);
      map.set(k, arr);
    }
    return Array.from(map.entries()).map(([key, members]) => {
      const inc = (incidents.data?.items || []).find((i) => i.group_key === key);
      return {
        key,
        members,
        maxPriority: Math.max(...members.map((m) => m.priority)),
        combinedDecision: inc?.combined_decision || "PENDING",
        executionOrder: inc?.execution_order || [],
      };
    });
  }, [items, incidents.data]);

  const runBulk = (decision: "APPROVED" | "REJECTED") => {
    if (!bulkNote.trim()) {
      pushToast("A note is required for bulk actions.", "error");
      return;
    }
    bulkDecide.mutate(
      { ids: Array.from(selectedIds), decision, note: bulkNote.trim() },
      {
        onSuccess: (res) => {
          setBulkResult(res);
          setSelectedIds(new Set());
          setBulkNote("");
          pushToast(`Bulk ${decision.toLowerCase()} processed ${res.results.length} item(s)`, "success");
        },
        onError: (e) => pushToast(e.message, "error"),
      }
    );
  };

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <PageHeader
          title="Triage Queue"
          summary="Alerts waiting for a human decision. Highest-priority items appear at the top."
          guide={{
            title: "Triage Queue",
            whatItIs: "Every alert that scored above the watch threshold lands here so an operator can review the evidence before anything happens.",
            howItWorks: "Use filters to narrow by domain or risk, or turn on Group by Incident to review related alerts together. Keyboard shortcuts: J/K to move, Enter to inspect, A to approve, R to reject, O to override.",
            buttons: [
              { label: "Approve", effect: "Runs the AI's recommended containment action in the simulated environment." },
              { label: "Override", effect: "Replaces the AI's recommendation with a different valid action (requires a note)." },
              { label: "Reject", effect: "Dismisses the alert as safe / no action needed (requires a note)." },
              { label: "Group by Incident", effect: "Clusters alerts on the same computer or campaign together." },
            ],
          }}
        />
        <div aria-live="polite" className="sr-only" data-testid="queue-live-region">
          {liveMsg}
        </div>

        {newPendingCount > 0 && (
          <button
            type="button"
            data-testid="new-pending-pill"
            onClick={() => {
              setNewPendingCount(0);
              window.scrollTo({ top: 0, behavior: "smooth" });
            }}
            className="t-12 mono"
            style={{
              position: "fixed",
              top: "68px",
              left: "50%",
              transform: "translateX(-50%)",
              zIndex: 55,
              padding: "0.35rem 0.9rem",
              borderRadius: "0.375rem",
              border: "none",
              backgroundColor: "var(--accent)",
              color: "var(--accent-contrast)",
              fontWeight: 700,
              cursor: "pointer",
              boxShadow: "0 8px 20px rgba(0,0,0,0.45)",
            }}
          >
            {newPendingCount} new
          </button>
        )}

        <Panel
          title="Triage Queue"
          subtitle="Pending ASSIST decisions ranked by SLA & risk priority (J/K move · Enter drawer · A/R/O decide · X select)"
          actions={
            <button
              type="button"
              data-testid="group-toggle-btn"
              aria-pressed={grouped}
              onClick={() => setGrouped((g) => !g)}
              className="t-12"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.35rem",
                padding: "0.34rem 0.7rem",
                borderRadius: "0.375rem",
                border: "1px solid var(--border-subtle)",
                backgroundColor: grouped ? "var(--accent)" : "var(--bg-raised)",
                color: grouped ? "#070b14" : "var(--text-primary)",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              <Layers size={13} />
              {grouped ? "Grouped by Incident" : "Flat Priority Order"}
            </button>
          }
        >
          {/* URL Filters */}
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            <select
              aria-label="Filter source"
              value={filters.source || ""}
              onChange={(e) => setFilter("source", e.target.value)}
              className="rounded-md border border-slate-700/70 bg-[#070b14] px-2.5 py-1.5 text-xs text-slate-100"
            >
              <option value="">All domains</option>
              <option value="NETWORK">NETWORK</option>
              <option value="HOST">HOST</option>
              <option value="IAM">IAM</option>
            </select>
            <select
              aria-label="Filter risk"
              value={filters.risk_level || ""}
              onChange={(e) => setFilter("risk_level", e.target.value)}
              className="rounded-md border border-slate-700/70 bg-[#070b14] px-2.5 py-1.5 text-xs text-slate-100"
            >
              <option value="">All risk levels</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
            <input
              aria-label="Filter asset"
              placeholder="Asset / target..."
              value={filters.asset || ""}
              onChange={(e) => setFilter("asset", e.target.value)}
              className="rounded-md border border-slate-700/70 bg-[#070b14] px-2.5 py-1.5 text-xs text-slate-100"
            />
            <input
              aria-label="Filter campaign"
              placeholder="Campaign ID..."
              value={filters.campaign || ""}
              onChange={(e) => setFilter("campaign", e.target.value)}
              className="rounded-md border border-slate-700/70 bg-[#070b14] px-2.5 py-1.5 text-xs text-slate-100"
            />
          </div>

          {/* Bulk Action Bar */}
          {selectedIds.size > 0 && canAct && (
            <div
              data-testid="bulk-bar"
              style={{
                padding: "0.65rem 0.85rem",
                borderRadius: "0.375rem",
                backgroundColor: "var(--bg-raised)",
                border: "1px solid var(--border-subtle)",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "0.65rem",
                flexWrap: "wrap",
              }}
            >
              <div className="t-12 mono" style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
                <CheckSquare size={14} color="#38bdf8" />
                <span>{selectedIds.size} selected</span>
                {anySelectedDestructive && (
                  <span data-testid="bulk-destructive-reason" style={{ color: "var(--text-danger)" }}>
                    (Bulk approve disabled: selection includes destructive severity-1.0 action)
                  </span>
                )}
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
                <input
                  data-testid="bulk-note-input"
                  placeholder="Bulk decision note (required)..."
                  value={bulkNote}
                  onChange={(e) => setBulkNote(e.target.value)}
                  className="rounded-md border border-slate-700/70 bg-[#070b14] px-2.5 py-1 text-xs text-slate-100"
                />
                <button
                  type="button"
                  data-testid="bulk-approve-btn"
                  disabled={anySelectedDestructive || !bulkNote.trim() || bulkDecide.isPending}
                  onClick={() => runBulk("APPROVED")}
                  className="t-12"
                  style={{
                    padding: "0.32rem 0.65rem",
                    borderRadius: "0.375rem",
                    border: "none",
                    backgroundColor: anySelectedDestructive ? "#334155" : "#22c55e",
                    color: anySelectedDestructive ? "#94a3b8" : "#070b14",
                    fontWeight: 700,
                    cursor: anySelectedDestructive ? "not-allowed" : "pointer",
                  }}
                >
                  Bulk Approve
                </button>
                <button
                  type="button"
                  data-testid="bulk-reject-btn"
                  disabled={!bulkNote.trim() || bulkDecide.isPending}
                  onClick={() => runBulk("REJECTED")}
                  className="t-12"
                  style={{
                    padding: "0.32rem 0.65rem",
                    borderRadius: "0.375rem",
                    border: "1px solid rgba(239,68,68,0.5)",
                    backgroundColor: "rgba(239,68,68,0.14)",
                    color: "var(--text-danger)",
                    fontWeight: 700,
                    cursor: bulkNote.trim() ? "pointer" : "not-allowed",
                  }}
                >
                  Bulk Reject
                </button>
              </div>
            </div>
          )}

          {bulkResult && (
            <div
              data-testid="bulk-result-sheet"
              className="t-12 mono"
              style={{
                padding: "0.65rem 0.85rem",
                borderRadius: "0.375rem",
                backgroundColor: "var(--bg-raised)",
                border: "1px solid var(--border-subtle)",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "0.35rem" }}>
                <strong>Bulk Per-ID Results</strong>
                <button type="button" onClick={() => setBulkResult(null)} style={{ background: "transparent", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}>
                  <X size={13} />
                </button>
              </div>
              {bulkResult.results.map((r) => (
                <div key={r.audit_id} style={{ color: r.ok ? "var(--text-success)" : "var(--text-danger)" }}>
                  #{r.audit_id}: {r.ok ? "OK" : "REFUSED"} — {r.reason}
                </div>
              ))}
            </div>
          )}

          {/* Queue Rows */}
          {queue.isLoading ? (
            <Skeleton height="280px" />
          ) : queue.isError ? (
            <ErrorState message={queue.error?.message || "Failed to load queue."} onRetry={() => void queue.refetch()} />
          ) : items.length === 0 ? (
            <EmptyState title="Queue clear" description="All pending ASSIST items have been reviewed." />
          ) : grouped ? (
            <div style={{ display: "grid", gap: "0.85rem" }}>
              {groups.map((g) => (
                <div key={g.key} style={{ border: "1px solid var(--border-hairline)", borderRadius: "0.5rem", padding: "0.75rem" }}>
                  <div className="t-12 mono" style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "0.5rem", marginBottom: "0.5rem", color: "var(--text-info)" }}>
                    <span>Group: {g.key} · {g.members.length} member(s) · Max priority {g.maxPriority.toFixed(1)}</span>
                    <span>Combined: {g.combinedDecision} · Order: {g.executionOrder.join(" → ") || "default"}</span>
                  </div>
                  <div style={{ display: "grid", gap: "0.45rem" }}>
                    {g.members.map((item) => (
                      <QueueRowCard
                        key={item.id}
                        item={item}
                        focused={items[focusedIdx]?.id === item.id}
                        selected={selectedIds.has(item.id)}
                        canAct={canAct}
                        onToggleSelect={() =>
                          setSelectedIds((prev) => {
                            const next = new Set(prev);
                            if (next.has(item.id)) next.delete(item.id);
                            else next.add(item.id);
                            return next;
                          })
                        }
                        onOpen={() => setDrawerId(item.id)}
                        onApprove={() => triggerApprove(item)}
                        onReject={() => setNoteTarget({ item, mode: "REJECTED" })}
                        onOverride={() => setNoteTarget({ item, mode: "OVERRIDDEN" })}
                      />
                    ))}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div data-testid="queue-list" style={{ display: "grid", gap: "0.45rem" }}>
              {items.map((item, idx) => (
                <QueueRowCard
                  key={item.id}
                  item={item}
                  focused={idx === focusedIdx}
                  selected={selectedIds.has(item.id)}
                  canAct={canAct}
                  onToggleSelect={() =>
                    setSelectedIds((prev) => {
                      const next = new Set(prev);
                      if (next.has(item.id)) next.delete(item.id);
                      else next.add(item.id);
                      lastSelectIdxRef.current = idx;
                      return next;
                    })
                  }
                  onOpen={() => {
                    setFocusedIdx(idx);
                    setDrawerId(item.id);
                  }}
                  onApprove={() => triggerApprove(item)}
                  onReject={() => setNoteTarget({ item, mode: "REJECTED" })}
                  onOverride={() => setNoteTarget({ item, mode: "OVERRIDDEN" })}
                />
              ))}
            </div>
          )}
        </Panel>
      </div>

      {/* Right Detail Drawer */}
      {drawerId !== null && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={`Decision #${drawerId} detail`}
          data-testid="queue-detail-drawer"
          onClick={() => setDrawerId(null)}
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 70,
            backgroundColor: "rgba(3,7,18,0.68)",
            display: "flex",
            justifyContent: "flex-end",
          }}
        >
          <div
            data-lenis-prevent
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "min(760px, 96vw)",
              height: "100%",
              backgroundColor: "var(--bg-ink)",
              borderLeft: "1px solid var(--border-subtle)",
              padding: "1.1rem",
              overflowY: "auto",
            }}
          >
            <div style={{ display: "flex", justifyContent: "flex-end", marginBottom: "0.5rem" }}>
              <button
                type="button"
                aria-label="Close drawer"
                onClick={() => setDrawerId(null)}
                style={{ background: "var(--bg-raised)", border: "1px solid var(--border-subtle)", borderRadius: "0.375rem", color: "var(--text-primary)", padding: "0.3rem 0.55rem", cursor: "pointer" }}
              >
                <X size={15} />
              </button>
            </div>
            <DecisionDetailView auditId={drawerId} inDrawer />
          </div>
        </div>
      )}

      {destTarget && (
        <DestructiveApproveDialog
          open={true}
          auditId={destTarget.id}
          target={String(destTarget.target_entity || destTarget.asset_id || "—")}
          action={String(destTarget.final_action || destTarget.proposed_action || "")}
          assetRole={destTarget.asset_role}
          redTeamVerdict={destTarget.red_team_verdict}
          isPending={decide.isPending}
          onCancel={() => setDestTarget(null)}
          onConfirm={(note) => {
            const target = destTarget;
            setDestTarget(null);
            handleOptimisticApprove(target, note);
          }}
        />
      )}

      {noteTarget && (
        <NoteActionDialog
          open={true}
          mode={noteTarget.mode}
          domain={noteTarget.item.source_agent}
          auditId={noteTarget.item.id}
          isPending={decide.isPending}
          onCancel={() => setNoteTarget(null)}
          onSubmit={({ note, overrideAction }) => {
            const t = noteTarget;
            setNoteTarget(null);
            decide.mutate(
              {
                auditId: t.item.id,
                body: { decision: t.mode, note, override_action: overrideAction },
              },
              {
                onSuccess: () => {
                  setLiveMsg(`${t.mode} #${t.item.id}`);
                  pushToast(`Decision #${t.item.id} ${t.mode.toLowerCase()}`, "success");
                },
                onError: (err) => {
                  if (err instanceof ApiClientError && err.status === 409) {
                    const det = (err.details as { analyst?: string } | null)?.analyst || "another analyst";
                    pushToast(`already decided by ${det}`, "error", err.requestId);
                    void queue.refetch();
                  } else {
                    pushToast(err.message, "error");
                  }
                },
              }
            );
          }}
        />
      )}
    </AppShell>
  );
}

function QueueRowCard({
  item,
  focused,
  selected,
  canAct,
  onToggleSelect,
  onOpen,
  onApprove,
  onReject,
  onOverride,
}: {
  item: QueueItem;
  focused: boolean;
  selected: boolean;
  canAct: boolean;
  onToggleSelect: () => void;
  onOpen: () => void;
  onApprove: () => void;
  onReject: () => void;
  onOverride: () => void;
}) {
  const mins = ageMinutes(item.timestamp);
  const slaColor =
    mins > SLA_RED_MINUTES ? "var(--text-danger)" : mins > SLA_AMBER_MINUTES ? "var(--text-warning)" : "var(--text-secondary)";
  const pct = Math.min(100, Math.max(4, item.priority));

  return (
    <div
      data-testid={`queue-row-${item.id}`}
      data-focused={focused ? "true" : "false"}
      tabIndex={0}
      style={{
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: "0.75rem",
        flexWrap: "wrap",
        padding: "0.65rem 0.85rem",
        borderRadius: "0.5rem",
        backgroundColor: focused ? "var(--bg-raised)" : "var(--bg-ink)",
        border: focused ? "1px solid var(--accent)" : "1px solid var(--border-hairline)",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: "0.6rem", flexWrap: "wrap", minWidth: 0 }}>
        <input
          type="checkbox"
          aria-label={`Select decision #${item.id}`}
          checked={selected}
          onChange={onToggleSelect}
        />
        <div title={`Priority ${item.priority.toFixed(1)}`} style={{ width: "44px", height: "6px", borderRadius: 99, backgroundColor: "#1e293b", overflow: "hidden" }}>
          <div style={{ width: `${pct}%`, height: "100%", backgroundColor: pct >= 70 ? "#ef4444" : "#38bdf8" }} />
        </div>
        <button
          type="button"
          onClick={onOpen}
          className="mono t-13"
          style={{ background: "transparent", border: "none", color: "var(--accent)", fontWeight: 700, cursor: "pointer", padding: 0 }}
        >
          #{item.id}
        </button>
        <SourceBadge source={item.source_agent} />
        <RiskBadge level={item.risk_level} />
        <TierBadge tier={item.autonomy_tier} />
        <span className="mono t-12" style={{ color: "var(--text-primary)" }}>
          {item.final_action || item.proposed_action || "—"}
        </span>
        <span className="mono t-12" style={{ color: "var(--text-secondary)" }}>
          {item.target_entity || item.asset_id || "—"}
        </span>
        {item.asset_role && (
          <span className="t-12 mono" style={{ color: "#c7d2fe" }}>
            [{item.asset_role} · T{item.asset_tier ?? "?"}]
          </span>
        )}
        {item.red_team_verdict && (
          <span className="t-12 mono" style={{ color: item.red_team_verdict === "CHALLENGES" ? "var(--text-danger)" : "var(--text-warning)" }}>
            RT:{item.red_team_verdict}
          </span>
        )}
        {item.autonomy_blocked_by && item.autonomy_blocked_by.length > 0 && (
          <span className="t-12 mono" style={{ color: "#f59e0b", display: "inline-flex", alignItems: "center", gap: 3 }}>
            <AlertTriangle size={11} /> {item.autonomy_blocked_by.join(", ")}
          </span>
        )}
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
        <span style={{ color: slaColor }}>
          <RelativeTime iso={item.timestamp} />
        </span>
        {canAct && (
          <>
            <button type="button" onClick={onApprove} className="t-12" style={{ padding: "0.24rem 0.55rem", borderRadius: "0.3rem", border: "none", backgroundColor: "#22c55e", color: "#070b14", fontWeight: 700, cursor: "pointer" }}>
              Approve
            </button>
            <button type="button" onClick={onOverride} className="t-12" style={{ padding: "0.24rem 0.55rem", borderRadius: "0.3rem", border: "1px solid var(--border-subtle)", backgroundColor: "transparent", color: "var(--text-primary)", cursor: "pointer" }}>
              Override
            </button>
            <button type="button" onClick={onReject} className="t-12" style={{ padding: "0.24rem 0.55rem", borderRadius: "0.3rem", border: "1px solid rgba(239,68,68,0.45)", backgroundColor: "rgba(239,68,68,0.12)", color: "var(--text-danger)", cursor: "pointer" }}>
              Reject
            </button>
          </>
        )}
      </div>
    </div>
  );
}

export default function QueuePage() {
  return (
    <Suspense fallback={<AppShell><Skeleton height="320px" /></AppShell>}>
      <QueueContent />
    </Suspense>
  );
}
