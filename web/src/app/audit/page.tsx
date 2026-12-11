"use client";

import { AppShell } from "@/components/AppShell";
import {
  CopyableMono,
  EmptyState,
  ErrorState,
  PageHeader,
  Panel,
  RelativeTime,
  Skeleton,
  useToast,
} from "@/components/ui/LayoutPrimitives";
import { ApiClientError } from "@/lib/api/client";
import { useAuditHead, useInfiniteAuditChain, useVerifyAudit } from "@/lib/api/hooks";
import type { AuditVerifyResponse } from "@/lib/api/types";
import { Download, ShieldAlert, ShieldCheck } from "lucide-react";
import dynamic from "next/dynamic";
import { useMemo, useState } from "react";

const AuditCharts = dynamic(
  () => import("@/components/charts/AuditCharts").then((m) => m.AuditCharts),
  { ssr: false, loading: () => <Skeleton height="220px" withLogo label="Loading audit charts…" /> }
);

export default function AuditPage() {
  const { pushToast } = useToast();
  const headQ = useAuditHead();
  const verifyMut = useVerifyAudit();
  const chainQ = useInfiniteAuditChain(50);

  const [typeFilter, setTypeFilter] = useState("");
  const [verifyRes, setVerifyRes] = useState<AuditVerifyResponse | null>(null);
  const [verifyMs, setVerifyMs] = useState<number | null>(null);

  const allEvents = useMemo(() => {
    const flat: Array<Record<string, unknown>> = [];
    for (const p of chainQ.data?.pages ?? []) {
      for (const it of p.items) flat.push(it);
    }
    return flat;
  }, [chainQ.data]);

  const filtered = useMemo(
    () =>
      typeFilter
        ? allEvents.filter((e) => String(e.event_type || "").toUpperCase() === typeFilter)
        : allEvents,
    [allEvents, typeFilter]
  );

  const typeCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const e of allEvents) {
      const t = String(e.event_type || "UNKNOWN");
      map.set(t, (map.get(t) || 0) + 1);
    }
    return Array.from(map.entries()).map(([name, value]) => ({ name, value }));
  }, [allEvents]);

  const hourlyCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const e of allEvents) {
      const hr = String(e.ts || "").slice(0, 13);
      if (hr) map.set(hr, (map.get(hr) || 0) + 1);
    }
    return Array.from(map.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .slice(-24)
      .map(([bucket, count]) => ({ bucket, count }));
  }, [allEvents]);

  const distinctTypes = useMemo(
    () => Array.from(new Set(allEvents.map((e) => String(e.event_type || "")))).filter(Boolean).sort(),
    [allEvents]
  );

  const runVerify = () => {
    const t0 = performance.now();
    verifyMut.mutate(undefined, {
      onSuccess: (res) => {
        setVerifyMs(Math.round(performance.now() - t0));
        setVerifyRes(res);
        pushToast(res.ok ? `Verified ${res.events} chain events` : "Chain verification failed", res.ok ? "success" : "error");
      },
      onError: (e) => {
        const rid = e instanceof ApiClientError ? e.requestId : null;
        pushToast(e.message, "error", rid);
      },
    });
  };

  const downloadReceipt = () => {
    const receipt = {
      head_hash: headQ.data?.hash ?? verifyRes?.head_hash ?? null,
      events: headQ.data?.events ?? verifyRes?.events ?? 0,
      timestamp: new Date().toISOString(),
    };
    const blob = new Blob([JSON.stringify(receipt, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "iris-audit-head-receipt.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <PageHeader
          title="Audit Integrity"
          summary="Tamper-evident log where every AI decision, approval, and policy change is cryptographically linked."
          guide={{
            title: "Audit Integrity",
            whatItIs: "Each entry in the audit log stores a SHA-256 fingerprint of the previous entry. If anyone alters or deletes a row, the chain breaks immediately.",
            howItWorks: "Click Verify now to check every link in the chain. Export a Head Receipt JSON to save an external proof of the current chain tip.",
            buttons: [
              { label: "Verify now", effect: "Walks the entire audit chain and checks every SHA-256 hash." },
              { label: "Download head receipt", effect: "Downloads a JSON snapshot of the latest head hash and event count." },
            ],
          }}
        />
        <Panel
          title="Audit Chain Integrity"
          subtitle="Verify SHA-256 links across audit_chain and export external head receipts"
          actions={
            <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
              <button
                type="button"
                data-testid="audit-download-receipt"
                onClick={downloadReceipt}
                className="t-12"
                style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.34rem 0.65rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", backgroundColor: "var(--bg-raised)", color: "var(--text-primary)", cursor: "pointer" }}
              >
                <Download size={12} /> Download head receipt
              </button>
              <button
                type="button"
                data-testid="audit-verify-btn"
                disabled={verifyMut.isPending}
                onClick={runVerify}
                className="t-12"
                style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.36rem 0.85rem", borderRadius: "0.375rem", border: "none", backgroundColor: "var(--accent)", color: "var(--accent-contrast)", fontWeight: 700, cursor: verifyMut.isPending ? "wait" : "pointer" }}
              >
                <ShieldCheck size={13} /> {verifyMut.isPending ? "Verifying…" : "Verify now"}
              </button>
            </div>
          }
        >
          {headQ.isLoading ? (
            <Skeleton height="64px" />
          ) : headQ.isError ? (
            <ErrorState message={headQ.error?.message || "Failed to read chain head."} onRetry={() => void headQ.refetch()} />
          ) : (
            <div style={{ display: "grid", gap: "0.45rem" }} className="t-13">
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <span style={{ color: "var(--text-secondary)" }}>Head hash:</span>
                {headQ.data?.hash ? <CopyableMono value={headQ.data.hash} truncate={24} /> : <span>—</span>}
                <span className="mono tabular" style={{ color: "var(--text-primary)" }}>
                  Events: {headQ.data?.events ?? 0} (seq {headQ.data?.seq ?? 0})
                </span>
              </div>
              <p className="t-12" style={{ margin: 0, color: "var(--text-secondary)" }}>
                Why anchor externally: if an attacker can modify the SQLite file, they can recompute the hash chain from scratch. Saving the head hash receipt outside the database proves whether earlier records changed.
              </p>
            </div>
          )}

          {verifyRes && (
            <div
              data-testid="audit-verify-banner"
              role="status"
              className="t-13 mono"
              style={{
                padding: "0.75rem 0.9rem",
                borderRadius: "0.375rem",
                backgroundColor: verifyRes.ok ? "rgba(34,197,94,0.14)" : "rgba(239,68,68,0.18)",
                border: verifyRes.ok ? "1px solid rgba(34,197,94,0.45)" : "1px solid rgba(239,68,68,0.6)",
                color: verifyRes.ok ? "var(--text-success)" : "var(--text-danger)",
                display: "flex",
                alignItems: "center",
                gap: "0.5rem",
              }}
            >
              {verifyRes.ok ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />}
              {verifyRes.ok ? (
                <span>
                  CHAIN OK ({verifyRes.events} events{verifyMs !== null ? ` in ${verifyMs} ms` : ""})
                </span>
              ) : (
                <span>
                  CHAIN FAILED at seq {String(verifyRes.first_bad_seq ?? "?")}: {verifyRes.reason || "Hash mismatch"}
                </span>
              )}
            </div>
          )}
        </Panel>

        <Panel title="Chain Composition" subtitle="Event types and hourly volume from loaded chain pages">
          <AuditCharts typeCounts={typeCounts} hourlyCounts={hourlyCounts} />
        </Panel>

        <Panel
          title="Chain Event Explorer"
          subtitle="Reverse-chronological records from audit_chain"
          actions={
            <select
              aria-label="Filter chain event type"
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="rounded border border-slate-700 bg-[#070b14] px-2.5 py-1 text-xs"
            >
              <option value="">All event types</option>
              {distinctTypes.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          }
        >
          {chainQ.isLoading ? (
            <Skeleton height="240px" />
          ) : filtered.length === 0 ? (
            <EmptyState title="No chain events" description="No matching events in loaded chain pages." />
          ) : (
            <div style={{ display: "grid", gap: "0.45rem" }}>
              <div data-lenis-prevent style={{ maxHeight: "380px", overflowY: "auto", display: "grid", gap: "0.35rem" }}>
                {filtered.map((ev) => (
                  <div key={String(ev.seq)} className="t-12 mono" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, padding: "0.45rem 0.65rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-ink)" }}>
                    <span>seq #{String(ev.seq)} · {String(ev.event_type)}</span>
                    <span style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
                      hash: <CopyableMono value={String(ev.hash || "")} truncate={10} />
                      prev: <CopyableMono value={String(ev.prev_hash || "")} truncate={10} />
                    </span>
                    <RelativeTime iso={String(ev.ts || "")} />
                  </div>
                ))}
              </div>
              {chainQ.hasNextPage && (
                <button
                  type="button"
                  onClick={() => void chainQ.fetchNextPage()}
                  disabled={chainQ.isFetchingNextPage}
                  className="t-12 mono"
                  style={{ alignSelf: "flex-start", padding: "0.32rem 0.7rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", backgroundColor: "var(--bg-raised)", color: "var(--text-info)", cursor: "pointer" }}
                >
                  {chainQ.isFetchingNextPage ? "Loading…" : "Load older events"}
                </button>
              )}
            </div>
          )}
        </Panel>
      </div>
    </AppShell>
  );
}
