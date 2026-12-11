"use client";

import { AppShell } from "@/components/AppShell";
import { EmptyState, ErrorState, PageHeader, Panel, RelativeTime, Skeleton } from "@/components/ui/LayoutPrimitives";
import { useIncidents } from "@/lib/api/hooks";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense } from "react";

function IncidentsContent() {
  const router = useRouter();
  const pathname = usePathname();
  const sp = useSearchParams();
  const statusFilter = sp.get("status") || "";
  const queryFilter = sp.get("q") || "";

  const inc = useIncidents(statusFilter || undefined);

  const setParam = (k: string, v: string) => {
    const next = new URLSearchParams(sp.toString());
    if (v.trim()) next.set(k, v.trim());
    else next.delete(k);
    const qs = next.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname);
  };

  const items = (inc.data?.items ?? []).filter((it) => {
    if (!queryFilter.trim()) return true;
    const q = queryFilter.toLowerCase();
    return (
      String(it.incident_id).includes(q) ||
      (it.group_key || "").toLowerCase().includes(q) ||
      (it.computer || "").toLowerCase().includes(q) ||
      (it.campaign_id || "").toLowerCase().includes(q)
    );
  });

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <PageHeader
          title="Incidents"
          summary="Related alerts grouped automatically by computer or campaign so you can handle them in order."
          guide={{
            title: "Correlated Incidents",
            whatItIs: "When multiple alerts happen on the same machine within 10 minutes (or share a campaign ID), IRIS groups them into one incident.",
            howItWorks: "Click any incident to see the timeline, conflict-resolution reasoning, and apply a decision to all members in the recommended order.",
          }}
        />
        <Panel
          title="Correlated Incidents"
          subtitle="Cross-domain incidents grouped by campaign or host within correlation window"
        >
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
          <select
            aria-label="Incident status filter"
            value={statusFilter}
            onChange={(e) => setParam("status", e.target.value)}
            className="rounded-md border border-slate-700/70 bg-[#070b14] px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="">All statuses</option>
            <option value="OPEN">OPEN</option>
            <option value="RESOLVED">RESOLVED</option>
          </select>
          <input
            aria-label="Search incidents"
            placeholder="Filter computer, campaign, group..."
            value={queryFilter}
            onChange={(e) => setParam("q", e.target.value)}
            className="rounded-md border border-slate-700/70 bg-[#070b14] px-2.5 py-1.5 text-xs text-slate-100"
          />
        </div>

        {inc.isLoading ? (
          <Skeleton height="220px" />
        ) : inc.isError ? (
          <ErrorState message={inc.error?.message || "Failed to load incidents."} onRetry={() => void inc.refetch()} />
        ) : items.length === 0 ? (
          <EmptyState title="No correlated incidents" description="Multi-stage or computer-grouped actionable events appear here." />
        ) : (
          <div style={{ display: "grid", gap: "0.55rem" }}>
            {items.map((item) => (
              <Link
                key={item.incident_id}
                href={`/incidents/${item.incident_id}`}
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: "0.75rem",
                  flexWrap: "wrap",
                  padding: "0.75rem 0.9rem",
                  borderRadius: "0.5rem",
                  backgroundColor: "var(--bg-ink)",
                  border: "1px solid var(--border-hairline)",
                  textDecoration: "none",
                  color: "inherit",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: "0.65rem", flexWrap: "wrap" }}>
                  <span className="mono t-14" style={{ color: "var(--accent)", fontWeight: 700 }}>
                    INC-{item.incident_id}
                  </span>
                  <span className="mono t-12" style={{ color: "var(--text-primary)" }}>{item.group_key}</span>
                  <span className="t-12 mono" style={{ color: "var(--text-secondary)" }}>
                    {item.audit_ids.length} member(s)
                  </span>
                  {item.combined_decision && (
                    <span className="t-12 mono" style={{ color: "var(--text-warning)" }}>
                      {item.combined_decision}
                    </span>
                  )}
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.6rem" }} className="t-12 mono">
                  <span style={{ color: item.status === "OPEN" ? "var(--text-danger)" : "var(--text-success)" }}>{item.status}</span>
                  <RelativeTime iso={item.updated_at} />
                </div>
              </Link>
            ))}
          </div>
        )}
        </Panel>
      </div>
    </AppShell>
  );
}

export default function IncidentsPage() {
  return (
    <Suspense fallback={<AppShell><Skeleton height="260px" /></AppShell>}>
      <IncidentsContent />
    </Suspense>
  );
}
