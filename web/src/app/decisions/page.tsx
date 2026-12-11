"use client";

import { AppShell } from "@/components/AppShell";
import { DecisionBadge, RiskBadge, SourceBadge, TierBadge } from "@/components/ui/Badges";
import { DataTable } from "@/components/ui/DataTable";
import { EmptyState, ErrorState, PageHeader, Panel, RelativeTime, Skeleton } from "@/components/ui/LayoutPrimitives";
import { DECISIONS_CSV_CAP } from "@/config";
import { useInfiniteDecisions } from "@/lib/api/hooks";
import type { DecisionFilters, DecisionRow } from "@/lib/api/types";
import type { ColumnDef } from "@tanstack/react-table";
import { Download } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";

const OPTIONAL_COLS = [
  { key: "target_entity", label: "Target" },
  { key: "risk_score", label: "Score" },
  { key: "campaign_id", label: "Campaign" },
] as const;

function DecisionsContent() {
  const router = useRouter();
  const pathname = usePathname();
  const sp = useSearchParams();

  const filters: DecisionFilters = useMemo(
    () => ({
      source: sp.get("source") || undefined,
      risk_level: sp.get("risk_level") || undefined,
      autonomy_tier: sp.get("tier") || sp.get("autonomy_tier") || undefined,
      human_decision: sp.get("human_decision") || undefined,
      asset: sp.get("asset") || undefined,
      campaign: sp.get("campaign") || undefined,
      incident: sp.get("incident") || undefined,
      date_from: sp.get("date_from") || undefined,
      date_to: sp.get("date_to") || undefined,
      search: sp.get("search") || undefined,
    }),
    [sp]
  );

  const [visibleCols, setVisibleCols] = useState<Set<string>>(
    () => new Set(["target_entity", "risk_score", "campaign_id"])
  );

  const inf = useInfiniteDecisions(filters, 50);

  const setFilter = (key: string, val: string) => {
    const next = new URLSearchParams(sp.toString());
    if (val.trim()) next.set(key, val.trim());
    else next.delete(key);
    const qs = next.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname);
  };

  const rows = useMemo(() => {
    const flat: DecisionRow[] = [];
    for (const page of inf.data?.pages ?? []) {
      for (const item of page.items) {
        flat.push(item as unknown as DecisionRow);
      }
    }
    return flat;
  }, [inf.data]);

  const columns = useMemo<ColumnDef<DecisionRow, unknown>[]>(() => {
    const base: ColumnDef<DecisionRow, unknown>[] = [
      {
        accessorKey: "id",
        header: "ID",
        cell: (ctx) => (
          <Link href={`/decisions/${ctx.row.original.id}`} className="mono tabular" style={{ color: "var(--accent)", fontWeight: 700, textDecoration: "none" }}>
            #{ctx.row.original.id}
          </Link>
        ),
      },
      {
        accessorKey: "source_agent",
        header: "Domain",
        cell: (ctx) => <SourceBadge source={ctx.row.original.source_agent} />,
      },
      {
        accessorKey: "risk_level",
        header: "Risk",
        cell: (ctx) => <RiskBadge level={ctx.row.original.risk_level} />,
      },
      {
        accessorKey: "autonomy_tier",
        header: "Tier",
        cell: (ctx) => <TierBadge tier={ctx.row.original.autonomy_tier} />,
      },
      {
        accessorKey: "final_action",
        header: "Action",
        cell: (ctx) => <span className="mono t-12">{ctx.row.original.final_action || "—"}</span>,
      },
      {
        accessorKey: "human_decision",
        header: "Status",
        cell: (ctx) => <DecisionBadge decision={ctx.row.original.human_decision} />,
      },
    ];

    if (visibleCols.has("target_entity")) {
      base.push({
        accessorKey: "target_entity",
        header: "Target",
        cell: (ctx) => <span className="mono t-12">{ctx.row.original.target_entity || ctx.row.original.asset_id || "—"}</span>,
      });
    }
    if (visibleCols.has("risk_score")) {
      base.push({
        accessorKey: "risk_score",
        header: "Score",
        cell: (ctx) => (
          <span className="mono tabular t-12">
            {ctx.row.original.risk_score !== undefined && ctx.row.original.risk_score !== null
              ? Number(ctx.row.original.risk_score).toFixed(3)
              : "—"}
          </span>
        ),
      });
    }
    if (visibleCols.has("campaign_id")) {
      base.push({
        accessorKey: "campaign_id",
        header: "Campaign",
        cell: (ctx) => <span className="mono t-12">{ctx.row.original.campaign_id || "—"}</span>,
      });
    }

    base.push({
      accessorKey: "timestamp",
      header: "Time",
      cell: (ctx) => <RelativeTime iso={ctx.row.original.timestamp} />,
    });
    return base;
  }, [visibleCols]);

  const exportCsv = () => {
    const slice = rows.slice(0, DECISIONS_CSV_CAP);
    const cols = ["id", "event_id", "timestamp", "source_agent", "risk_level", "risk_score", "autonomy_tier", "final_action", "human_decision", "target_entity", "campaign_id"];
    const esc = (v: unknown) => {
      const s = v === null || v === undefined ? "" : String(v);
      return s.includes(",") || s.includes('"') || s.includes("\n") ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const lines = [cols.join(",")];
    for (const r of slice) {
      const rec = r as unknown as Record<string, unknown>;
      lines.push(cols.map((c) => esc(rec[c])).join(","));
    }
    const blob = new Blob([lines.join("\n") + "\n"], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "iris-decisions.csv";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <PageHeader
          title="Decisions"
          summary="Full searchable history of every event evaluated by IRIS, including watch-only, approved, and autonomous actions."
          guide={{
            title: "Decisions Audit Trail",
            whatItIs: "A complete log of every event IRIS scored, what the AI proposed, and what happened next.",
            howItWorks: "Filter by domain, risk level, tier, or human decision, or click any row to inspect its full AI reasoning, red-team challenge, and audit proof.",
            buttons: [
              { label: "Export CSV", effect: "Downloads all currently loaded rows as a spreadsheet (up to 5,000 rows)." },
            ],
          }}
        />
        <Panel
        title="Decisions Audit Trail"
        subtitle={`Cursor-paginated, virtualised history (CSV export exports loaded rows up to ${DECISIONS_CSV_CAP.toLocaleString()})`}
        actions={
          <button
            type="button"
            data-testid="decisions-export-csv"
            disabled={rows.length === 0}
            onClick={exportCsv}
            className="t-12"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 4,
              padding: "0.34rem 0.65rem",
              borderRadius: "0.375rem",
              border: "1px solid var(--border-subtle)",
              backgroundColor: "var(--bg-raised)",
              color: "var(--text-primary)",
              cursor: rows.length === 0 ? "not-allowed" : "pointer",
            }}
          >
            <Download size={12} /> Export CSV (cap {DECISIONS_CSV_CAP})
          </button>
        }
      >
        {/* URL-persisted filters */}
        <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
          <input
            aria-label="Search decisions"
            placeholder="Search id, target, action..."
            value={filters.search || ""}
            onChange={(e) => setFilter("search", e.target.value)}
            className="rounded-md border border-slate-700/70 bg-[#070b14] px-2.5 py-1.5 text-xs text-slate-100"
          />
          <select aria-label="Filter domain" value={filters.source || ""} onChange={(e) => setFilter("source", e.target.value)} className="rounded-md border border-slate-700/70 bg-[#070b14] px-2 py-1.5 text-xs text-slate-100">
            <option value="">All domains</option>
            <option value="NETWORK">NETWORK</option>
            <option value="HOST">HOST</option>
            <option value="IAM">IAM</option>
          </select>
          <select aria-label="Filter tier" value={filters.autonomy_tier || ""} onChange={(e) => setFilter("tier", e.target.value)} className="rounded-md border border-slate-700/70 bg-[#070b14] px-2 py-1.5 text-xs text-slate-100">
            <option value="">All tiers</option>
            <option value="OBSERVE">OBSERVE</option>
            <option value="ASSIST">ASSIST</option>
            <option value="ACT">ACT</option>
          </select>
          <select aria-label="Filter risk" value={filters.risk_level || ""} onChange={(e) => setFilter("risk_level", e.target.value)} className="rounded-md border border-slate-700/70 bg-[#070b14] px-2 py-1.5 text-xs text-slate-100">
            <option value="">All risks</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="NONE">NONE</option>
          </select>
          <select aria-label="Filter human decision" value={filters.human_decision || ""} onChange={(e) => setFilter("human_decision", e.target.value)} className="rounded-md border border-slate-700/70 bg-[#070b14] px-2 py-1.5 text-xs text-slate-100">
            <option value="">All statuses</option>
            <option value="PENDING">PENDING</option>
            <option value="APPROVED">APPROVED</option>
            <option value="REJECTED">REJECTED</option>
            <option value="OVERRIDDEN">OVERRIDDEN</option>
          </select>
          <input
            aria-label="Filter asset"
            placeholder="Asset..."
            value={filters.asset || ""}
            onChange={(e) => setFilter("asset", e.target.value)}
            className="rounded-md border border-slate-700/70 bg-[#070b14] px-2 py-1.5 text-xs text-slate-100"
          />
          <input
            aria-label="Filter campaign"
            placeholder="Campaign..."
            value={filters.campaign || ""}
            onChange={(e) => setFilter("campaign", e.target.value)}
            className="rounded-md border border-slate-700/70 bg-[#070b14] px-2 py-1.5 text-xs text-slate-100"
          />
        </div>

        {/* Column chooser */}
        <div style={{ display: "flex", gap: "0.75rem", alignItems: "center", flexWrap: "wrap" }} className="t-12">
          <span style={{ color: "var(--text-secondary)" }}>Columns:</span>
          {OPTIONAL_COLS.map((c) => (
            <label key={c.key} style={{ display: "inline-flex", alignItems: "center", gap: 4, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={visibleCols.has(c.key)}
                onChange={() =>
                  setVisibleCols((prev) => {
                    const next = new Set(prev);
                    if (next.has(c.key)) next.delete(c.key);
                    else next.add(c.key);
                    return next;
                  })
                }
              />
              <span>{c.label}</span>
            </label>
          ))}
        </div>

        {inf.isLoading ? (
          <Skeleton height="320px" />
        ) : inf.isError ? (
          <ErrorState message={inf.error?.message || "Failed to load decisions."} onRetry={() => void inf.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState title="No matching decisions" description="Adjust filters or start the simulator." />
        ) : (
          <>
            <DataTable
              data={rows}
              columns={columns}
              maxHeight={520}
              onRowActivate={(r) => router.push(`/decisions/${r.id}`)}
            />
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }} className="t-12 mono">
              <span>Loaded {rows.length} row(s)</span>
              {inf.hasNextPage && (
                <button
                  type="button"
                  data-testid="decisions-load-more"
                  disabled={inf.isFetchingNextPage}
                  onClick={() => void inf.fetchNextPage()}
                  style={{
                    padding: "0.35rem 0.75rem",
                    borderRadius: "0.375rem",
                    border: "1px solid var(--border-subtle)",
                    backgroundColor: "var(--bg-raised)",
                    color: "var(--text-info)",
                    cursor: "pointer",
                  }}
                >
                  {inf.isFetchingNextPage ? "Loading…" : "Load more"}
                </button>
              )}
            </div>
          </>
        )}
        </Panel>
      </div>
    </AppShell>
  );
}

export default function DecisionsPage() {
  return (
    <Suspense fallback={<AppShell><Skeleton height="320px" /></AppShell>}>
      <DecisionsContent />
    </Suspense>
  );
}
