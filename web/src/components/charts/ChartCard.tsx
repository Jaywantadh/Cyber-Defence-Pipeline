"use client";

import { EmptyState, ErrorState, Panel, Skeleton } from "@/components/ui/LayoutPrimitives";
import { Download, Table2 } from "lucide-react";
import { useState, type ReactNode } from "react";

export interface TableColumn {
  key: string;
  label: string;
}

export function ChartCard({
  title,
  subtitle,
  badge,
  isLoading,
  isError,
  errorMessage,
  requestId,
  onRetry,
  isEmpty,
  emptyTitle = "No telemetry in selected window",
  emptyDescription = "Switch the time window or start the simulator to populate this chart.",
  columns,
  rows,
  csvFilename,
  children,
}: {
  title: string;
  subtitle: string;
  badge?: string;
  isLoading: boolean;
  isError?: boolean;
  errorMessage?: string;
  requestId?: string | null;
  onRetry?: () => void;
  isEmpty: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  columns: TableColumn[];
  rows: Array<Record<string, string | number | null | undefined>>;
  csvFilename: string;
  children: ReactNode;
}) {
  const [tableMode, setTableMode] = useState(false);

  const downloadCsv = () => {
    const esc = (v: unknown) => {
      const s = v === null || v === undefined ? "" : String(v);
      return s.includes(",") || s.includes('"') || s.includes("\n")
        ? `"${s.replace(/"/g, '""')}"`
        : s;
    };
    const header = columns.map((c) => esc(c.label)).join(",");
    const body = rows.map((r) => columns.map((c) => esc(r[c.key])).join(",")).join("\n");
    const blob = new Blob([`${header}\n${body}\n`], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = csvFilename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Panel
      title={title}
      subtitle={subtitle}
      actions={
        <div style={{ display: "flex", alignItems: "center", gap: "0.4rem", flexWrap: "wrap" }}>
          {badge && (
            <span
              className="t-12 mono"
              style={{
                padding: "0.12rem 0.45rem",
                borderRadius: "9999px",
                backgroundColor: "var(--bg-raised)",
                border: "1px solid var(--border-subtle)",
                color: "#94a3b8",
              }}
            >
              {badge}
            </span>
          )}
          <button
            type="button"
            onClick={() => setTableMode((v) => !v)}
            aria-pressed={tableMode}
            className="t-12"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.3rem",
              padding: "0.24rem 0.5rem",
              borderRadius: "0.375rem",
              border: "1px solid var(--border-subtle)",
              backgroundColor: tableMode ? "var(--bg-raised)" : "transparent",
              color: "var(--text-secondary)",
              cursor: "pointer",
            }}
          >
            <Table2 size={12} />
            <span>{tableMode ? "View as chart" : "View as table"}</span>
          </button>
          <button
            type="button"
            onClick={downloadCsv}
            disabled={rows.length === 0}
            className="t-12"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.3rem",
              padding: "0.24rem 0.5rem",
              borderRadius: "0.375rem",
              border: "1px solid var(--border-subtle)",
              backgroundColor: "transparent",
              color: "var(--text-secondary)",
              cursor: rows.length === 0 ? "not-allowed" : "pointer",
              opacity: rows.length === 0 ? 0.5 : 1,
            }}
          >
            <Download size={12} />
            <span>CSV</span>
          </button>
        </div>
      }
    >
      {isLoading ? (
        <Skeleton height="240px" />
      ) : isError ? (
        <ErrorState
          message={errorMessage || "Failed to load chart data."}
          requestId={requestId}
          onRetry={onRetry}
        />
      ) : isEmpty ? (
        <EmptyState title={emptyTitle} description={emptyDescription} />
      ) : tableMode ? (
        <div
          data-lenis-prevent
          style={{
            maxHeight: "260px",
            overflow: "auto",
            border: "1px solid var(--border-hairline)",
            borderRadius: "0.375rem",
          }}
        >
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "12px" }}>
            <thead style={{ position: "sticky", top: 0, backgroundColor: "var(--bg-raised)" }}>
              <tr>
                {columns.map((c) => (
                  <th
                    key={c.key}
                    style={{
                      textAlign: "left",
                      padding: "0.45rem 0.65rem",
                      borderBottom: "1px solid var(--border-hairline)",
                      color: "var(--text-secondary)",
                    }}
                  >
                    {c.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, idx) => (
                <tr key={idx} style={{ borderBottom: "1px solid var(--border-hairline)" }}>
                  {columns.map((c) => (
                    <td key={c.key} className="mono tabular" style={{ padding: "0.42rem 0.65rem" }}>
                      {r[c.key] ?? "—"}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        children
      )}
    </Panel>
  );
}
