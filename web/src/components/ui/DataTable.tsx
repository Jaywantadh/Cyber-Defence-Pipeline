"use client";

import React, { useRef, useState } from "react";
import { ColumnDef, flexRender, getCoreRowModel, useReactTable } from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";

export function DataTable<TData>({
  data,
  columns,
  maxHeight = 420,
  onRowActivate,
  rowKey,
}: {
  data: TData[];
  columns: ColumnDef<TData, unknown>[];
  maxHeight?: number;
  onRowActivate?: (row: TData) => void;
  rowKey?: (row: TData, index: number) => string | number;
}) {
  const parentRef = useRef<HTMLDivElement>(null);
  const [focusedIndex, setFocusedIndex] = useState<number>(0);

  const table = useReactTable({
    data,
    columns,
    getCoreRowModel: getCoreRowModel(),
  });

  const { rows } = table.getRowModel();
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 44,
    overscan: 6,
  });

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (rows.length === 0) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      const next = Math.min(rows.length - 1, focusedIndex + 1);
      setFocusedIndex(next);
      virtualizer.scrollToIndex(next);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      const prev = Math.max(0, focusedIndex - 1);
      setFocusedIndex(prev);
      virtualizer.scrollToIndex(prev);
    } else if (e.key === "Enter" && onRowActivate) {
      e.preventDefault();
      onRowActivate(rows[focusedIndex].original);
    }
  };

  return (
    <div
      ref={parentRef}
      tabIndex={0}
      role="region"
      aria-label="Data table"
      data-lenis-prevent
      onKeyDown={handleKeyDown}
      style={{
        maxHeight,
        overflow: "auto",
        border: "1px solid var(--border-hairline)",
        borderRadius: "0.375rem",
      }}
    >
      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
        <thead
          style={{
            position: "sticky",
            top: 0,
            backgroundColor: "var(--bg-raised)",
            zIndex: 2,
          }}
        >
          {table.getHeaderGroups().map((hg) => (
            <tr key={hg.id}>
              {hg.headers.map((header) => (
                <th
                  key={header.id}
                  style={{
                    textAlign: "left",
                    padding: "0.55rem 0.75rem",
                    borderBottom: "1px solid var(--border-subtle)",
                    color: "var(--text-muted)",
                    fontWeight: 600,
                    fontSize: "0.75rem",
                  }}
                >
                  {header.isPlaceholder
                    ? null
                    : flexRender(header.column.columnDef.header, header.getContext())}
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          {virtualizer.getVirtualItems().map((vRow) => {
            const row = rows[vRow.index];
            const key = rowKey ? rowKey(row.original, vRow.index) : row.id;
            const isFocused = vRow.index === focusedIndex;
            return (
              <tr
                key={key}
                className="animate-insert"
                onClick={() => {
                  setFocusedIndex(vRow.index);
                  onRowActivate?.(row.original);
                }}
                style={{
                  backgroundColor: isFocused ? "rgba(56, 189, 248, 0.08)" : "transparent",
                  cursor: onRowActivate ? "pointer" : "default",
                  borderBottom: "1px solid var(--border-subtle)",
                }}
              >
                {row.getVisibleCells().map((cell) => (
                  <td key={cell.id} style={{ padding: "0.55rem 0.75rem", verticalAlign: "middle" }}>
                    {flexRender(cell.column.columnDef.cell, cell.getContext())}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
