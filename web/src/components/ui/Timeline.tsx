"use client";

import React from "react";
import { RelativeTime } from "./LayoutPrimitives";

export interface TimelineEntry {
  id: string | number;
  title: string;
  subtitle?: string;
  ts?: string | null;
}

export function Timeline({ entries }: { entries: TimelineEntry[] }) {
  return (
    <ol style={{ listStyle: "none", margin: 0, padding: 0, display: "grid", gap: "0.75rem" }}>
      {entries.map((item) => (
        <li
          key={item.id}
          style={{
            borderLeft: "2px solid var(--border-subtle)",
            paddingLeft: "0.75rem",
            display: "flex",
            justifyContent: "space-between",
            gap: "0.5rem",
          }}
        >
          <div>
            <div style={{ fontSize: "0.85rem", fontWeight: 600 }}>{item.title}</div>
            {item.subtitle && (
              <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>{item.subtitle}</div>
            )}
          </div>
          <RelativeTime iso={item.ts} />
        </li>
      ))}
    </ol>
  );
}
