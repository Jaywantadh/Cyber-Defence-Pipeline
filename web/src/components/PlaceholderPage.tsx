"use client";

import { AppShell } from "@/components/AppShell";
import { EmptyState, Panel } from "@/components/ui/LayoutPrimitives";
import { useMe } from "@/lib/api/hooks";
import { X } from "lucide-react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect } from "react";

function PlaceholderContent({
  title,
  description,
  requiredRole,
}: {
  title: string;
  description: string;
  requiredRole?: "ADMIN" | "ANALYST" | "VIEWER";
}) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const me = useMe();

  useEffect(() => {
    if (requiredRole === "ADMIN" && me.data && me.data.role !== "ADMIN") {
      router.replace("/403");
    }
  }, [requiredRole, me.data, router]);

  const filterEntries = Array.from(searchParams.entries());

  const removeFilter = (key: string) => {
    const next = new URLSearchParams(searchParams.toString());
    next.delete(key);
    const qs = next.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname);
  };

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        {filterEntries.length > 0 && (
          <div style={{ display: "flex", alignItems: "center", gap: "0.45rem", flexWrap: "wrap" }}>
            <span className="t-12" style={{ color: "var(--text-secondary)" }}>Active filters:</span>
            {filterEntries.map(([k, v]) => (
              <span
                key={`${k}=${v}`}
                className="t-12 mono"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "0.35rem",
                  padding: "0.2rem 0.55rem",
                  borderRadius: "9999px",
                  backgroundColor: "var(--bg-raised)",
                  border: "1px solid var(--border-subtle)",
                  color: "#7dd3fc",
                }}
              >
                {k}={v}
                <button
                  type="button"
                  aria-label={`Remove filter ${k}`}
                  onClick={() => removeFilter(k)}
                  style={{
                    background: "transparent",
                    border: "none",
                    color: "var(--text-secondary)",
                    cursor: "pointer",
                    display: "inline-flex",
                    padding: 0,
                  }}
                >
                  <X size={12} />
                </button>
              </span>
            ))}
          </div>
        )}
        <Panel title={title} subtitle={description}>
          <EmptyState
            title={`${title} — Scheduled for Phase 3B/3C`}
            description="Navigation, role guard, filter query chips, and typed API wiring are active."
          />
        </Panel>
      </div>
    </AppShell>
  );
}

export function PlaceholderPage(props: {
  title: string;
  description: string;
  requiredRole?: "ADMIN" | "ANALYST" | "VIEWER";
}) {
  return (
    <Suspense fallback={<AppShell><Panel title={props.title}><div /></Panel></AppShell>}>
      <PlaceholderContent {...props} />
    </Suspense>
  );
}
