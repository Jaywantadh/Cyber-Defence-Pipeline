"use client";

import { AppShell } from "@/components/AppShell";
import { DecisionDetailView } from "@/components/decisions/DecisionDetailView";
import { ArrowLeft } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";

export default function DecisionDetailPage() {
  const params = useParams<{ id: string }>();
  const auditId = Number(params?.id || 0);

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
        <div className="no-print" style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <Link
            href="/decisions"
            className="t-12"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.3rem",
              color: "var(--text-info)",
              textDecoration: "none",
            }}
          >
            <ArrowLeft size={13} /> Back to Decisions
          </Link>
        </div>
        <DecisionDetailView auditId={auditId} />
      </div>
    </AppShell>
  );
}
