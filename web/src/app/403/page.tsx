"use client";

import { IrisMark } from "@/components/brand/IrisMark";
import Link from "next/link";

export default function ForbiddenPage() {
  return (
    <main style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", padding: "1.5rem", position: "relative", zIndex: 1 }}>
      <section style={{ maxWidth: "420px", width: "100%", textAlign: "center", backgroundColor: "var(--bg-panel)", border: "1px solid var(--border-hairline)", borderRadius: "0.5rem", padding: "1.75rem" }}>
        <IrisMark size={44} state="OFFLINE" />
        <h1 className="t-28 mono" style={{ margin: "0.75rem 0 0.25rem", color: "#fcd34d" }}>403</h1>
        <p className="t-13" style={{ color: "var(--text-secondary)", margin: "0 0 1rem" }}>
          Your account role does not permit access to this route.
        </p>
        <Link href="/" className="t-13" style={{ color: "#38bdf8", textDecoration: "underline" }}>
          Return to Command Center
        </Link>
      </section>
    </main>
  );
}
