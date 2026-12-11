"use client";

import { IrisMark } from "@/components/brand/IrisMark";
import Link from "next/link";

export default function ErrorPage({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <main style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", padding: "1.5rem", position: "relative", zIndex: 1 }}>
      <section style={{ maxWidth: "440px", width: "100%", textAlign: "center", backgroundColor: "var(--bg-panel)", border: "1px solid rgba(239,68,68,0.45)", borderRadius: "0.5rem", padding: "1.75rem" }}>
        <IrisMark size={44} state="BREAKER_TRIPPED" />
        <h1 className="t-28 mono" style={{ margin: "0.75rem 0 0.25rem", color: "#fca5a5" }}>500</h1>
        <p className="t-13" style={{ color: "var(--text-secondary)", margin: "0 0 1rem" }}>
          {error?.message || "An unexpected client error occurred."}
        </p>
        <div style={{ display: "flex", justifyContent: "center", gap: "0.75rem" }}>
          <button
            type="button"
            onClick={reset}
            className="t-13"
            style={{ padding: "0.4rem 0.85rem", borderRadius: "0.375rem", border: "none", backgroundColor: "var(--accent)", color: "#070b14", fontWeight: 700, cursor: "pointer" }}
          >
            Try again
          </button>
          <Link href="/" className="t-13" style={{ color: "#38bdf8", textDecoration: "underline", alignSelf: "center" }}>
            Command Center
          </Link>
        </div>
      </section>
    </main>
  );
}
