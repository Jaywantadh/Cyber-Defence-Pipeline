"use client";

import { BootSequence } from "@/components/boot/BootSequence";
import { IrisMark } from "@/components/brand/IrisMark";
import { useState } from "react";

export default function DevLoaderPage() {
  const [mode, setMode] = useState<"running" | "complete" | "error" | "reduced-motion">("running");

  return (
    <main style={{ minHeight: "100vh", padding: "1.5rem", position: "relative", zIndex: 1 }}>
      <div style={{ maxWidth: "820px", margin: "0 auto", display: "flex", flexDirection: "column", gap: "1rem" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "0.75rem" }}>
          <h1 className="t-20" style={{ margin: 0, fontWeight: 700 }}>
            IRIS Boot Loader Preview (/dev/loader)
          </h1>
          <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
            {(["running", "complete", "error", "reduced-motion"] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setMode(m)}
                className="t-12 mono"
                style={{
                  padding: "0.35rem 0.7rem",
                  borderRadius: "0.375rem",
                  border: "1px solid var(--border-subtle)",
                  backgroundColor: mode === m ? "var(--accent)" : "var(--bg-panel)",
                  color: mode === m ? "#070b14" : "var(--text-primary)",
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                {m}
              </button>
            ))}
          </div>
        </div>

        <div style={{ display: "flex", gap: "1rem", alignItems: "center", padding: "0.75rem 1rem", backgroundColor: "var(--bg-panel)", borderRadius: "0.5rem", border: "1px solid var(--border-hairline)" }}>
          <span className="t-12" style={{ color: "var(--text-secondary)" }}>IRIS States:</span>
          <IrisMark size={28} state="OFF" />
          <IrisMark size={28} state="ON" />
          <IrisMark size={28} state="BREAKER_TRIPPED" />
          <IrisMark size={28} state="OFFLINE" />
        </div>

        <div style={{ border: "1px solid var(--border-hairline)", borderRadius: "0.5rem", overflow: "hidden" }}>
          <BootSequence previewMode={mode} />
        </div>
      </div>
    </main>
  );
}
