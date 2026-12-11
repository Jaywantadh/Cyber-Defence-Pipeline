"use client";

import { Info, X } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";

export interface ServiceGuide {
  title: string;
  whatItIs: string;
  howItWorks: string;
  buttons?: Array<{ label: string; effect: string }>;
}

type GuideTab = "overview" | "how" | "buttons";

export function InfoPopover({
  guide,
  align = "right",
  label = "How this works",
}: {
  guide: ServiceGuide;
  align?: "left" | "right";
  label?: string;
}) {
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<GuideTab>("overview");
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const panelId = useId();

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    const onDown = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    window.addEventListener("mousedown", onDown);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("mousedown", onDown);
    };
  }, [open]);

  const hasButtons = Boolean(guide.buttons && guide.buttons.length > 0);

  return (
    <div ref={wrapRef} style={{ position: "relative", display: "inline-flex" }}>
      <button
        type="button"
        aria-label={label}
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((v) => !v)}
        className="iris-pill iris-pill-ghost"
        style={{
          width: "26px",
          height: "26px",
          padding: 0,
          borderRadius: "0.375rem",
          color: open ? "var(--accent)" : "var(--text-secondary)",
          borderColor: open ? "var(--accent)" : "var(--border-subtle)",
          backgroundColor: open ? "var(--accent-soft)" : "transparent",
        }}
        title={label}
      >
        <Info size={13} aria-hidden="true" />
      </button>

      {open && (
        <div
          id={panelId}
          role="dialog"
          aria-label={guide.title}
          data-lenis-prevent
          style={{
            position: "absolute",
            top: "calc(100% + 8px)",
            [align === "right" ? "right" : "left"]: 0,
            transformOrigin: align === "right" ? "top right" : "top left",
            width: "min(340px, 86vw)",
            zIndex: 85,
            borderRadius: "1rem",
            border: "1px solid var(--border-subtle)",
            backgroundColor: "var(--bg-overlay)",
            backdropFilter: "blur(22px) saturate(180%)",
            WebkitBackdropFilter: "blur(22px) saturate(180%)",
            boxShadow: "var(--shadow-popover)",
            padding: "0.85rem 0.95rem",
            display: "grid",
            gap: "0.65rem",
            animation: "irisPopoverIn 180ms cubic-bezier(0.22, 1, 0.36, 1)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.5rem" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}>
              <span
                style={{
                  width: "20px",
                  height: "20px",
                  borderRadius: "0.375rem",
                  backgroundColor: "var(--accent-soft)",
                  color: "var(--accent)",
                  display: "inline-flex",
                  alignItems: "center",
                  justifyContent: "center",
                }}
              >
                <Info size={12} aria-hidden="true" />
              </span>
              <span className="t-13" style={{ fontWeight: 700, color: "var(--text-primary)" }}>
                {guide.title}
              </span>
            </div>
            <button
              type="button"
              aria-label="Close guide"
              onClick={() => setOpen(false)}
              className="iris-pill iris-pill-ghost"
              style={{ width: "22px", height: "22px", padding: 0 }}
            >
              <X size={12} aria-hidden="true" />
            </button>
          </div>

          {/* Segmented Apple-style tabs */}
          <div
            role="tablist"
            aria-label="Guide sections"
            style={{
              display: "grid",
              gridTemplateColumns: hasButtons ? "repeat(3, 1fr)" : "repeat(2, 1fr)",
              gap: "3px",
              padding: "3px",
              borderRadius: "0.375rem",
              backgroundColor: "var(--bg-raised)",
              border: "1px solid var(--border-hairline)",
            }}
          >
            {(
              [
                { id: "overview", text: "What it is" },
                { id: "how", text: "How to use" },
                ...(hasButtons ? [{ id: "buttons" as const, text: "Buttons" }] : []),
              ] as Array<{ id: GuideTab; text: string }>
            ).map((item) => {
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setTab(item.id)}
                  className="t-12"
                  style={{
                    border: "none",
                    borderRadius: "0.375rem",
                    padding: "0.26rem 0.45rem",
                    fontWeight: active ? 600 : 500,
                    cursor: "pointer",
                    backgroundColor: active ? "var(--bg-panel-solid)" : "transparent",
                    color: active ? "var(--text-primary)" : "var(--text-secondary)",
                    boxShadow: active ? "0 1px 2px rgba(15, 23, 42, 0.08)" : "none",
                    transition: "background-color 140ms ease, color 140ms ease",
                  }}
                >
                  {item.text}
                </button>
              );
            })}
          </div>

          <div className="t-12" style={{ color: "var(--text-secondary)", lineHeight: 1.55 }}>
            {tab === "overview" && <p style={{ margin: 0 }}>{guide.whatItIs}</p>}
            {tab === "how" && <p style={{ margin: 0 }}>{guide.howItWorks}</p>}
            {tab === "buttons" && guide.buttons && (
              <div style={{ display: "grid", gap: "0.4rem", maxHeight: "180px", overflowY: "auto" }}>
                {guide.buttons.map((b) => (
                  <div
                    key={b.label}
                    style={{
                      padding: "0.4rem 0.55rem",
                      borderRadius: "0.55rem",
                      backgroundColor: "var(--bg-raised)",
                      border: "1px solid var(--border-hairline)",
                    }}
                  >
                    <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>{b.label}</div>
                    <div style={{ color: "var(--text-secondary)", marginTop: "0.1rem" }}>{b.effect}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
