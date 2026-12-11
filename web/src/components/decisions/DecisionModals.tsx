"use client";

import { useSmoothScroll } from "@/components/scroll/SmoothScrollProvider";
import { DOMAIN_OVERRIDE_ACTIONS } from "@/config";
import { useEffect, useState } from "react";

export function DestructiveApproveDialog({
  open,
  auditId,
  target,
  action,
  assetRole,
  blastRadius,
  redTeamVerdict,
  counterfactualSummary,
  isPending,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  auditId: number;
  target: string;
  action: string;
  assetRole?: string | null;
  blastRadius?: string | number | null;
  redTeamVerdict?: string | null;
  counterfactualSummary?: string | null;
  isPending?: boolean;
  onConfirm: (note: string) => void;
  onCancel: () => void;
}) {
  const { stop, start } = useSmoothScroll();
  const [reviewed, setReviewed] = useState(false);
  const [note, setNote] = useState("");

  useEffect(() => {
    if (open) {
      setReviewed(false);
      setNote("");
      stop();
      return () => start();
    }
    return undefined;
  }, [open, stop, start]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Confirm destructive action"
      data-testid="destructive-confirm-dialog"
      data-lenis-prevent
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 80,
        backgroundColor: "rgba(3,7,18,0.8)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "1rem",
      }}
    >
      <div
        data-lenis-prevent
        style={{
          backgroundColor: "var(--bg-panel)",
          border: "1px solid rgba(239,68,68,0.5)",
          borderRadius: "0.5rem",
          padding: "1.25rem",
          maxWidth: "480px",
          width: "100%",
          maxHeight: "85vh",
          overflowY: "auto",
          display: "grid",
          gap: "0.75rem",
        }}
      >
        <h3 className="t-16" style={{ margin: 0, fontWeight: 700, color: "#fca5a5" }}>
          Confirm Destructive Containment (#{auditId})
        </h3>
        <div className="t-13" style={{ display: "grid", gap: "0.35rem", color: "var(--text-secondary)" }}>
          <div><strong style={{ color: "var(--text-primary)" }}>Action:</strong> <span className="mono">{action}</span></div>
          <div><strong style={{ color: "var(--text-primary)" }}>Target:</strong> <span className="mono">{target || "—"}</span></div>
          <div><strong style={{ color: "var(--text-primary)" }}>Asset role:</strong> {assetRole || "unclassified"} · <strong style={{ color: "var(--text-primary)" }}>Blast radius:</strong> {blastRadius ?? "unknown"}</div>
          <div><strong style={{ color: "var(--text-primary)" }}>Red-team verdict:</strong> <span className="mono">{redTeamVerdict || "PENDING"}</span></div>
          {counterfactualSummary && (
            <div style={{ padding: "0.5rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
              <strong style={{ color: "var(--text-primary)" }}>Counterfactual (advisory):</strong> {counterfactualSummary}
            </div>
          )}
        </div>

        <label className="t-12" style={{ display: "flex", alignItems: "center", gap: "0.5rem", cursor: "pointer" }}>
          <input
            type="checkbox"
            data-testid="reviewed-evidence-checkbox"
            checked={reviewed}
            onChange={(e) => setReviewed(e.target.checked)}
          />
          <span>I reviewed the evidence</span>
        </label>

        <div>
          <label htmlFor="dest-note" className="t-12" style={{ display: "block", marginBottom: "0.25rem", color: "var(--text-secondary)" }}>
            Analyst note (optional)
          </label>
          <input
            id="dest-note"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Rationale for destructive action..."
            className="w-full rounded-md border border-slate-700/70 bg-[#070b14] px-3 py-1.5 text-sm text-slate-100"
          />
        </div>

        <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
          <button
            type="button"
            onClick={onCancel}
            className="t-13"
            style={{
              padding: "0.4rem 0.85rem",
              borderRadius: "0.375rem",
              border: "1px solid var(--border-subtle)",
              backgroundColor: "transparent",
              color: "var(--text-primary)",
              cursor: "pointer",
            }}
          >
            Cancel
          </button>
          <button
            type="button"
            data-testid="destructive-confirm-btn"
            disabled={!reviewed || isPending}
            onClick={() => onConfirm(note)}
            className="t-13"
            style={{
              padding: "0.4rem 0.85rem",
              borderRadius: "0.375rem",
              border: "none",
              backgroundColor: reviewed ? "#ef4444" : "#475569",
              color: "#fff",
              fontWeight: 700,
              cursor: reviewed && !isPending ? "pointer" : "not-allowed",
            }}
          >
            {isPending ? "Executing…" : "Approve & Execute"}
          </button>
        </div>
      </div>
    </div>
  );
}

export function NoteActionDialog({
  open,
  mode,
  domain,
  auditId,
  isPending,
  onSubmit,
  onCancel,
}: {
  open: boolean;
  mode: "REJECTED" | "OVERRIDDEN" | "UNDO";
  domain?: string | null;
  auditId: number;
  isPending?: boolean;
  onSubmit: (payload: { note: string; overrideAction?: string }) => void;
  onCancel: () => void;
}) {
  const { stop, start } = useSmoothScroll();
  const options = DOMAIN_OVERRIDE_ACTIONS[(domain || "NETWORK").toUpperCase()] ?? ["FLAG_FOR_REVIEW"];
  const [note, setNote] = useState("");
  const [overrideAction, setOverrideAction] = useState(options[0]);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setNote("");
      setOverrideAction(options[0]);
      setErr(null);
      stop();
      return () => start();
    }
    return undefined;
  }, [open, domain, stop, start]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!open) return null;

  const handleConfirm = () => {
    if (!note.trim()) {
      setErr("A note / reason is required.");
      return;
    }
    onSubmit({ note: note.trim(), overrideAction: mode === "OVERRIDDEN" ? overrideAction : undefined });
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`${mode} decision`}
      data-testid="note-action-dialog"
      data-lenis-prevent
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 80,
        backgroundColor: "rgba(3,7,18,0.8)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "1rem",
      }}
    >
      <div
        data-lenis-prevent
        style={{
          backgroundColor: "var(--bg-panel)",
          border: "1px solid var(--border-subtle)",
          borderRadius: "0.5rem",
          padding: "1.25rem",
          maxWidth: "430px",
          width: "100%",
          display: "grid",
          gap: "0.75rem",
        }}
      >
        <h3 className="t-16" style={{ margin: 0, fontWeight: 700 }}>
          {mode === "REJECTED"
            ? `Reject Decision #${auditId}`
            : mode === "OVERRIDDEN"
              ? `Override Decision #${auditId}`
              : `Undo Execution #${auditId}`}
        </h3>

        {mode === "OVERRIDDEN" && (
          <div>
            <label htmlFor="override-select" className="t-12" style={{ display: "block", marginBottom: "0.25rem", color: "var(--text-secondary)" }}>
              Override Action ({(domain || "NETWORK").toUpperCase()})
            </label>
            <select
              id="override-select"
              data-testid="override-action-select"
              value={overrideAction}
              onChange={(e) => setOverrideAction(e.target.value)}
              className="w-full rounded-md border border-slate-700/70 bg-[#070b14] px-3 py-1.5 text-sm text-slate-100"
            >
              {options.map((op) => (
                <option key={op} value={op}>
                  {op}
                </option>
              ))}
            </select>
          </div>
        )}

        <div>
          <label htmlFor="action-note-input" className="t-12" style={{ display: "block", marginBottom: "0.25rem", color: "var(--text-secondary)" }}>
            Required Note
          </label>
          <textarea
            id="action-note-input"
            data-testid="action-note-input"
            rows={3}
            value={note}
            onChange={(e) => {
              setNote(e.target.value);
              setErr(null);
            }}
            placeholder="Enter analyst justification..."
            className="w-full rounded-md border border-slate-700/70 bg-[#070b14] px-3 py-1.5 text-sm text-slate-100"
          />
          {err && (
            <div data-testid="note-required-error" className="t-12" style={{ color: "#fca5a5", marginTop: "0.25rem" }}>
              {err}
            </div>
          )}
        </div>

        <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
          <button
            type="button"
            onClick={onCancel}
            className="t-13"
            style={{
              padding: "0.4rem 0.85rem",
              borderRadius: "0.375rem",
              border: "1px solid var(--border-subtle)",
              backgroundColor: "transparent",
              color: "var(--text-primary)",
              cursor: "pointer",
            }}
          >
            Cancel
          </button>
          <button
            type="button"
            data-testid="note-action-submit"
            disabled={isPending}
            onClick={handleConfirm}
            className="t-13"
            style={{
              padding: "0.4rem 0.85rem",
              borderRadius: "0.375rem",
              border: "none",
              backgroundColor: "var(--accent)",
              color: "#070b14",
              fontWeight: 700,
              cursor: isPending ? "wait" : "pointer",
            }}
          >
            {isPending ? "Submitting…" : "Submit"}
          </button>
        </div>
      </div>
    </div>
  );
}
