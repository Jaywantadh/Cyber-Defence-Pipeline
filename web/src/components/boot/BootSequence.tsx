"use client";

import { BRAND } from "@/brand";
import { IrisMark } from "@/components/brand/IrisMark";
import { tokens } from "@/styles/tokens";
import { CheckCircle2, Loader2, RefreshCw, XCircle } from "lucide-react";
import { useReducedMotion } from "motion/react";
import { useCallback, useEffect, useRef, useState } from "react";

export interface BootStep {
  id: string;
  label: string;
  status: "pending" | "running" | "done" | "error";
  detail?: string;
  requestId?: string | null;
}

const SESSION_KEY = "iris_boot_done";

async function fetchBootJson<T>(
  path: string,
  signal: AbortSignal
): Promise<{ ok: boolean; status: number; data: T | null; requestId: string | null; error?: string }> {
  const res = await fetch(path, { credentials: "include", signal });
  const requestId = res.headers.get("X-Request-ID");
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const parsed = (await res.json()) as { error?: { message?: string } };
      if (parsed?.error?.message) msg = parsed.error.message;
    } catch {
      // ignore
    }
    return { ok: false, status: res.status, data: null, requestId, error: msg };
  }
  const data = (await res.json()) as T;
  return { ok: true, status: res.status, data, requestId };
}

export function BootSequence({
  forceShow = false,
  previewMode,
  onComplete,
}: {
  forceShow?: boolean;
  previewMode?: "running" | "complete" | "error" | "reduced-motion";
  onComplete?: () => void;
}) {
  const systemReduce = useReducedMotion();
  const reduce = previewMode === "reduced-motion" ? true : Boolean(systemReduce);

  const [visible, setVisible] = useState<boolean>(false);
  const [revealing, setRevealing] = useState<boolean>(false);
  const [steps, setSteps] = useState<BootStep[]>([
    { id: "health", label: "engine reachable (/api/health)", status: "pending" },
    { id: "ready", label: "models loaded (/api/ready)", status: "pending" },
    { id: "policy", label: "policy active (/api/policy)", status: "pending" },
    { id: "verify", label: "audit chain verified (/api/audit/verify)", status: "pending" },
    { id: "me", label: "session restored (/api/auth/me)", status: "pending" },
  ]);
  const [failedStep, setFailedStep] = useState<BootStep | null>(null);
  const runCounter = useRef(0);

  const updateStep = useCallback((id: string, patch: Partial<BootStep>) => {
    setSteps((prev) => prev.map((s) => (s.id === id ? { ...s, ...patch } : s)));
  }, []);

  const runBoot = useCallback(async () => {
    if (previewMode === "running") {
      setSteps([
        { id: "health", label: "engine reachable (/api/health)", status: "done", detail: "ok" },
        { id: "ready", label: "models loaded (/api/ready)", status: "done", detail: "3 models aligned" },
        { id: "policy", label: "policy active (/api/policy)", status: "running" },
        { id: "verify", label: "audit chain verified (/api/audit/verify)", status: "pending" },
        { id: "me", label: "session restored (/api/auth/me)", status: "pending" },
      ]);
      setFailedStep(null);
      return;
    }
    if (previewMode === "complete" || previewMode === "reduced-motion") {
      setSteps([
        { id: "health", label: "engine reachable (/api/health)", status: "done", detail: "ok" },
        { id: "ready", label: "models loaded (/api/ready)", status: "done", detail: "3 models aligned" },
        { id: "policy", label: "policy v2 active (/api/policy)", status: "done", detail: "human-in-loop" },
        { id: "verify", label: "audit chain verified, 3276 events", status: "done", detail: "SHA-256 intact" },
        { id: "me", label: "session restored (/api/auth/me)", status: "done", detail: "admin" },
      ]);
      setFailedStep(null);
      return;
    }
    if (previewMode === "error") {
      const errStep: BootStep = {
        id: "ready",
        label: "models loaded (/api/ready)",
        status: "error",
        detail: "Model artifact missing or DB locked",
        requestId: "req-dev-preview-503",
      };
      setSteps([
        { id: "health", label: "engine reachable (/api/health)", status: "done", detail: "ok" },
        errStep,
        { id: "policy", label: "policy active (/api/policy)", status: "pending" },
        { id: "verify", label: "audit chain verified (/api/audit/verify)", status: "pending" },
        { id: "me", label: "session restored (/api/auth/me)", status: "pending" },
      ]);
      setFailedStep(errStep);
      return;
    }

    const myRun = ++runCounter.current;
    const startMs = performance.now();
    const ctrl = new AbortController();
    const timeoutId = setTimeout(() => ctrl.abort(), tokens.motion.bootTimeoutMs);
    setFailedStep(null);

    const failWith = (id: string, label: string, detail: string, requestId: string | null) => {
      const st: BootStep = { id, label, status: "error", detail, requestId };
      updateStep(id, st);
      setFailedStep(st);
    };

    try {
      // 1. Health
      updateStep("health", { status: "running" });
      const h = await fetchBootJson<{ status?: string }>("/api/health", ctrl.signal);
      if (myRun !== runCounter.current) return;
      if (!h.ok) return failWith("health", "engine reachable (/api/health)", h.error || "Failed", h.requestId);
      updateStep("health", { status: "done", detail: h.data?.status || "ok" });

      // 2. Ready
      updateStep("ready", { status: "running" });
      const r = await fetchBootJson<{ status?: string }>("/api/ready", ctrl.signal);
      if (myRun !== runCounter.current) return;
      if (!r.ok) return failWith("ready", "models loaded (/api/ready)", r.error || "Not ready", r.requestId);
      updateStep("ready", { status: "done", detail: "models + DB ready" });

      // 3. Session check first so we know if policy/verify are authorized
      updateStep("policy", { status: "running" });
      const p = await fetchBootJson<{ version?: number }>("/api/policy", ctrl.signal);
      if (myRun !== runCounter.current) return;
      if (!p.ok && p.status !== 401) {
        return failWith("policy", "policy active (/api/policy)", p.error || "Failed", p.requestId);
      }
      updateStep("policy", {
        status: "done",
        label: p.ok ? `policy v${p.data?.version ?? 0} active` : "policy check skipped (sign in)",
        detail: p.ok ? "validated" : "401 unauthenticated",
      });

      // 4. Verify audit chain
      updateStep("verify", { status: "running" });
      if (p.status === 401) {
        updateStep("verify", { status: "done", label: "audit chain ready (sign in)", detail: "401" });
      } else {
        const v = await fetchBootJson<{ ok?: boolean; events?: number }>("/api/audit/verify", ctrl.signal);
        if (myRun !== runCounter.current) return;
        if (!v.ok || v.data?.ok === false) {
          return failWith(
            "verify",
            "audit chain verified (/api/audit/verify)",
            v.error || "Chain verification failed",
            v.requestId
          );
        }
        updateStep("verify", {
          status: "done",
          label: `audit chain verified, ${v.data?.events ?? 0} events`,
          detail: "SHA-256 OK",
        });
      }

      // 5. Auth /me
      updateStep("me", { status: "running" });
      const m = await fetchBootJson<{ username?: string; role?: string }>("/api/auth/me", ctrl.signal);
      if (myRun !== runCounter.current) return;
      if (!m.ok && m.status !== 401) {
        return failWith("me", "session restored (/api/auth/me)", m.error || "Failed", m.requestId);
      }
      updateStep("me", {
        status: "done",
        label: m.ok ? `session restored (${m.data?.username})` : "awaiting sign-in",
        detail: m.ok ? m.data?.role : "guest",
      });

      const elapsed = performance.now() - startMs;
      const waitMs = reduce ? 0 : Math.max(0, tokens.motion.bootMinMs - elapsed);
      setTimeout(() => {
        if (myRun !== runCounter.current) return;
        try {
          sessionStorage.setItem(SESSION_KEY, "1");
        } catch {
          // ignore
        }
        if (reduce) {
          setVisible(false);
          onComplete?.();
        } else {
          setRevealing(true);
          setTimeout(() => {
            setVisible(false);
            onComplete?.();
          }, tokens.motion.clipRevealMs);
        }
      }, waitMs);
    } catch (err) {
      if (myRun !== runCounter.current) return;
      const msg = err instanceof Error && err.name === "AbortError" ? "Boot check timed out (8s)" : "Connection failed";
      failWith("health", "engine reachable (/api/health)", msg, null);
    } finally {
      clearTimeout(timeoutId);
    }
  }, [previewMode, reduce, updateStep, onComplete]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    if (!forceShow && !previewMode) {
      const done = sessionStorage.getItem(SESSION_KEY);
      if (done === "1") {
        setVisible(false);
        return;
      }
    }
    setVisible(true);
    void runBoot();
  }, [forceShow, previewMode, runBoot]);

  if (!visible && !previewMode) return null;

  return (
    <div
      data-testid="boot-sequence"
      data-revealing={revealing ? "true" : "false"}
      role="status"
      aria-live="polite"
      style={{
        position: previewMode ? "relative" : "fixed",
        inset: previewMode ? undefined : 0,
        minHeight: previewMode ? "520px" : undefined,
        zIndex: 100,
        backgroundColor: "var(--bg-ink)",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: "1.5rem",
        clipPath: revealing ? "circle(150% at 50% 50%)" : undefined,
        opacity: revealing ? 0 : 1,
        transition: reduce
          ? "none"
          : `clip-path ${tokens.motion.clipRevealMs}ms cubic-bezier(0.22, 1, 0.36, 1), opacity ${tokens.motion.clipRevealMs}ms ease`,
        pointerEvents: revealing ? "none" : "auto",
      }}
    >
      <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: "1rem", maxWidth: "460px", width: "100%" }}>
        <IrisMark size={72} state={failedStep ? "BREAKER_TRIPPED" : "ON"} animate={!reduce} />
        <div style={{ textAlign: "center" }}>
          <div className="t-20" style={{ fontWeight: 700, letterSpacing: "-0.04em" }}>
            {BRAND.name}
          </div>
          <div className="t-12" style={{ color: "var(--text-secondary)" }}>
            {BRAND.tagline}
          </div>
        </div>

        <div
          style={{
            width: "100%",
            backgroundColor: "var(--bg-panel)",
            border: "1px solid var(--border-hairline)",
            borderRadius: "0.5rem",
            padding: "0.85rem 1rem",
            display: "flex",
            flexDirection: "column",
            gap: "0.55rem",
          }}
        >
          {steps.map((s) => (
            <div
              key={s.id}
              data-testid={`boot-step-${s.id}`}
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "0.65rem",
                fontSize: "12px",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", minWidth: 0 }}>
                {s.status === "done" ? (
                  <CheckCircle2 size={14} color="#22c55e" />
                ) : s.status === "error" ? (
                  <XCircle size={14} color="#ef4444" />
                ) : s.status === "running" ? (
                  <Loader2 size={14} color="#38bdf8" className={reduce ? undefined : "animate-spin"} />
                ) : (
                  <span style={{ width: 14, height: 14, display: "inline-block", borderRadius: 99, border: "1px solid #334155" }} />
                )}
                <span
                  className="mono"
                  style={{
                    color: s.status === "error" ? "var(--text-danger)" : s.status === "done" ? "var(--text-primary)" : "var(--text-secondary)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                >
                  {s.label}
                </span>
              </div>
              {s.detail && (
                <span className="mono" style={{ color: s.status === "error" ? "var(--text-danger)" : "var(--text-secondary)", flexShrink: 0 }}>
                  {s.detail}
                </span>
              )}
            </div>
          ))}
        </div>

        {failedStep && (
          <div
            style={{
              width: "100%",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "0.75rem",
              padding: "0.7rem 0.9rem",
              borderRadius: "0.5rem",
              backgroundColor: "rgba(239,68,68,0.12)",
              border: "1px solid rgba(239,68,68,0.45)",
              color: "#fca5a5",
            }}
          >
            <div className="mono t-12">
              {failedStep.detail}
              {failedStep.requestId ? ` (request-id: ${failedStep.requestId})` : ""}
            </div>
            <button
              type="button"
              onClick={() => void runBoot()}
              className="t-12"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.35rem",
                padding: "0.35rem 0.7rem",
                borderRadius: "0.375rem",
                backgroundColor: "#ef4444",
                color: "#fff",
                border: "none",
                cursor: "pointer",
                fontWeight: 600,
              }}
            >
              <RefreshCw size={12} />
              Retry
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
