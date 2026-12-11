"use client";

import { IrisLoader } from "@/components/brand/IrisLoader";
import { useSmoothScroll } from "@/components/scroll/SmoothScrollProvider";
import { InfoPopover, type ServiceGuide } from "@/components/ui/InfoPopover";
import { usePreferences } from "@/lib/preferences";
import { Check, Copy, RefreshCw, TrendingDown, TrendingUp } from "lucide-react";
import { motion, useReducedMotion } from "motion/react";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";

export function PageHeader({
  title,
  summary,
  guide,
  actions,
}: {
  title: string;
  summary: string;
  guide: ServiceGuide;
  actions?: ReactNode;
}) {
  return (
    <div
      style={{
        display: "flex",
        alignItems: "flex-start",
        justifyContent: "space-between",
        gap: "1rem",
        flexWrap: "wrap",
        paddingBottom: "0.25rem",
      }}
    >
      <div style={{ minWidth: 0, flex: "1 1 320px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <h1 className="t-20" style={{ margin: 0, fontWeight: 700, color: "var(--text-primary)" }}>
            {title}
          </h1>
          <InfoPopover guide={guide} align="left" label={`How ${title} works`} />
        </div>
        <p className="t-13" style={{ margin: "0.25rem 0 0", color: "var(--text-secondary)", maxWidth: "68ch" }}>
          {summary}
        </p>
      </div>
      {actions && (
        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
          {actions}
        </div>
      )}
    </div>
  );
}

export function Panel({
  title,
  subtitle,
  guide,
  actions,
  children,
  className,
}: {
  title?: string;
  subtitle?: string;
  guide?: ServiceGuide;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  const reduce = useReducedMotion();
  return (
    <motion.section
      className={className}
      initial={false}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.08 }}
      transition={{ duration: reduce ? 0 : 0.2, ease: "easeOut" }}
      style={{
        backgroundColor: "var(--bg-panel)",
        border: "1px solid var(--border-hairline)",
        borderRadius: "0.875rem",
        boxShadow: "var(--shadow-card)",
        padding: "1rem 1.15rem",
        display: "flex",
        flexDirection: "column",
        gap: "0.75rem",
        position: "relative",
        zIndex: 1,
      }}
    >
      {(title || actions || guide) && (
        <div
          style={{
            display: "flex",
            alignItems: "flex-start",
            justifyContent: "space-between",
            gap: "0.75rem",
            flexWrap: "wrap",
          }}
        >
          <div>
            {title && (
              <h2 className="t-14" style={{ margin: 0, fontWeight: 600, color: "var(--text-primary)" }}>
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="t-12" style={{ margin: "0.15rem 0 0", color: "var(--text-secondary)" }}>
                {subtitle}
              </p>
            )}
          </div>
          {(actions || guide) && (
            <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
              {guide && <InfoPopover guide={guide} label={`About ${title || "this section"}`} />}
              {actions}
            </div>
          )}
        </div>
      )}
      {children}
    </motion.section>
  );
}

/** C9: Tiny custom SVG sparkline (no library) */
export function Sparkline({
  points,
  color = "#38bdf8",
  height = 24,
  width = 84,
}: {
  points: number[];
  color?: string;
  height?: number;
  width?: number;
}) {
  const path = useMemo(() => {
    if (!points || points.length === 0) return "";
    const min = Math.min(...points);
    const max = Math.max(...points);
    const span = max - min || 1;
    return points
      .map((val, i) => {
        const x = points.length === 1 ? width / 2 : (i / (points.length - 1)) * width;
        const y = height - 2 - ((val - min) / span) * (height - 4);
        return `${i === 0 ? "M" : "L"} ${x.toFixed(1)} ${y.toFixed(1)}`;
      })
      .join(" ");
  }, [points, height, width]);

  if (!points || points.length === 0) {
    return <span className="t-12" style={{ color: "var(--text-muted)" }}>—</span>;
  }

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden="true">
      <path d={path} fill="none" stroke={color} strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function StatCard({
  label,
  value,
  numericValue,
  formatNumeric,
  hint,
  delta,
  deltaUnit = "",
  sparkline,
  accent,
}: {
  label: string;
  value: string | number;
  numericValue?: number | null;
  formatNumeric?: (n: number) => string;
  hint?: string;
  delta?: number | null;
  deltaUnit?: string;
  sparkline?: number[];
  accent?: string;
}) {
  const reduce = useReducedMotion();
  const [display, setDisplay] = useState<string>(String(value));
  const animatedOnceRef = useRef(false);

  useEffect(() => {
    if (
      reduce ||
      animatedOnceRef.current ||
      numericValue === undefined ||
      numericValue === null ||
      Number.isNaN(numericValue)
    ) {
      setDisplay(String(value));
      return;
    }
    animatedOnceRef.current = true;
    const start = performance.now();
    const duration = 220;
    let raf = 0;
    const step = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const cur = numericValue * (1 - Math.pow(1 - t, 3));
      setDisplay(formatNumeric ? formatNumeric(cur) : String(Math.round(cur)));
      if (t < 1) {
        raf = requestAnimationFrame(step);
      } else {
        setDisplay(String(value));
      }
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [numericValue, value, formatNumeric, reduce]);

  const hasDelta = delta !== undefined && delta !== null && !Number.isNaN(delta);
  const deltaColor = !hasDelta
    ? "var(--text-muted)"
    : delta > 0
      ? "var(--text-info)"
      : delta < 0
        ? "var(--text-warning)"
        : "var(--text-secondary)";

  return (
    <div
      style={{
        backgroundColor: "var(--bg-panel)",
        border: "1px solid var(--border-hairline)",
        borderRadius: "0.875rem",
        boxShadow: "var(--shadow-card)",
        padding: "0.9rem 1rem",
        display: "flex",
        flexDirection: "column",
        gap: "0.35rem",
        minWidth: 0,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.5rem" }}>
        <span className="t-12" style={{ color: "var(--text-secondary)", fontWeight: 500 }}>
          {label}
        </span>
        {hasDelta && (
          <span
            className="t-12 mono tabular"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.2rem",
              color: deltaColor,
            }}
          >
            {delta > 0 ? <TrendingUp size={11} /> : delta < 0 ? <TrendingDown size={11} /> : null}
            {delta > 0 ? "+" : ""}
            {Number.isInteger(delta) ? delta : delta.toFixed(1)}
            {deltaUnit}
          </span>
        )}
      </div>

      <div style={{ display: "flex", alignItems: "flex-end", justifyContent: "space-between", gap: "0.5rem" }}>
        <span
          className="t-28 mono tabular"
          data-testid={`stat-${label.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`}
          style={{
            fontWeight: 700,
            color: accent || "var(--text-primary)",
          }}
        >
          {display}
        </span>
        {sparkline && sparkline.length > 0 && (
          <Sparkline points={sparkline} color={accent || "#38bdf8"} />
        )}
      </div>

      {hint && (
        <span className="t-12" style={{ color: "var(--text-muted)" }}>
          {hint}
        </span>
      )}
    </div>
  );
}

export function Skeleton({
  height = "1.25rem",
  width = "100%",
  withLogo = false,
  label = "Loading…",
}: {
  height?: string;
  width?: string;
  withLogo?: boolean;
  label?: string;
}) {
  return (
    <div
      aria-hidden={!withLogo}
      style={{
        height,
        width,
        borderRadius: "0.75rem",
        backgroundColor: "var(--bg-raised)",
        opacity: 0.85,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      {withLogo && <IrisLoader size={24} label={label} inline />}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div
      data-testid="empty-state"
      style={{
        padding: "1.75rem 1rem",
        textAlign: "center",
        border: "1px dashed var(--border-subtle)",
        borderRadius: "0.5rem",
        color: "var(--text-secondary)",
      }}
    >
      <div className="t-14" style={{ fontWeight: 600, color: "var(--text-primary)" }}>
        {title}
      </div>
      <div className="t-13" style={{ marginTop: "0.3rem" }}>
        {description}
      </div>
      {action && <div style={{ marginTop: "0.85rem" }}>{action}</div>}
    </div>
  );
}

export function ErrorState({
  message,
  requestId,
  onRetry,
}: {
  message: string;
  requestId?: string | null;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      data-testid="error-state"
      style={{
        padding: "1rem",
        borderRadius: "0.5rem",
        backgroundColor: "rgba(239, 68, 68, 0.1)",
        border: "1px solid rgba(239, 68, 68, 0.4)",
        color: "var(--text-danger)",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: "1rem",
        flexWrap: "wrap",
      }}
    >
      <div>
        <div className="t-13" style={{ fontWeight: 600 }}>{message}</div>
        {requestId && (
          <div className="t-12 mono" style={{ opacity: 0.85, marginTop: "0.2rem" }}>
            request-id: {requestId}
          </div>
        )}
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="t-12"
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: "0.35rem",
            padding: "0.4rem 0.75rem",
            borderRadius: "0.375rem",
            border: "1px solid rgba(239, 68, 68, 0.55)",
            backgroundColor: "rgba(239, 68, 68, 0.16)",
            color: "#fecaca",
            cursor: "pointer",
            fontWeight: 600,
          }}
        >
          <RefreshCw size={13} />
          Retry
        </button>
      )}
    </div>
  );
}

export function CopyableMono({ value, truncate = 14 }: { value: string; truncate?: number }) {
  const [copied, setCopied] = useState(false);
  const shown = value.length > truncate ? `${value.slice(0, truncate)}…` : value;
  return (
    <button
      type="button"
      title={`Copy ${value}`}
      onClick={() => {
        void navigator.clipboard?.writeText(value);
        setCopied(true);
        setTimeout(() => setCopied(false), 1200);
      }}
      className="mono t-12"
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "0.3rem",
        background: "var(--bg-raised)",
        border: "1px solid var(--border-hairline)",
        color: "var(--text-primary)",
        borderRadius: "0.25rem",
        padding: "0.12rem 0.4rem",
        cursor: "pointer",
      }}
    >
      <span>{shown}</span>
      {copied ? <Check size={11} color="#22c55e" /> : <Copy size={11} color="#94a3b8" />}
    </button>
  );
}

export function RelativeTime({ iso }: { iso: string | null | undefined }) {
  const { timeMode } = usePreferences();
  if (!iso) return <span style={{ color: "var(--text-muted)" }}>—</span>;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return <span className="mono">{iso}</span>;
  }
  const utcStr = date.toISOString();
  if (timeMode === "utc") {
    return (
      <time dateTime={utcStr} title={utcStr} className="mono t-12 tabular">
        {utcStr.slice(0, 19).replace("T", " ")} UTC
      </time>
    );
  }
  const diffSec = Math.round((Date.now() - date.getTime()) / 1000);
  let rel = `${diffSec}s ago`;
  if (Math.abs(diffSec) >= 86400) rel = `${Math.round(diffSec / 86400)}d ago`;
  else if (Math.abs(diffSec) >= 3600) rel = `${Math.round(diffSec / 3600)}h ago`;
  else if (Math.abs(diffSec) >= 60) rel = `${Math.round(diffSec / 60)}m ago`;
  else if (diffSec < 0) rel = "just now";

  return (
    <time dateTime={utcStr} title={utcStr} className="mono t-12 tabular">
      {rel}
    </time>
  );
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = "Confirm",
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const { stop, start } = useSmoothScroll();

  useEffect(() => {
    if (open) {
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
      aria-label={title}
      data-lenis-prevent
      style={{
        position: "fixed",
        inset: 0,
        backgroundColor: "rgba(3, 7, 18, 0.78)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        zIndex: 70,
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
          maxWidth: "420px",
          width: "100%",
          maxHeight: "80vh",
          overflowY: "auto",
        }}
      >
        <h3 className="t-16" style={{ margin: 0, fontWeight: 600 }}>{title}</h3>
        <p className="t-13" style={{ color: "var(--text-secondary)", margin: "0.5rem 0 1rem" }}>
          {message}
        </p>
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
            onClick={onConfirm}
            className="t-13"
            style={{
              padding: "0.4rem 0.85rem",
              borderRadius: "0.375rem",
              border: "none",
              backgroundColor: "var(--accent)",
              color: "#070b14",
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

interface ToastItem {
  id: number;
  message: string;
  tone: "info" | "error" | "success";
  requestId?: string | null;
}

const ToastContext = createContext<{
  pushToast: (msg: string, tone?: "info" | "error" | "success", requestId?: string | null) => void;
}>({
  pushToast: () => undefined,
});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);

  const pushToast = useCallback(
    (message: string, tone: "info" | "error" | "success" = "info", requestId?: string | null) => {
      const id = Date.now() + Math.floor(Math.random() * 1000);
      setItems((prev) => [...prev.slice(-4), { id, message, tone, requestId }]);
      setTimeout(() => {
        setItems((prev) => prev.filter((item) => item.id !== id));
      }, 4500);
    },
    []
  );

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <div
        aria-live="polite"
        style={{
          position: "fixed",
          right: "1rem",
          bottom: "1rem",
          zIndex: 80,
          display: "flex",
          flexDirection: "column",
          gap: "0.5rem",
          maxWidth: "360px",
        }}
      >
        {items.map((t) => (
          <div
            key={t.id}
            style={{
              padding: "0.7rem 0.9rem",
              borderRadius: "0.5rem",
              backgroundColor: "var(--bg-raised)",
              border:
                t.tone === "error"
                  ? "1px solid rgba(239, 68, 68, 0.55)"
                  : t.tone === "success"
                    ? "1px solid rgba(34, 197, 94, 0.55)"
                    : "1px solid var(--border-subtle)",
              color: "var(--text-primary)",
              fontSize: "13px",
              boxShadow: "0 10px 25px rgba(0,0,0,0.4)",
            }}
          >
            <div>{t.message}</div>
            {t.requestId && (
              <div className="mono t-12" style={{ color: "var(--text-secondary)", marginTop: "0.2rem" }}>
                request-id: {t.requestId}
              </div>
            )}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastContext);
}
