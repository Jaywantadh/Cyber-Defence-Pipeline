"use client";

import { usePreferences } from "@/lib/preferences";
import { tokens } from "@/styles/tokens";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Eye,
  HelpCircle,
  KeyRound,
  Network,
  ShieldAlert,
  ShieldCheck,
  User,
  UserCheck,
  XCircle,
  Zap,
} from "lucide-react";
import type { ReactNode } from "react";

const LIGHT_TEXT: Record<string, string> = {
  HIGH: "#991b1b",
  MEDIUM: "#92400e",
  LOW: "#075985",
  NONE: "#166534",
  OBSERVE: "#334155",
  ASSIST: "#075985",
  ACT: "#365314",
  NETWORK: "#3730a3",
  HOST: "#6b21a8",
  IAM: "#115e59",
  PENDING: "#92400e",
  APPROVED: "#166534",
  REJECTED: "#991b1b",
  OVERRIDDEN: "#6b21a8",
  NOT_REQUIRED: "#334155",
  ADMIN: "#991b1b",
  ANALYST: "#075985",
  VIEWER: "#334155",
};

function BadgeShell({
  bg,
  border,
  color,
  icon,
  label,
}: {
  bg: string;
  border: string;
  color: string;
  icon: ReactNode;
  label: string;
}) {
  return (
    <span
      className="t-12"
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "0.3rem",
        padding: "0.14rem 0.55rem",
        borderRadius: "0.375rem",
        backgroundColor: bg,
        border: `1px solid ${border}`,
        color,
        fontWeight: 600,
        whiteSpace: "nowrap",
      }}
    >
      {icon}
      <span>{label}</span>
    </span>
  );
}

export function RiskBadge({ level }: { level: string | null | undefined }) {
  const { theme } = usePreferences();
  const norm = (level || "NONE").toUpperCase() as keyof typeof tokens.colors.risk;
  const cfg = tokens.colors.risk[norm] ?? tokens.colors.risk.NONE;
  const icon =
    norm === "HIGH" ? (
      <ShieldAlert size={12} aria-hidden="true" />
    ) : norm === "MEDIUM" ? (
      <AlertTriangle size={12} aria-hidden="true" />
    ) : norm === "LOW" ? (
      <HelpCircle size={12} aria-hidden="true" />
    ) : (
      <ShieldCheck size={12} aria-hidden="true" />
    );
  const text = theme === "light" ? (LIGHT_TEXT[norm] ?? cfg.text) : cfg.text;
  return <BadgeShell bg={cfg.bg} border={cfg.border} color={text} icon={icon} label={norm} />;
}

export function TierBadge({ tier }: { tier: string | null | undefined }) {
  const { theme } = usePreferences();
  const norm = (tier || "OBSERVE").toUpperCase() as keyof typeof tokens.colors.tier;
  const cfg = tokens.colors.tier[norm] ?? tokens.colors.tier.OBSERVE;
  const icon =
    norm === "ACT" ? (
      <Zap size={12} aria-hidden="true" />
    ) : norm === "ASSIST" ? (
      <User size={12} aria-hidden="true" />
    ) : (
      <Eye size={12} aria-hidden="true" />
    );
  const text = theme === "light" ? (LIGHT_TEXT[norm] ?? cfg.text) : cfg.text;
  const bg = theme === "light" && norm === "ASSIST" ? "rgba(2, 132, 199, 0.08)" : cfg.bg;
  const border = theme === "light" && norm === "ASSIST" ? "rgba(2, 132, 199, 0.35)" : cfg.border;
  return <BadgeShell bg={bg} border={border} color={text} icon={icon} label={norm} />;
}

export function SourceBadge({ source }: { source: string | null | undefined }) {
  const { theme } = usePreferences();
  const norm = (source || "NETWORK").toUpperCase() as keyof typeof tokens.colors.source;
  const cfg = tokens.colors.source[norm] ?? tokens.colors.source.NETWORK;
  const icon =
    norm === "HOST" ? (
      <Cpu size={12} aria-hidden="true" />
    ) : norm === "IAM" ? (
      <KeyRound size={12} aria-hidden="true" />
    ) : (
      <Network size={12} aria-hidden="true" />
    );
  const text = theme === "light" ? (LIGHT_TEXT[norm] ?? cfg.text) : cfg.text;
  return <BadgeShell bg={cfg.bg} border={cfg.border} color={text} icon={icon} label={norm} />;
}

export function DecisionBadge({ decision }: { decision: string | null | undefined }) {
  const { theme } = usePreferences();
  const norm = (decision || "PENDING").toUpperCase() as keyof typeof tokens.colors.decision;
  const cfg = tokens.colors.decision[norm] ?? tokens.colors.decision.PENDING;
  const icon =
    norm === "APPROVED" ? (
      <CheckCircle2 size={12} aria-hidden="true" />
    ) : norm === "REJECTED" ? (
      <XCircle size={12} aria-hidden="true" />
    ) : norm === "OVERRIDDEN" ? (
      <UserCheck size={12} aria-hidden="true" />
    ) : (
      <Clock size={12} aria-hidden="true" />
    );
  const text = theme === "light" ? (LIGHT_TEXT[norm] ?? cfg.text) : cfg.text;
  return <BadgeShell bg={cfg.bg} border={cfg.border} color={text} icon={icon} label={norm} />;
}

export function RoleBadge({ role }: { role: string | null | undefined }) {
  const { theme } = usePreferences();
  const norm = (role || "VIEWER").toUpperCase();
  const style =
    norm === "ADMIN"
      ? { bg: "rgba(239, 68, 68, 0.14)", border: "rgba(239, 68, 68, 0.45)", text: "#fca5a5" }
      : norm === "ANALYST"
        ? { bg: "rgba(56, 189, 248, 0.14)", border: "rgba(56, 189, 248, 0.45)", text: "#7dd3fc" }
        : { bg: "rgba(100, 116, 139, 0.16)", border: "rgba(100, 116, 139, 0.4)", text: "#cbd5e1" };
  const text = theme === "light" ? (LIGHT_TEXT[norm] ?? style.text) : style.text;
  return (
    <BadgeShell
      bg={style.bg}
      border={style.border}
      color={text}
      icon={<UserCheck size={12} aria-hidden="true" />}
      label={norm}
    />
  );
}

export function StatusDot({
  status,
  label,
}: {
  status: "live" | "reconnecting" | "offline";
  label: string;
}) {
  const color = tokens.colors.status[status];
  return (
    <span
      className="t-12"
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "0.4rem",
        fontWeight: 600,
        color: "var(--text-primary)",
      }}
    >
      <span
        className={status === "live" ? "iris-pulse" : undefined}
        style={{
          width: "8px",
          height: "8px",
          borderRadius: "9999px",
          backgroundColor: color,
          boxShadow: status === "live" ? `0 0 8px ${color}` : undefined,
        }}
      />
      <span>{label}</span>
    </span>
  );
}
