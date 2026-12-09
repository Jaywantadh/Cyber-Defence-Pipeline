"use client";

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
        padding: "0.14rem 0.5rem",
        borderRadius: "9999px",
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
  return <BadgeShell bg={cfg.bg} border={cfg.border} color={cfg.text} icon={icon} label={norm} />;
}

export function TierBadge({ tier }: { tier: string | null | undefined }) {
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
  return <BadgeShell bg={cfg.bg} border={cfg.border} color={cfg.text} icon={icon} label={norm} />;
}

export function SourceBadge({ source }: { source: string | null | undefined }) {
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
  return <BadgeShell bg={cfg.bg} border={cfg.border} color={cfg.text} icon={icon} label={norm} />;
}

export function DecisionBadge({ decision }: { decision: string | null | undefined }) {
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
  return <BadgeShell bg={cfg.bg} border={cfg.border} color={cfg.text} icon={icon} label={norm} />;
}

export function RoleBadge({ role }: { role: string | null | undefined }) {
  const norm = (role || "VIEWER").toUpperCase();
  const style =
    norm === "ADMIN"
      ? { bg: "rgba(239, 68, 68, 0.14)", border: "rgba(239, 68, 68, 0.45)", text: "#fca5a5" }
      : norm === "ANALYST"
        ? { bg: "rgba(56, 189, 248, 0.14)", border: "rgba(56, 189, 248, 0.45)", text: "#7dd3fc" }
        : { bg: "rgba(100, 116, 139, 0.16)", border: "rgba(100, 116, 139, 0.4)", text: "#cbd5e1" };
  return (
    <BadgeShell
      bg={style.bg}
      border={style.border}
      color={style.text}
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
        color: "#e2e8f0",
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
