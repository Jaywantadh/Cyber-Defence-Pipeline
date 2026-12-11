"use client";

import type { IrisState } from "@/brand";
import { PostLoginIntro } from "@/components/brand/IrisLoader";
import { IrisMark, IrisWordmark } from "@/components/brand/IrisMark";
import { useSmoothScroll } from "@/components/scroll/SmoothScrollProvider";
import { CommandPalette } from "@/components/shell/CommandPalette";
import { RoleBadge, StatusDot } from "@/components/ui/Badges";
import {
  useAuditHead,
  useAutonomy,
  useLogout,
  useMe,
  useOverview,
} from "@/lib/api/hooks";
import { useEventStream } from "@/lib/sse/EventStreamProvider";
import { usePreferences } from "@/lib/preferences";
import {
  Activity,
  BarChart3,
  CheckSquare,
  Database,
  FileSearch,
  FlaskConical,
  HelpCircle,
  Keyboard,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  Settings,
  ShieldAlert,
  Sliders,
  Sun,
  Users,
  X,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";

interface NavItem {
  href: string;
  label: string;
  icon: ReactNode;
  adminOnly?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { href: "/", label: "Command Center", icon: <LayoutDashboard size={16} /> },
  { href: "/queue", label: "Triage Queue", icon: <CheckSquare size={16} /> },
  { href: "/incidents", label: "Incidents", icon: <ShieldAlert size={16} /> },
  { href: "/decisions", label: "Decisions", icon: <FileSearch size={16} /> },
  { href: "/simulator", label: "Simulator", icon: <Play size={16} /> },
  { href: "/assets", label: "Assets", icon: <Database size={16} /> },
  { href: "/autonomy", label: "Autonomy & Policy", icon: <Sliders size={16} /> },
  { href: "/audit", label: "Audit Integrity", icon: <Activity size={16} /> },
  { href: "/evaluation", label: "Evaluation", icon: <BarChart3 size={16} /> },
  { href: "/settings", label: "Settings", icon: <Settings size={16} /> },
  { href: "/users", label: "Users", icon: <Users size={16} />, adminOnly: true },
];

function resolvePageTitle(pathname: string): string {
  if (pathname === "/") return "Command Center | IRIS";
  if (pathname.startsWith("/queue")) return "Triage Queue | IRIS";
  if (pathname.startsWith("/incidents/")) return "Incident Detail | IRIS";
  if (pathname.startsWith("/incidents")) return "Incidents | IRIS";
  if (pathname.startsWith("/decisions/")) return "Decision Detail | IRIS";
  if (pathname.startsWith("/decisions")) return "Decisions | IRIS";
  if (pathname.startsWith("/simulator")) return "Simulator | IRIS";
  if (pathname.startsWith("/assets")) return "Assets | IRIS";
  if (pathname.startsWith("/autonomy")) return "Autonomy & Policy | IRIS";
  if (pathname.startsWith("/policy")) return "Autonomy & Policy | IRIS";
  if (pathname.startsWith("/audit")) return "Audit Integrity | IRIS";
  if (pathname.startsWith("/evaluation")) return "Evaluation | IRIS";
  if (pathname.startsWith("/users")) return "Users | IRIS";
  if (pathname.startsWith("/settings")) return "Settings | IRIS";
  if (pathname.startsWith("/403")) return "Access Denied | IRIS";
  return "IRIS";
}

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const me = useMe();
  const logout = useLogout();
  const overview = useOverview();
  const autonomy = useAutonomy();
  const auditHead = useAuditHead();
  const { status: sseStatus, lastEventAt } = useEventStream();
  const { stop, start } = useSmoothScroll();
  const { theme, toggleTheme, density, setDensity } = usePreferences();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const compact = density === "compact";

  useEffect(() => {
    const t = resolvePageTitle(pathname);
    document.title = t;
    const id = window.setTimeout(() => {
      if (document.title !== t) document.title = t;
    }, 50);
    return () => window.clearTimeout(id);
  }, [pathname]);

  useEffect(() => {
    try {
      const saved = localStorage.getItem("iris_sidebar_collapsed");
      if (saved === "1") setCollapsed(true);
    } catch {
      // ignore
    }
  }, []);

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("iris_sidebar_collapsed", next ? "1" : "0");
      } catch {
        // ignore
      }
      return next;
    });
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      const isInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
      } else if (!isInput && e.key === "?") {
        e.preventDefault();
        setHelpOpen((v) => !v);
      } else if (e.key === "Escape") {
        setCmdOpen(false);
        setHelpOpen(false);
        setMobileOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (helpOpen) {
      stop();
      return () => start();
    }
    return undefined;
  }, [helpOpen, stop, start]);

  const role = me.data?.role || "VIEWER";
  const visibleNav = NAV_ITEMS.filter((item) => !item.adminOnly || role === "ADMIN");

  const breakerTripped = Boolean(autonomy.data?.circuit_breaker_open);
  const autonomyEnabled = Boolean(autonomy.data?.allow_autonomous_act);
  const irisState: IrisState =
    sseStatus === "offline"
      ? "OFFLINE"
      : breakerTripped
        ? "BREAKER_TRIPPED"
        : autonomyEnabled
          ? "ON"
          : "OFF";

  const autonomyLabel = breakerTripped
    ? "BREAKER TRIPPED"
    : autonomyEnabled
      ? "AUTONOMY ON"
      : "AUTONOMY OFF";
  const autonomyColor = breakerTripped
    ? "var(--text-danger)"
    : autonomyEnabled
      ? "var(--text-lime)"
      : "var(--text-secondary)";

  const chainOk = Boolean((overview.data?.chain_status as { ok?: boolean } | undefined)?.ok ?? true);
  const pendingCount = overview.data?.pending_count ?? 0;

  return (
    <div
      data-density={compact ? "compact" : "comfortable"}
      style={{
        minHeight: "100vh",
        display: "flex",
        backgroundColor: "transparent",
        position: "relative",
        zIndex: 1,
      }}
    >
      {/* Desktop Sidebar */}
      <PostLoginIntro />
      <aside
        aria-label="Primary navigation"
        className="hidden md:flex no-print"
        style={{
          width: collapsed ? "68px" : "228px",
          flexShrink: 0,
          backgroundColor: "var(--bg-panel)",
          borderRight: "1px solid var(--border-hairline)",
          flexDirection: "column",
          padding: "0.9rem 0.65rem",
          gap: "0.9rem",
          transition: "width 180ms ease",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", justifyContent: collapsed ? "center" : "space-between", paddingInline: "0.25rem" }}>
          <Link href="/" style={{ textDecoration: "none", color: "inherit" }}>
            {collapsed ? (
              <IrisMark size={26} state={irisState} />
            ) : (
              <IrisWordmark size={24} state={irisState} />
            )}
          </Link>
          {!collapsed && (
            <button
              type="button"
              onClick={toggleCollapsed}
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              style={{ background: "transparent", border: "none", color: "var(--text-secondary)", cursor: "pointer", padding: "0.2rem" }}
            >
              <PanelLeftClose size={16} />
            </button>
          )}
        </div>

        {collapsed && (
          <button
            type="button"
            onClick={toggleCollapsed}
            aria-label="Expand sidebar"
            title="Expand sidebar"
            style={{ background: "transparent", border: "none", color: "var(--text-secondary)", cursor: "pointer", alignSelf: "center" }}
          >
            <PanelLeftOpen size={16} />
          </button>
        )}

        <nav style={{ display: "flex", flexDirection: "column", gap: "0.22rem" }}>
          {visibleNav.map((item) => {
            const active =
              item.href === "/"
                ? pathname === "/"
                : pathname === item.href || pathname.startsWith(`${item.href}/`);
            return (
              <Link
                key={item.href}
                href={item.href}
                title={item.label}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: collapsed ? "center" : "flex-start",
                  gap: "0.6rem",
                  padding: "0.52rem 0.65rem",
                  borderRadius: "0.65rem",
                  textDecoration: "none",
                  fontSize: "13px",
                  fontWeight: active ? 600 : 500,
                  color: active ? "var(--text-primary)" : "var(--text-secondary)",
                  backgroundColor: active ? "var(--bg-raised)" : "transparent",
                  border: active ? "1px solid var(--border-subtle)" : "1px solid transparent",
                }}
              >
                {item.icon}
                {!collapsed && <span>{item.label}</span>}
              </Link>
            );
          })}
        </nav>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
          className="md:hidden"
          onClick={() => setMobileOpen(false)}
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 75,
            backgroundColor: "rgba(3, 7, 18, 0.75)",
          }}
        >
          <aside
            data-lenis-prevent
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "240px",
              height: "100%",
              backgroundColor: "var(--bg-panel)",
              borderRight: "1px solid var(--border-subtle)",
              padding: "1rem 0.75rem",
              display: "flex",
              flexDirection: "column",
              gap: "0.75rem",
              overflowY: "auto",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <IrisWordmark size={22} state={irisState} />
              <button
                type="button"
                aria-label="Close navigation"
                onClick={() => setMobileOpen(false)}
                style={{ background: "transparent", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}
              >
                <X size={18} />
              </button>
            </div>
            <nav style={{ display: "flex", flexDirection: "column", gap: "0.25rem" }}>
              {visibleNav.map((item) => (
                <Link
                  key={item.href}
                  href={item.href}
                  onClick={() => setMobileOpen(false)}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "0.6rem",
                    padding: "0.55rem 0.65rem",
                    borderRadius: "0.375rem",
                    textDecoration: "none",
                    fontSize: "13px",
                    color: pathname === item.href ? "#f1f5f9" : "#94a3b8",
                    backgroundColor: pathname === item.href ? "var(--bg-raised)" : "transparent",
                  }}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </Link>
              ))}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column" }}>
        {/* Permanent non-dismissible simulation banner */}
        <div
          data-testid="simulation-banner"
          className="t-12 no-print"
          style={{
            backgroundColor: "var(--banner-bg)",
            borderBottom: "1px solid var(--banner-border)",
            color: "var(--banner-text)",
            padding: "0.32rem 1rem",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            gap: "0.45rem",
            fontWeight: 600,
            textAlign: "center",
          }}
        >
          <FlaskConical size={13} aria-hidden="true" />
          <span>SIMULATION MODE: no real infrastructure is touched</span>
        </div>

        {/* Sticky Top Bar */}
        <header
          className="no-print"
          style={{
            position: "sticky",
            top: 0,
            zIndex: 40,
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "0.75rem",
            padding: "0.55rem 1.15rem",
            borderBottom: "1px solid var(--border-hairline)",
            backgroundColor: "var(--bg-overlay)",
            backdropFilter: "blur(20px) saturate(180%)",
            WebkitBackdropFilter: "blur(20px) saturate(180%)",
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "0.65rem", flexWrap: "wrap" }}>
            <button
              type="button"
              className="md:hidden iris-pill"
              aria-label="Open menu"
              onClick={() => setMobileOpen(true)}
              style={{
                padding: "0.35rem",
              }}
            >
              <Menu size={16} />
            </button>

            <span title={`IRIS state: ${irisState}`} style={{ display: "inline-flex", alignItems: "center" }}>
              <IrisMark size={20} state={irisState} />
            </span>

            <span
              data-testid="autonomy-chip"
              className="t-12 mono"
              style={{
                padding: "0.14rem 0.55rem",
                borderRadius: "0.375rem",
                border: `1px solid ${autonomyColor}`,
                color: autonomyColor,
                fontWeight: 600,
              }}
            >
              {autonomyLabel}
            </span>

            <span
              data-testid="chain-chip"
              className="t-12 mono tabular"
              title={lastEventAt ? `Last SSE: ${lastEventAt}` : "Audit chain status"}
              style={{
                padding: "0.14rem 0.55rem",
                borderRadius: "0.375rem",
                border: `1px solid ${chainOk ? "var(--chip-verified-border)" : "rgba(239,68,68,0.55)"}`,
                color: chainOk ? "var(--chip-verified-text)" : "#dc2626",
              }}
            >
              {chainOk ? `verified (${auditHead.data?.events ?? 0})` : "FAILED"}
            </span>

            <Link
              href="/queue"
              className="t-12 mono tabular"
              style={{
                padding: "0.14rem 0.6rem",
                borderRadius: "0.375rem",
                backgroundColor: "var(--chip-pending-bg)",
                border: "1px solid var(--chip-pending-border)",
                color: "var(--chip-pending-text)",
                textDecoration: "none",
                fontWeight: 600,
              }}
            >
              Pending: {pendingCount}
            </Link>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
            <span data-testid="sse-chip" className="hidden sm:inline-flex">
              <StatusDot
                status={sseStatus}
                label={sseStatus === "live" ? "live" : sseStatus === "reconnecting" ? "reconnecting" : "offline"}
              />
            </span>

            <button
              type="button"
              data-testid="theme-toggle"
              onClick={toggleTheme}
              className="iris-pill iris-pill-ghost"
              aria-label={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
              title={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
              style={{ padding: "0.28rem 0.65rem", fontSize: "12px" }}
            >
              {theme === "light" ? <Moon size={13} /> : <Sun size={13} />}
              <span className="hidden sm:inline">{theme === "light" ? "Dark" : "Light"}</span>
            </button>

            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="iris-pill mono"
              title="Open command palette (Ctrl+K / Cmd+K)"
              style={{ padding: "0.28rem 0.65rem", fontSize: "12px" }}
            >
              <Keyboard size={13} />
              <span>⌘K</span>
            </button>

            <button
              type="button"
              aria-label="Keyboard shortcuts"
              onClick={() => setHelpOpen(true)}
              className="iris-pill iris-pill-ghost"
              style={{ width: "28px", height: "28px", padding: 0 }}
            >
              <HelpCircle size={14} />
            </button>

            {me.data && (
              <>
                <span className="t-12 mono hidden sm:inline" style={{ color: "var(--text-primary)" }}>
                  {me.data.username}
                </span>
                <RoleBadge role={me.data.role} />
              </>
            )}

            <button
              type="button"
              onClick={() => logout.mutate()}
              className="iris-pill"
              style={{ padding: "0.28rem 0.7rem", fontSize: "12px" }}
            >
              <LogOut size={13} />
              <span className="hidden sm:inline">Logout</span>
            </button>
          </div>
        </header>

        {sseStatus === "offline" && (
          <div
            data-testid="offline-banner"
            role="alert"
            className="t-13"
            style={{
              backgroundColor: "rgba(239, 68, 68, 0.14)",
              borderBottom: "1px solid rgba(239, 68, 68, 0.4)",
              color: "var(--text-danger)",
              padding: "0.5rem 1.2rem",
              fontWeight: 600,
            }}
          >
            API connection offline — live updates paused. Reconnecting automatically…
          </div>
        )}

        <main
          style={{
            flex: 1,
            padding: compact ? "0.85rem" : "1.2rem",
            maxWidth: "1520px",
            width: "100%",
            margin: "0 auto",
          }}
        >
          {children}
        </main>
      </div>

      <CommandPalette
        open={cmdOpen}
        onOpenChange={setCmdOpen}
        onToggleDensity={() => setDensity(compact ? "comfortable" : "compact")}
      />

      {helpOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Keyboard shortcuts"
          data-lenis-prevent
          onClick={() => setHelpOpen(false)}
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 85,
            backgroundColor: "rgba(3,7,18,0.75)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: "1rem",
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              backgroundColor: "var(--bg-panel)",
              border: "1px solid var(--border-subtle)",
              borderRadius: "0.5rem",
              padding: "1.1rem 1.25rem",
              maxWidth: "380px",
              width: "100%",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.75rem" }}>
              <h3 className="t-16" style={{ margin: 0, fontWeight: 600 }}>Keyboard Shortcuts</h3>
              <button
                type="button"
                aria-label="Close shortcuts"
                onClick={() => setHelpOpen(false)}
                style={{ background: "transparent", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}
              >
                <X size={16} />
              </button>
            </div>
            <div className="t-13" style={{ display: "grid", gap: "0.5rem" }}>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span style={{ color: "var(--text-secondary)" }}>Command Palette</span>
                <kbd className="mono t-12">Ctrl / ⌘ + K</kbd>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span style={{ color: "var(--text-secondary)" }}>Shortcuts Help</span>
                <kbd className="mono t-12">?</kbd>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span style={{ color: "var(--text-secondary)" }}>Queue: Move Row</span>
                <kbd className="mono t-12">J / K</kbd>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span style={{ color: "var(--text-secondary)" }}>Queue: Open Detail</span>
                <kbd className="mono t-12">Enter</kbd>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span style={{ color: "var(--text-secondary)" }}>Queue: Approve / Reject / Override</span>
                <kbd className="mono t-12">A / R / O</kbd>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span style={{ color: "var(--text-secondary)" }}>Queue: Select / Range</span>
                <kbd className="mono t-12">X / Shift+X</kbd>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span style={{ color: "var(--text-secondary)" }}>Table Row Navigation</span>
                <kbd className="mono t-12">↑ / ↓ / Enter</kbd>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span style={{ color: "var(--text-secondary)" }}>Close Dialog</span>
                <kbd className="mono t-12">Esc</kbd>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
