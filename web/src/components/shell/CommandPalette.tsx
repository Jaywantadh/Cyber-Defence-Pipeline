"use client";

import { useSmoothScroll } from "@/components/scroll/SmoothScrollProvider";
import { useToast } from "@/components/ui/LayoutPrimitives";
import { useSimulatorStatus, useToggleSimulator, useVerifyAudit } from "@/lib/api/hooks";
import { Command } from "cmdk";
import { Play, Search, ShieldCheck, Square } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

const NAV_COMMANDS = [
  { label: "Go to Command Center", href: "/" },
  { label: "Go to Triage Queue", href: "/queue" },
  { label: "Go to Incidents", href: "/incidents" },
  { label: "Go to Decisions", href: "/decisions" },
  { label: "Go to Simulator", href: "/simulator" },
  { label: "Go to Assets", href: "/assets" },
  { label: "Go to Autonomy & Policy", href: "/autonomy" },
  { label: "Go to Audit Integrity", href: "/audit" },
  { label: "Go to Evaluation", href: "/evaluation" },
  { label: "Go to Settings", href: "/settings" },
  { label: "Go to Users", href: "/users" },
];

export function CommandPalette({
  open,
  onOpenChange,
  onToggleDensity,
}: {
  open: boolean;
  onOpenChange: (next: boolean) => void;
  onToggleDensity?: () => void;
}) {
  const router = useRouter();
  const { stop, start } = useSmoothScroll();
  const { pushToast } = useToast();
  const sim = useSimulatorStatus();
  const toggleSim = useToggleSimulator();
  const verify = useVerifyAudit();
  const [search, setSearch] = useState("");

  useEffect(() => {
    if (open) {
      stop();
      return () => start();
    }
    return undefined;
  }, [open, stop, start]);

  if (!open) return null;

  const isRunning = sim.data?.state === "RUNNING";

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      data-lenis-prevent
      onClick={() => onOpenChange(false)}
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 85,
        backgroundColor: "rgba(3, 7, 18, 0.72)",
        display: "flex",
        alignItems: "flex-start",
        justifyContent: "center",
        paddingTop: "14vh",
        paddingInline: "1rem",
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "100%",
          maxWidth: "540px",
          backgroundColor: "var(--bg-panel)",
          border: "1px solid var(--border-subtle)",
          borderRadius: "0.625rem",
          overflow: "hidden",
          boxShadow: "0 20px 50px rgba(0,0,0,0.6)",
        }}
      >
        <Command label="IRIS Command Palette">
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "0.5rem",
              padding: "0.75rem 0.9rem",
              borderBottom: "1px solid var(--border-hairline)",
            }}
          >
            <Search size={15} color="#94a3b8" />
            <Command.Input
              value={search}
              onValueChange={setSearch}
              placeholder="Type a command or jump to route..."
              autoFocus
              style={{
                width: "100%",
                background: "transparent",
                border: "none",
                outline: "none",
                color: "var(--text-primary)",
                fontSize: "14px",
              }}
            />
          </div>
          <Command.List
            data-lenis-prevent
            style={{ maxHeight: "340px", overflowY: "auto", padding: "0.5rem" }}
          >
            <Command.Empty className="t-13" style={{ padding: "1rem", color: "var(--text-muted)", textAlign: "center" }}>
              No matching command.
            </Command.Empty>
            <Command.Group heading="Actions" style={{ fontSize: "12px", color: "var(--text-muted)" }}>
              <Command.Item
                onSelect={() => {
                  onOpenChange(false);
                  router.push("/queue");
                }}
                style={{ padding: "0.5rem 0.65rem", borderRadius: "0.375rem", cursor: "pointer", color: "var(--text-primary)", fontSize: "13px" }}
              >
                Open Triage Queue
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  onOpenChange(false);
                  toggleSim.mutate(isRunning ? "stop" : "start", {
                    onSuccess: () => pushToast(isRunning ? "Simulator stopped" : "Simulator started", "success"),
                    onError: (e) => pushToast(e.message, "error"),
                  });
                }}
                style={{ padding: "0.5rem 0.65rem", borderRadius: "0.375rem", cursor: "pointer", color: "var(--text-primary)", fontSize: "13px", display: "flex", alignItems: "center", gap: "0.45rem" }}
              >
                {isRunning ? <Square size={13} /> : <Play size={13} />}
                {isRunning ? "Stop Simulator" : "Start Simulator"}
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  onOpenChange(false);
                  verify.mutate(undefined, {
                    onSuccess: (r) => pushToast(`Chain ${r.ok ? "OK" : "FAILED"} (${r.events} events)`, r.ok ? "success" : "error"),
                    onError: (e) => pushToast(e.message, "error"),
                  });
                }}
                style={{ padding: "0.5rem 0.65rem", borderRadius: "0.375rem", cursor: "pointer", color: "var(--text-primary)", fontSize: "13px", display: "flex", alignItems: "center", gap: "0.45rem" }}
              >
                <ShieldCheck size={13} />
                Verify Audit Chain
              </Command.Item>
              {onToggleDensity && (
                <Command.Item
                  onSelect={() => {
                    onOpenChange(false);
                    onToggleDensity();
                  }}
                  style={{ padding: "0.5rem 0.65rem", borderRadius: "0.375rem", cursor: "pointer", color: "var(--text-primary)", fontSize: "13px" }}
                >
                  Toggle Density (Compact / Comfortable)
                </Command.Item>
              )}
            </Command.Group>
            <Command.Group heading="Navigation" style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "0.4rem" }}>
              {NAV_COMMANDS.map((cmd) => (
                <Command.Item
                  key={cmd.href}
                  onSelect={() => {
                    onOpenChange(false);
                    router.push(cmd.href);
                  }}
                  style={{ padding: "0.48rem 0.65rem", borderRadius: "0.375rem", cursor: "pointer", color: "var(--text-primary)", fontSize: "13px" }}
                >
                  {cmd.label}
                </Command.Item>
              ))}
            </Command.Group>
          </Command.List>
        </Command>
      </div>
    </div>
  );
}
