"use client";

import React, { createContext, useContext, useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { queryKeys } from "@/lib/api/hooks";
import { usePathname } from "next/navigation";

export type ConnectionStatus = "live" | "reconnecting" | "offline";

interface EventStreamContextValue {
  status: ConnectionStatus;
  lastEventAt: string | null;
}

const EventStreamContext = createContext<EventStreamContextValue>({
  status: "offline",
  lastEventAt: null,
});

function resolveStreamUrl(): string {
  const apiOrigin = process.env.NEXT_PUBLIC_API_ORIGIN?.trim();
  if (apiOrigin) {
    return `${apiOrigin.replace(/\/$/, "")}/api/stream`;
  }
  return "/api/stream";
}

export function EventStreamProvider({
  enabled = true,
  children,
}: {
  enabled?: boolean;
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const qc = useQueryClient();
  const [status, setStatus] = useState<ConnectionStatus>("offline");
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);

  const pendingKeysRef = useRef<Set<string>>(new Set());
  const flushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const isAuthBypassRoute =
    pathname === "/login" || pathname === "/403" || pathname?.startsWith("/dev/");

  useEffect(() => {
    if (!enabled || isAuthBypassRoute) {
      setStatus("offline");
      return;
    }

    let es: EventSource | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;
    let closed = false;

    const scheduleFlush = () => {
      if (flushTimerRef.current !== null) return;
      // Batch invalidations to at most 2 per second (500 ms window)
      flushTimerRef.current = setTimeout(() => {
        flushTimerRef.current = null;
        const keys = Array.from(pendingKeysRef.current);
        pendingKeysRef.current.clear();
        if (keys.includes("*")) {
          void qc.invalidateQueries();
          return;
        }
        for (const k of keys) {
          if (k === "overview") void qc.invalidateQueries({ queryKey: queryKeys.overview });
          else if (k === "decisions") void qc.invalidateQueries({ queryKey: ["decisions"] });
          else if (k === "queue") void qc.invalidateQueries({ queryKey: queryKeys.queue });
          else if (k === "autonomy") void qc.invalidateQueries({ queryKey: queryKeys.autonomy });
          else if (k === "auditHead") void qc.invalidateQueries({ queryKey: queryKeys.auditHead });
          else if (k === "outcomes") void qc.invalidateQueries({ queryKey: queryKeys.outcomes });
          else if (k === "simulator") void qc.invalidateQueries({ queryKey: queryKeys.simulator });
          else if (k === "analytics") void qc.invalidateQueries({ queryKey: ["analytics"] });
        }
      }, 500);
    };

    const queueInvalidation = (keys: string[]) => {
      for (const k of keys) pendingKeysRef.current.add(k);
      scheduleFlush();
    };

    const connect = () => {
      if (closed) return;
      const url = resolveStreamUrl();
      es = new EventSource(url, { withCredentials: true });

      es.onopen = () => {
        attempt = 0;
        setStatus("live");
      };

      const onTypedEvent = (eventType: string) => () => {
        setLastEventAt(new Date().toISOString());
        if (eventType === "resync") {
          queueInvalidation(["*"]);
        } else if (eventType === "decision.created" || eventType === "decision.decided") {
          queueInvalidation(["overview", "decisions", "queue", "auditHead", "analytics"]);
        } else if (eventType === "execution" || eventType === "undo") {
          queueInvalidation(["overview", "decisions", "outcomes", "auditHead", "analytics"]);
        } else if (eventType === "autonomy.changed" || eventType === "policy.changed") {
          queueInvalidation(["overview", "autonomy", "analytics"]);
        } else if (eventType === "chain.status") {
          queueInvalidation(["overview", "auditHead", "analytics"]);
        } else if (eventType === "simulator.status") {
          queueInvalidation(["simulator", "overview", "analytics"]);
        } else {
          queueInvalidation(["overview", "analytics"]);
        }
      };

      const knownTypes = [
        "decision.created",
        "decision.decided",
        "execution",
        "undo",
        "incident.updated",
        "policy.changed",
        "autonomy.changed",
        "chain.status",
        "simulator.status",
        "llm.job",
        "evaluation.status",
        "resync",
      ];
      for (const t of knownTypes) {
        es.addEventListener(t, onTypedEvent(t));
      }

      es.onerror = () => {
        es?.close();
        es = null;
        if (closed) return;
        attempt += 1;
        setStatus(attempt >= 3 ? "offline" : "reconnecting");
        const delayMs = Math.min(10000, 500 * Math.pow(2, attempt - 1));
        reconnectTimer = setTimeout(connect, delayMs);
      };
    };

    connect();

    return () => {
      closed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (flushTimerRef.current) clearTimeout(flushTimerRef.current);
      es?.close();
    };
  }, [enabled, isAuthBypassRoute, qc]);

  return (
    <EventStreamContext.Provider value={{ status, lastEventAt }}>
      {children}
    </EventStreamContext.Provider>
  );
}

export function useEventStream(): EventStreamContextValue {
  return useContext(EventStreamContext);
}
