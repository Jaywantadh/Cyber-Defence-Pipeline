"use client";

import { usePreferences } from "@/lib/preferences";
import Lenis from "lenis";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";

interface SmoothScrollContextValue {
  enabled: boolean;
  stop: () => void;
  start: () => void;
  scrollTo: (target: string | number | HTMLElement, offset?: number) => void;
}

const SmoothScrollContext = createContext<SmoothScrollContextValue>({
  enabled: false,
  stop: () => undefined,
  start: () => undefined,
  scrollTo: () => undefined,
});

export function SmoothScrollProvider({
  children,
  disabled = false,
}: {
  children: ReactNode;
  disabled?: boolean;
}) {
  const { motionPref } = usePreferences();
  const lenisRef = useRef<Lenis | null>(null);
  const [enabled, setEnabled] = useState(false);

  useEffect(() => {
    if (disabled || motionPref === "reduce" || typeof window === "undefined") {
      setEnabled(false);
      document.documentElement.dataset.lenisActive = "false";
      return;
    }

    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (mq.matches) {
      setEnabled(false);
      document.documentElement.dataset.lenisActive = "false";
      return;
    }

    const lenis = new Lenis({
      autoRaf: true,
      lerp: 0.1,
      smoothWheel: true,
    });
    lenisRef.current = lenis;
    setEnabled(true);
    document.documentElement.dataset.lenisActive = "true";

    const onHashClick = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      const anchor = target?.closest('a[href^="#"]') as HTMLAnchorElement | null;
      if (!anchor) return;
      const id = anchor.getAttribute("href");
      if (!id || id === "#") return;
      const el = document.querySelector(id) as HTMLElement | null;
      if (el) {
        e.preventDefault();
        lenis.scrollTo(el, { offset: -96 });
      }
    };
    document.addEventListener("click", onHashClick);

    const onMotionChange = () => {
      if (mq.matches) {
        lenis.destroy();
        lenisRef.current = null;
        setEnabled(false);
        document.documentElement.dataset.lenisActive = "false";
      }
    };
    mq.addEventListener("change", onMotionChange);

    return () => {
      document.removeEventListener("click", onHashClick);
      mq.removeEventListener("change", onMotionChange);
      lenis.destroy();
      lenisRef.current = null;
      setEnabled(false);
      document.documentElement.dataset.lenisActive = "false";
    };
  }, [disabled, motionPref]);

  const stop = useCallback(() => {
    lenisRef.current?.stop();
  }, []);

  const start = useCallback(() => {
    lenisRef.current?.start();
  }, []);

  const scrollTo = useCallback((target: string | number | HTMLElement, offset = -96) => {
    if (lenisRef.current) {
      lenisRef.current.scrollTo(target, { offset });
    } else if (typeof target === "number") {
      window.scrollTo({ top: Math.max(0, target + offset) });
    } else if (typeof target === "string") {
      const el = document.querySelector(target) as HTMLElement | null;
      el?.scrollIntoView();
    } else {
      target.scrollIntoView();
    }
  }, []);

  return (
    <SmoothScrollContext.Provider value={{ enabled, stop, start, scrollTo }}>
      {children}
    </SmoothScrollContext.Provider>
  );
}

export function useSmoothScroll() {
  return useContext(SmoothScrollContext);
}
