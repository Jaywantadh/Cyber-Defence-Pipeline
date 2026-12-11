"use client";

import { BRAND } from "@/brand";
import { IrisMark } from "@/components/brand/IrisMark";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { useEffect, useState } from "react";

/** Custom aperture loader shown while telemetry, charts, or assets are loading. */
export function IrisLoader({
  size = 28,
  label = "Loading…",
  inline = false,
}: {
  size?: number;
  label?: string;
  inline?: boolean;
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      style={{
        display: inline ? "inline-flex" : "flex",
        alignItems: "center",
        justifyContent: "center",
        gap: "0.55rem",
        padding: inline ? "0.2rem 0" : "0.75rem 0",
        color: "var(--text-secondary)",
      }}
    >
      <IrisMark size={size} state="ON" animate />
      {label && (
        <span className="t-12" style={{ fontWeight: 500, color: "var(--text-secondary)" }}>
          {label}
        </span>
      )}
    </div>
  );
}

/** Introductory IRIS logo reveal shown immediately after sign-in. */
export function PostLoginIntro() {
  const [visible, setVisible] = useState(false);
  const reduce = useReducedMotion();

  useEffect(() => {
    try {
      if (sessionStorage.getItem("iris_post_login_intro") === "1") {
        sessionStorage.removeItem("iris_post_login_intro");
        setVisible(true);
      }
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    if (!visible) return undefined;
    const timer = window.setTimeout(() => setVisible(false), reduce ? 550 : 1100);
    return () => window.clearTimeout(timer);
  }, [visible, reduce]);

  return (
    <AnimatePresence>
      {visible && (
        <motion.div
          data-testid="post-login-intro"
          role="status"
          aria-label="Welcome to IRIS"
          onClick={() => setVisible(false)}
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: reduce ? 0.12 : 0.28, ease: "easeOut" }}
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 110,
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            gap: "0.9rem",
            backgroundColor: "var(--bg-overlay)",
            backdropFilter: "blur(26px) saturate(180%)",
            WebkitBackdropFilter: "blur(26px) saturate(180%)",
            cursor: "pointer",
          }}
        >
          <motion.div
            initial={reduce ? { opacity: 1 } : { scale: 0.78, opacity: 0, rotate: -18 }}
            animate={reduce ? { opacity: 1 } : { scale: 1, opacity: 1, rotate: 0 }}
            transition={{ type: "spring", bounce: 0, duration: 0.55 }}
          >
            <IrisMark size={78} state="ON" animate />
          </motion.div>
          <motion.div
            initial={reduce ? { opacity: 1 } : { y: 8, opacity: 0 }}
            animate={reduce ? { opacity: 1 } : { y: 0, opacity: 1 }}
            transition={{ duration: 0.35, delay: reduce ? 0 : 0.12 }}
            style={{ textAlign: "center" }}
          >
            <div
              className="t-28"
              style={{
                fontWeight: 700,
                letterSpacing: "-0.03em",
                color: "var(--text-primary)",
              }}
            >
              {BRAND.name}
            </div>
            <div className="t-13" style={{ color: "var(--text-secondary)", marginTop: "0.2rem" }}>
              {BRAND.tagline}
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
