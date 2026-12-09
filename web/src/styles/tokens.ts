export const tokens = {
  colors: {
    surface: {
      ink: "#070b14",
      panel: "#0c1322",
      raised: "#111a2e",
      overlay: "rgba(12, 19, 34, 0.88)",
    },
    border: {
      hairline: "rgba(148, 163, 184, 0.12)",
      subtle: "rgba(148, 163, 184, 0.22)",
      strong: "rgba(148, 163, 184, 0.34)",
    },
    text: {
      primary: "#f1f5f9",
      secondary: "#94a3b8",
      muted: "#94a3b8",
    },
    accent: {
      primary: "#38bdf8",
      primaryHover: "#0ea5e9",
      cyanGlow: "rgba(56, 189, 248, 0.22)",
      dangerGlow: "rgba(239, 68, 68, 0.25)",
    },
    risk: {
      HIGH: { bg: "rgba(239, 68, 68, 0.14)", border: "rgba(239, 68, 68, 0.45)", text: "#fca5a5", solid: "#ef4444" },
      MEDIUM: { bg: "rgba(245, 158, 11, 0.14)", border: "rgba(245, 158, 11, 0.45)", text: "#fcd34d", solid: "#f59e0b" },
      LOW: { bg: "rgba(56, 189, 248, 0.14)", border: "rgba(56, 189, 248, 0.45)", text: "#7dd3fc", solid: "#38bdf8" },
      NONE: { bg: "rgba(34, 197, 94, 0.14)", border: "rgba(34, 197, 94, 0.45)", text: "#86efac", solid: "#22c55e" },
    },
    tier: {
      OBSERVE: { bg: "rgba(100, 116, 139, 0.16)", border: "rgba(100, 116, 139, 0.42)", text: "#cbd5e1", solid: "#64748b" },
      ASSIST: { bg: "rgba(186, 230, 253, 0.08)", border: "rgba(186, 230, 253, 0.55)", text: "#e0f2fe", solid: "#bae6fd" },
      ACT: { bg: "rgba(163, 230, 53, 0.14)", border: "rgba(163, 230, 53, 0.48)", text: "#bef264", solid: "#a3e635" },
    },
    source: {
      NETWORK: { bg: "rgba(129, 140, 248, 0.14)", border: "rgba(129, 140, 248, 0.45)", text: "#c7d2fe", solid: "#818cf8" },
      HOST: { bg: "rgba(192, 132, 252, 0.14)", border: "rgba(192, 132, 252, 0.45)", text: "#e9d5ff", solid: "#c084fc" },
      IAM: { bg: "rgba(45, 212, 191, 0.14)", border: "rgba(45, 212, 191, 0.45)", text: "#99f6e4", solid: "#2dd4bf" },
    },
    decision: {
      PENDING: { bg: "rgba(245, 158, 11, 0.14)", border: "rgba(245, 158, 11, 0.45)", text: "#fcd34d" },
      APPROVED: { bg: "rgba(34, 197, 94, 0.14)", border: "rgba(34, 197, 94, 0.45)", text: "#86efac" },
      REJECTED: { bg: "rgba(239, 68, 68, 0.14)", border: "rgba(239, 68, 68, 0.45)", text: "#fca5a5" },
      OVERRIDDEN: { bg: "rgba(192, 132, 252, 0.14)", border: "rgba(192, 132, 252, 0.45)", text: "#e9d5ff" },
      NOT_REQUIRED: { bg: "rgba(100, 116, 139, 0.14)", border: "rgba(100, 116, 139, 0.35)", text: "#94a3b8" },
    },
    status: {
      live: "#22c55e",
      reconnecting: "#f59e0b",
      offline: "#ef4444",
    },
  },
  typeScale: [12, 13, 14, 16, 20, 28, 40] as const,
  motion: {
    microMs: 180,
    revealMs: 220,
    bootMinMs: 900,
    bootTimeoutMs: 8000,
    clipRevealMs: 420,
  },
} as const;
