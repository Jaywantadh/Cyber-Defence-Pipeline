"use client";

import { BRAND, computeIrisGeometry, type IrisState } from "@/brand";
import { useId } from "react";

export interface IrisMarkProps {
  size?: number;
  state?: IrisState;
  animate?: boolean;
  monochrome?: boolean;
  className?: string;
  title?: string;
}

export function IrisMark({
  size = 28,
  state = "OFF",
  animate = true,
  monochrome = false,
  className,
  title,
}: IrisMarkProps) {
  const uid = useId().replace(/:/g, "");
  const geom = computeIrisGeometry(state);
  const isTripped = state === "BREAKER_TRIPPED";
  const isOffline = state === "OFFLINE";
  const isOn = state === "ON";

  const ringStroke = monochrome
    ? "currentColor"
    : isTripped
      ? "#ef4444"
      : isOn
        ? "#38bdf8"
        : isOffline
          ? "#475569"
          : "rgba(148,163,184,0.45)";

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 100 100"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      role="img"
      aria-label={title ?? `${BRAND.name} (${state})`}
      className={className}
      data-iris-state={state}
      style={{
        display: "inline-block",
        flexShrink: 0,
        filter: isOffline
          ? "grayscale(1) opacity(0.6)"
          : isOn
            ? "drop-shadow(0 0 6px rgba(56,189,248,0.28))"
            : isTripped
              ? "drop-shadow(0 0 6px rgba(239,68,68,0.35))"
              : undefined,
      }}
    >
      <defs>
        {geom.blades.map((b) => (
          <linearGradient
            key={b.id}
            id={`${uid}-${b.id}`}
            x1="0%"
            y1="0%"
            x2="100%"
            y2="100%"
          >
            <stop offset="0%" stopColor={isTripped ? "#ef4444" : b.colorSoft} stopOpacity={0.95} />
            <stop offset="100%" stopColor={isTripped ? "#991b1b" : b.color} stopOpacity={0.78} />
          </linearGradient>
        ))}
        <clipPath id={`${uid}-ring`}>
          <circle cx="50" cy="50" r="39" />
        </clipPath>
      </defs>

      {/* Outer ring with 3 tier tick marks */}
      <circle cx="50" cy="50" r="44" stroke={ringStroke} strokeWidth="2.2" />
      {geom.tickAngles.map((deg) => {
        const rad = (deg * Math.PI) / 180;
        const x1 = 50 + 41 * Math.cos(rad);
        const y1 = 50 + 41 * Math.sin(rad);
        const x2 = 50 + 47.5 * Math.cos(rad);
        const y2 = 50 + 47.5 * Math.sin(rad);
        return (
          <line
            key={deg}
            x1={x1.toFixed(2)}
            y1={y1.toFixed(2)}
            x2={x2.toFixed(2)}
            y2={y2.toFixed(2)}
            stroke={ringStroke}
            strokeWidth="2.4"
            strokeLinecap="round"
          />
        );
      })}

      {/* Breaker fault notch */}
      {geom.notchPath && <path d={geom.notchPath} fill="#ef4444" />}

      {/* Three overlapping rounded aperture blades */}
      <g clipPath={`url(#${uid}-ring)`}>
        <g
          className={animate && state === "OFF" ? "iris-breathe" : undefined}
          style={{ transformOrigin: "50px 50px" }}
        >
          {geom.blades.map((b) => (
            <path
              key={b.id}
              d={b.path}
              fill={monochrome ? "currentColor" : `url(#${uid}-${b.id})`}
              fillOpacity={monochrome ? 0.72 : 0.88}
              stroke="#070b14"
              strokeWidth="1.6"
              strokeLinejoin="round"
            />
          ))}
        </g>
      </g>

      {/* Inner aperture rim */}
      <circle
        cx="50"
        cy="50"
        r={geom.apertureRadius}
        stroke={isOn ? "rgba(56,189,248,0.65)" : isTripped ? "rgba(239,68,68,0.8)" : "rgba(226,232,240,0.35)"}
        strokeWidth="1.5"
      />
    </svg>
  );
}

export function IrisWordmark({
  state = "OFF",
  size = 24,
  showTagline = false,
  monochrome = false,
}: {
  state?: IrisState;
  size?: number;
  showTagline?: boolean;
  monochrome?: boolean;
}) {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: "0.6rem" }}>
      <IrisMark size={size} state={state} monochrome={monochrome} />
      <span style={{ display: "inline-flex", flexDirection: "column", lineHeight: 1.05 }}>
        <span
          style={{
            fontWeight: 700,
            fontSize: `${Math.max(14, Math.round(size * 0.68))}px`,
            letterSpacing: "-0.04em",
            color: monochrome ? "currentColor" : "var(--text-primary)",
          }}
        >
          {BRAND.name}
        </span>
        {showTagline && (
          <span
            style={{
              fontSize: "11px",
              color: "var(--text-secondary)",
              letterSpacing: "0.01em",
              marginTop: "2px",
            }}
          >
            {BRAND.tagline}
          </span>
        )}
      </span>
    </span>
  );
}
