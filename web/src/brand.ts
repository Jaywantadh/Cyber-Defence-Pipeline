export const BRAND = {
  name: "IRIS",
  tagline: "Risk-aware autonomous defense console",
  shortDescription: "Simulation-only SOC triage, autonomy governance, and audit integrity console.",
  domains: {
    NETWORK: { label: "Network", color: "#818cf8", colorSoft: "#a5b4fc" },
    HOST: { label: "Host", color: "#c084fc", colorSoft: "#d8b4fe" },
    IAM: { label: "IAM", color: "#2dd4bf", colorSoft: "#5eead4" },
  },
} as const;

export type IrisState = "OFF" | "ON" | "BREAKER_TRIPPED" | "OFFLINE";

export interface IrisBladeGeometry {
  id: "NETWORK" | "HOST" | "IAM";
  angleDeg: number;
  color: string;
  colorSoft: string;
  path: string;
}

/**
 * Generates three identical rounded aperture blade paths rotated 120 degrees around center (50, 50).
 * Opening radius r0 varies monotonically with autonomy state so the iris opening is itself the indicator.
 */
export function computeIrisGeometry(state: IrisState): {
  apertureRadius: number;
  blades: IrisBladeGeometry[];
  tickAngles: [number, number, number];
  notchPath: string | null;
} {
  const apertureRadius =
    state === "ON" ? 21 : state === "OFF" ? 13 : state === "OFFLINE" ? 12 : 4.5;

  const rOuter = 38;
  const rInner = apertureRadius;
  const sweepDeg = 128;

  const polar = (r: number, deg: number): [number, number] => {
    const rad = (deg * Math.PI) / 180;
    return [50 + r * Math.cos(rad), 50 + r * Math.sin(rad)];
  };

  const makeBladePath = (rotDeg: number): string => {
    const a0 = rotDeg - 18;
    const a1 = a0 + sweepDeg;
    const innerStart = a0 + 24;
    const innerEnd = a1 - 14;

    const [ox0, oy0] = polar(rOuter, a0);
    const [ox1, oy1] = polar(rOuter, a1);
    const [ix1, iy1] = polar(rInner, innerEnd);
    const [ix0, iy0] = polar(rInner, innerStart);

    // Control point creates the curved overlapping shutter edge
    const [cxOut, cyOut] = polar((rOuter + rInner) * 0.54, a1 + 12);
    const [cxIn, cyIn] = polar((rOuter + rInner) * 0.56, a0 + 6);

    return [
      `M ${ox0.toFixed(2)} ${oy0.toFixed(2)}`,
      `A ${rOuter} ${rOuter} 0 0 1 ${ox1.toFixed(2)} ${oy1.toFixed(2)}`,
      `Q ${cxOut.toFixed(2)} ${cyOut.toFixed(2)} ${ix1.toFixed(2)} ${iy1.toFixed(2)}`,
      `A ${Math.max(rInner, 1).toFixed(2)} ${Math.max(rInner, 1).toFixed(2)} 0 0 0 ${ix0.toFixed(2)} ${iy0.toFixed(2)}`,
      `Q ${cxIn.toFixed(2)} ${cyIn.toFixed(2)} ${ox0.toFixed(2)} ${oy0.toFixed(2)}`,
      "Z",
    ].join(" ");
  };

  const domainEntries: Array<{
    id: "NETWORK" | "HOST" | "IAM";
    angleDeg: number;
    color: string;
    colorSoft: string;
  }> = [
    { id: "NETWORK", angleDeg: -90, color: BRAND.domains.NETWORK.color, colorSoft: BRAND.domains.NETWORK.colorSoft },
    { id: "HOST", angleDeg: 30, color: BRAND.domains.HOST.color, colorSoft: BRAND.domains.HOST.colorSoft },
    { id: "IAM", angleDeg: 150, color: BRAND.domains.IAM.color, colorSoft: BRAND.domains.IAM.colorSoft },
  ];

  const blades = domainEntries.map((d) => ({
    ...d,
    path: makeBladePath(d.angleDeg),
  }));

  // Fault notch in outer ring when breaker is tripped
  const notchPath =
    state === "BREAKER_TRIPPED" ? "M 46 4 L 50 11 L 54 4 Z" : null;

  return {
    apertureRadius,
    blades,
    tickAngles: [-90, 30, 150],
    notchPath,
  };
}
