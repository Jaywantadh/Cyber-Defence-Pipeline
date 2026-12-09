import { ImageResponse } from "next/og";

export const size = { width: 180, height: 180 };
export const contentType = "image/png";

export default function AppleIcon() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          background: "#070b14",
          borderRadius: "36px",
        }}
      >
        <svg width="144" height="144" viewBox="0 0 100 100" fill="none">
          <circle cx="50" cy="50" r="42" stroke="#38bdf8" strokeWidth="2.5" />
          <path
            d="M 32.02 16.53 A 38 38 0 0 1 82.91 69.00 Q 60.09 73.24 62.66 47.07 A 13 13 0 0 0 43.36 38.82 Q 30.72 34.48 32.02 16.53 Z"
            fill="#818cf8"
          />
          <path
            d="M 87.98 46.53 A 38 38 0 0 1 20.11 73.99 Q 31.34 55.34 56.10 59.89 A 13 13 0 0 0 60.53 42.38 Q 71.15 32.39 87.98 46.53 Z"
            fill="#c084fc"
          />
          <path
            d="M 30.00 86.94 A 38 38 0 0 1 46.98 12.06 Q 58.57 31.42 38.24 44.04 A 13 13 0 0 0 46.11 58.80 Q 48.13 73.13 30.00 86.94 Z"
            fill="#2dd4bf"
          />
        </svg>
      </div>
    ),
    { ...size }
  );
}
