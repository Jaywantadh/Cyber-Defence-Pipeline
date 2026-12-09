"use client";

import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";

export function RouteProgress() {
  const pathname = usePathname();
  const [active, setActive] = useState(false);

  useEffect(() => {
    setActive(true);
    const t = setTimeout(() => setActive(false), 240);
    return () => clearTimeout(t);
  }, [pathname]);

  if (!active) return null;
  return (
    <div
      aria-hidden="true"
      style={{
        position: "fixed",
        top: 0,
        left: 0,
        right: 0,
        height: "2px",
        zIndex: 90,
        background: "linear-gradient(90deg, #818cf8, #38bdf8, #2dd4bf)",
      }}
    />
  );
}
