"use client";

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";

export type ThemeMode = "light" | "dark";
export type TimeDisplayMode = "local" | "utc";
export type DensityMode = "comfortable" | "compact";
export type MotionPref = "system" | "reduce";

interface PreferencesContextValue {
  theme: ThemeMode;
  density: DensityMode;
  timeMode: TimeDisplayMode;
  motionPref: MotionPref;
  setTheme: (t: ThemeMode) => void;
  toggleTheme: () => void;
  setDensity: (d: DensityMode) => void;
  setTimeMode: (t: TimeDisplayMode) => void;
  setMotionPref: (m: MotionPref) => void;
}

const PreferencesContext = createContext<PreferencesContextValue>({
  theme: "light",
  density: "comfortable",
  timeMode: "local",
  motionPref: "system",
  setTheme: () => undefined,
  toggleTheme: () => undefined,
  setDensity: () => undefined,
  setTimeMode: () => undefined,
  setMotionPref: () => undefined,
});

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<ThemeMode>("light");
  const [density, setDensityState] = useState<DensityMode>("comfortable");
  const [timeMode, setTimeModeState] = useState<TimeDisplayMode>("local");
  const [motionPref, setMotionPrefState] = useState<MotionPref>("system");

  useEffect(() => {
    try {
      const th = localStorage.getItem("iris_theme");
      const d = localStorage.getItem("iris_density");
      const t = localStorage.getItem("iris_time_mode");
      const m = localStorage.getItem("iris_motion_pref");
      if (th === "light" || th === "dark") setThemeState(th);
      if (d === "compact" || d === "comfortable") setDensityState(d);
      if (t === "utc" || t === "local") setTimeModeState(t);
      if (m === "reduce" || m === "system") setMotionPrefState(m);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.dataset.density = density;
    document.documentElement.dataset.reduceMotion = motionPref === "reduce" ? "true" : "false";
  }, [theme, density, motionPref]);

  const setTheme = useCallback((th: ThemeMode) => {
    setThemeState(th);
    try {
      localStorage.setItem("iris_theme", th);
    } catch {
      // ignore
    }
  }, []);

  const toggleTheme = useCallback(() => {
    setThemeState((prev) => {
      const next: ThemeMode = prev === "light" ? "dark" : "light";
      try {
        localStorage.setItem("iris_theme", next);
      } catch {
        // ignore
      }
      return next;
    });
  }, []);

  const setDensity = useCallback((d: DensityMode) => {
    setDensityState(d);
    try {
      localStorage.setItem("iris_density", d);
    } catch {
      // ignore
    }
  }, []);

  const setTimeMode = useCallback((t: TimeDisplayMode) => {
    setTimeModeState(t);
    try {
      localStorage.setItem("iris_time_mode", t);
    } catch {
      // ignore
    }
  }, []);

  const setMotionPref = useCallback((m: MotionPref) => {
    setMotionPrefState(m);
    try {
      localStorage.setItem("iris_motion_pref", m);
    } catch {
      // ignore
    }
  }, []);

  return (
    <PreferencesContext.Provider
      value={{
        theme,
        density,
        timeMode,
        motionPref,
        setTheme,
        toggleTheme,
        setDensity,
        setTimeMode,
        setMotionPref,
      }}
    >
      {children}
    </PreferencesContext.Provider>
  );
}

export function usePreferences() {
  return useContext(PreferencesContext);
}
