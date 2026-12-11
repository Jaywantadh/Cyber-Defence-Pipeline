"use client";

import { AppShell } from "@/components/AppShell";
import { PageHeader, Panel } from "@/components/ui/LayoutPrimitives";
import { usePreferences, type ThemeMode } from "@/lib/preferences";

export default function SettingsPage() {
  const { theme, setTheme, density, setDensity, timeMode, setTimeMode, motionPref, setMotionPref } =
    usePreferences();

  return (
    <AppShell>
      <div style={{ display: "grid", gap: "1rem" }}>
        <PageHeader
          title="Settings"
          summary="Customize appearance, spacing, timestamps, and motion for this browser."
          guide={{
            title: "Workspace Settings",
            whatItIs: "Personal display preferences stored only in your browser (never affects other operators).",
            howItWorks: "Changes apply immediately across every page and persist across reloads.",
            buttons: [
              { label: "Color Theme", effect: "Switch between comfortable eye-friendly Light mode and Dark mode." },
              { label: "Layout Density", effect: "Choose Comfortable spacing or Compact spacing for dense tables." },
              { label: "Timestamp Display", effect: "Show relative ages (e.g. 5m ago) or exact UTC timestamps." },
              { label: "Motion", effect: "Reduce animations and smooth-scrolling for lower visual motion." },
            ],
          }}
        />

        <Panel title="Workspace Preferences" subtitle="Local operator preferences saved in this browser">
          <div style={{ display: "grid", gap: "1rem", maxWidth: "480px" }} className="t-13">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span>Color theme</span>
              <select
                aria-label="Color theme"
                data-testid="setting-theme"
                value={theme}
                onChange={(e) => setTheme(e.target.value as ThemeMode)}
                className="rounded-lg border border-slate-700 bg-[#070b14] px-2.5 py-1.5 text-xs"
              >
                <option value="light">Light (Comfortable White)</option>
                <option value="dark">Dark</option>
              </select>
            </div>

            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span>Table &amp; layout density</span>
              <select
                aria-label="Layout density"
                data-testid="setting-density"
                value={density}
                onChange={(e) => setDensity(e.target.value as "comfortable" | "compact")}
                className="rounded-lg border border-slate-700 bg-[#070b14] px-2.5 py-1.5 text-xs"
              >
                <option value="comfortable">Comfortable</option>
                <option value="compact">Compact</option>
              </select>
            </div>

            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span>Timestamp display</span>
              <select
                aria-label="Timestamp display"
                data-testid="setting-time-mode"
                value={timeMode}
                onChange={(e) => setTimeMode(e.target.value as "local" | "utc")}
                className="rounded-lg border border-slate-700 bg-[#070b14] px-2.5 py-1.5 text-xs"
              >
                <option value="local">Relative (UTC tooltip)</option>
                <option value="utc">Absolute UTC</option>
              </select>
            </div>

            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span>Motion &amp; smooth scroll</span>
              <select
                aria-label="Motion preference"
                data-testid="setting-motion"
                value={motionPref}
                onChange={(e) => setMotionPref(e.target.value as "system" | "reduce")}
                className="rounded-lg border border-slate-700 bg-[#070b14] px-2.5 py-1.5 text-xs"
              >
                <option value="system">Follow system</option>
                <option value="reduce">Reduce motion (disable Lenis)</option>
              </select>
            </div>
          </div>
        </Panel>
      </div>
    </AppShell>
  );
}
