"use client";

import { BRAND } from "@/brand";
import { IrisMark } from "@/components/brand/IrisMark";
import { InfoPopover } from "@/components/ui/InfoPopover";
import { ApiClientError } from "@/lib/api/client";
import { useLogin } from "@/lib/api/hooks";
import { usePreferences } from "@/lib/preferences";
import { FlaskConical, Moon, Sun } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";

export default function LoginPage() {
  const router = useRouter();
  const login = useLogin();
  const { theme, toggleTheme } = usePreferences();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    document.title = "Sign In | IRIS";
  }, []);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!username.trim() || !password) {
      setErrorMsg("Username and password are required.");
      return;
    }
    try {
      await login.mutateAsync({ username: username.trim(), password });
      try {
        sessionStorage.setItem("iris_post_login_intro", "1");
      } catch {
        // ignore
      }
      router.replace("/");
      router.refresh();
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status === 429) {
          setErrorMsg("Too many login attempts. Please wait before trying again.");
        } else {
          setErrorMsg(err.message || "Invalid credentials.");
        }
      } else {
        setErrorMsg("Unable to reach authentication server.");
      }
    }
  };

  return (
    <main
      style={{
        minHeight: "100vh",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: "1.5rem",
        position: "relative",
        zIndex: 1,
        background:
          theme === "light"
            ? "radial-gradient(ellipse 75% 55% at 50% 15%, rgba(2, 132, 199, 0.08), transparent 70%), radial-gradient(ellipse 60% 45% at 80% 85%, rgba(192, 132, 252, 0.06), transparent 65%)"
            : "radial-gradient(ellipse 75% 55% at 50% 15%, rgba(56, 189, 248, 0.10), transparent 70%)",
      }}
    >
      {/* Top-right theme & guide controls */}
      <div
        style={{
          position: "fixed",
          top: "1rem",
          right: "1.25rem",
          display: "flex",
          alignItems: "center",
          gap: "0.45rem",
          zIndex: 20,
        }}
      >
        <InfoPopover
          label="About IRIS sign in"
          guide={{
            title: "Welcome to IRIS",
            whatItIs:
              "IRIS is a simulated cyber-defense console. It scores network, host, and identity events and lets operators review or test automated containment safely.",
            howItWorks:
              "Sign in with your assigned account. Five wrong attempts in 10 minutes temporarily pauses sign-ins for safety.",
            buttons: [
              { label: "admin", effect: "Full access: review alerts, run simulator, edit policy, manage users." },
              { label: "analyst1", effect: "Review queue, approve/reject/override alerts, run simulator." },
              { label: "viewer1", effect: "Read-only access to dashboards, charts, and audit logs." },
            ],
          }}
        />
        <button
          type="button"
          data-testid="login-theme-toggle"
          onClick={toggleTheme}
          className="iris-pill"
          aria-label={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
          style={{ padding: "0.3rem 0.7rem", fontSize: "12px" }}
        >
          {theme === "light" ? <Moon size={13} /> : <Sun size={13} />}
          <span>{theme === "light" ? "Dark" : "Light"}</span>
        </button>
      </div>

      {/* Simulation banner pill */}
      <div
        className="t-12"
        style={{
          marginBottom: "1.25rem",
          padding: "0.38rem 0.9rem",
          borderRadius: "9999px",
          backgroundColor: "var(--banner-bg)",
          border: "1px solid var(--banner-border)",
          color: "var(--banner-text)",
          display: "inline-flex",
          alignItems: "center",
          gap: "0.4rem",
          fontWeight: 600,
        }}
      >
        <FlaskConical size={13} aria-hidden="true" />
        <span>SIMULATION MODE: no real infrastructure is touched</span>
      </div>

      {/* Apple-style frosted glass sign-in card */}
      <section
        style={{
          width: "100%",
          maxWidth: "410px",
          backgroundColor: "var(--bg-overlay)",
          backdropFilter: "blur(24px) saturate(180%)",
          WebkitBackdropFilter: "blur(24px) saturate(180%)",
          border: "1px solid var(--border-subtle)",
          borderRadius: "1.35rem",
          boxShadow: "var(--shadow-popover)",
          padding: "2rem 1.85rem",
        }}
      >
        <div style={{ display: "flex", flexDirection: "column", alignItems: "center", textAlign: "center", marginBottom: "1.5rem" }}>
          <IrisMark size={52} state="OFF" animate />
          <h1
            className="t-28"
            style={{
              margin: "0.9rem 0 0",
              fontWeight: 700,
              letterSpacing: "-0.025em",
              color: "var(--text-primary)",
            }}
          >
            Sign in to {BRAND.name}
          </h1>
          <p className="t-13" style={{ margin: "0.35rem 0 0", color: "var(--text-secondary)", maxWidth: "30ch" }}>
            {BRAND.tagline}. Review alerts, inspect AI reasoning, and verify audit trails.
          </p>
        </div>

        <form onSubmit={onSubmit} style={{ display: "grid", gap: "0.95rem" }}>
          <div>
            <label
              htmlFor="username"
              className="t-12"
              style={{ display: "block", marginBottom: "0.35rem", color: "var(--text-secondary)", fontWeight: 600 }}
            >
              Username
            </label>
            <input
              id="username"
              name="username"
              autoComplete="username"
              placeholder="e.g. admin"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              style={{
                width: "100%",
                borderRadius: "0.75rem",
                border: "1px solid var(--border-subtle)",
                backgroundColor: "var(--bg-input)",
                color: "var(--text-primary)",
                padding: "0.62rem 0.85rem",
                fontSize: "14px",
              }}
            />
          </div>

          <div>
            <label
              htmlFor="password"
              className="t-12"
              style={{ display: "block", marginBottom: "0.35rem", color: "var(--text-secondary)", fontWeight: 600 }}
            >
              Password
            </label>
            <input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              placeholder="Enter your password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              style={{
                width: "100%",
                borderRadius: "0.75rem",
                border: "1px solid var(--border-subtle)",
                backgroundColor: "var(--bg-input)",
                color: "var(--text-primary)",
                padding: "0.62rem 0.85rem",
                fontSize: "14px",
              }}
            />
          </div>

          {errorMsg && (
            <div
              role="alert"
              data-testid="login-error"
              className="t-13"
              style={{
                padding: "0.6rem 0.85rem",
                borderRadius: "0.75rem",
                backgroundColor: "rgba(239, 68, 68, 0.12)",
                border: "1px solid rgba(239, 68, 68, 0.35)",
                color: theme === "light" ? "#b91c1c" : "#fca5a5",
              }}
            >
              {errorMsg}
            </div>
          )}

          <button
            type="submit"
            disabled={login.isPending}
            className="iris-pill iris-pill-primary t-14"
            style={{
              marginTop: "0.35rem",
              padding: "0.68rem 1.2rem",
              width: "100%",
              cursor: login.isPending ? "wait" : "pointer",
            }}
          >
            {login.isPending ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </section>
    </main>
  );
}
