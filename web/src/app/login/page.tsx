"use client";

import { BRAND } from "@/brand";
import { IrisWordmark } from "@/components/brand/IrisMark";
import { ApiClientError } from "@/lib/api/client";
import { useLogin } from "@/lib/api/hooks";
import { FlaskConical } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";

export default function LoginPage() {
  const router = useRouter();
  const login = useLogin();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!username.trim() || !password) {
      setErrorMsg("Username and password are required.");
      return;
    }
    try {
      await login.mutateAsync({ username: username.trim(), password });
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
      }}
    >
      <div
        className="t-12"
        style={{
          marginBottom: "1.25rem",
          padding: "0.38rem 0.85rem",
          borderRadius: "9999px",
          backgroundColor: "rgba(245, 158, 11, 0.14)",
          border: "1px solid rgba(245, 158, 11, 0.35)",
          color: "#fcd34d",
          display: "inline-flex",
          alignItems: "center",
          gap: "0.4rem",
          fontWeight: 600,
        }}
      >
        <FlaskConical size={13} aria-hidden="true" />
        <span>SIMULATION MODE: no real infrastructure is touched</span>
      </div>

      <section
        style={{
          width: "100%",
          maxWidth: "400px",
          backgroundColor: "var(--bg-panel)",
          border: "1px solid var(--border-hairline)",
          borderRadius: "0.625rem",
          padding: "1.75rem",
        }}
      >
        <div style={{ marginBottom: "1.25rem" }}>
          <IrisWordmark size={30} state="OFF" showTagline />
          <h1 className="t-20" style={{ margin: "1rem 0 0", fontWeight: 700 }}>
            Operator Sign In
          </h1>
          <p className="t-13" style={{ margin: "0.25rem 0 0", color: "var(--text-secondary)" }}>
            {BRAND.shortDescription}
          </p>
        </div>

        <form onSubmit={onSubmit} style={{ display: "grid", gap: "0.9rem" }}>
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
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-md border border-slate-700/70 bg-[#070b14] px-3 py-2 text-sm text-slate-100"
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
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-md border border-slate-700/70 bg-[#070b14] px-3 py-2 text-sm text-slate-100"
            />
          </div>

          {errorMsg && (
            <div
              role="alert"
              data-testid="login-error"
              className="t-13"
              style={{
                padding: "0.55rem 0.75rem",
                borderRadius: "0.375rem",
                backgroundColor: "rgba(239, 68, 68, 0.14)",
                border: "1px solid rgba(239, 68, 68, 0.4)",
                color: "#fca5a5",
              }}
            >
              {errorMsg}
            </div>
          )}

          <button
            type="submit"
            disabled={login.isPending}
            className="t-14"
            style={{
              marginTop: "0.25rem",
              padding: "0.62rem 1rem",
              borderRadius: "0.375rem",
              border: "none",
              backgroundColor: "var(--accent)",
              color: "#070b14",
              fontWeight: 700,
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
