import Link from "next/link";
import { ShieldOff } from "lucide-react";

export default function ForbiddenPage() {
  return (
    <main
      style={{
        minHeight: "100vh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "2rem",
        backgroundColor: "var(--bg-base)",
      }}
    >
      <div
        style={{
          maxWidth: "26rem",
          backgroundColor: "var(--bg-surface)",
          border: "1px solid var(--border-subtle)",
          borderRadius: "0.75rem",
          padding: "1.75rem",
          textAlign: "center",
        }}
      >
        <ShieldOff
          size={32}
          color="#f87171"
          aria-hidden="true"
          style={{ marginBottom: "0.5rem" }}
        />
        <h1 style={{ margin: "0 0 0.5rem", fontSize: "1.25rem" }}>403 — Access Denied</h1>
        <p style={{ margin: "0 0 1.25rem", fontSize: "0.875rem", color: "var(--text-muted)" }}>
          Your role does not have permission to view or modify this resource.
        </p>
        <Link
          href="/"
          style={{
            display: "inline-block",
            padding: "0.5rem 1rem",
            backgroundColor: "var(--accent)",
            color: "#0b1220",
            fontWeight: 600,
            borderRadius: "0.375rem",
            textDecoration: "none",
            fontSize: "0.875rem",
          }}
        >
          Return to Command Center
        </Link>
      </div>
    </main>
  );
}
