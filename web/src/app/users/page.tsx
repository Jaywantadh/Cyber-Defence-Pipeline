"use client";

import { AppShell } from "@/components/AppShell";
import { RoleBadge } from "@/components/ui/Badges";
import {
  ConfirmDialog,
  EmptyState,
  ErrorState,
  PageHeader,
  Panel,
  RelativeTime,
  Skeleton,
  useToast,
} from "@/components/ui/LayoutPrimitives";
import { ApiClientError } from "@/lib/api/client";
import { useCreateUser, useMe, usePatchUser, useUsers } from "@/lib/api/hooks";
import type { UserOut } from "@/lib/api/types";
import { KeyRound, UserPlus } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";

export default function UsersPage() {
  const router = useRouter();
  const { pushToast } = useToast();
  const me = useMe();
  const isAdmin = me.data?.role === "ADMIN";
  const usersQ = useUsers(Boolean(isAdmin));
  const createMut = useCreateUser();
  const patchMut = usePatchUser();

  const [newUser, setNewUser] = useState("");
  const [newPass, setNewPass] = useState("");
  const [newRole, setNewRole] = useState<"VIEWER" | "ANALYST" | "ADMIN">("ANALYST");
  const [formErr, setFormErr] = useState<string | null>(null);

  const [pendingPatch, setPendingPatch] = useState<{
    user: UserOut;
    body: { role?: "VIEWER" | "ANALYST" | "ADMIN"; disabled?: boolean; password?: string };
    summary: string;
  } | null>(null);

  const [resetTarget, setResetTarget] = useState<UserOut | null>(null);
  const [resetPw, setResetPw] = useState("");

  useEffect(() => {
    if (me.data && me.data.role !== "ADMIN") {
      router.replace("/403");
    }
  }, [me.data, router]);

  const handleCreate = (e: FormEvent) => {
    e.preventDefault();
    setFormErr(null);
    if (!newUser.trim() || newPass.length < 8) {
      setFormErr("Username and a password of at least 8 characters are required.");
      return;
    }
    createMut.mutate(
      { username: newUser.trim(), password: newPass, role: newRole },
      {
        onSuccess: () => {
          setNewUser("");
          setNewPass("");
          pushToast("User created", "success");
        },
        onError: (err) => {
          setFormErr(err.message);
          pushToast(err.message, "error", err instanceof ApiClientError ? err.requestId : null);
        },
      }
    );
  };

  const list = usersQ.data ?? [];

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <PageHeader
          title="User Management"
          summary="Create operator accounts, assign roles, reset passwords, or disable access."
          guide={{
            title: "User Management",
            whatItIs: "Controls who can sign in to IRIS and what they can do (VIEWER = read-only, ANALYST = triage & simulate, ADMIN = policy & users).",
            howItWorks: "Use the form below to add a new account, or change roles/status on existing accounts. IRIS blocks disabling or demoting the last active admin.",
            buttons: [
              { label: "Create User", effect: "Adds a new account with an Argon2-hashed password." },
              { label: "Disable / Enable", effect: "Blocks or restores sign-in access without deleting audit history." },
              { label: "Reset PW", effect: "Sets a new password for an existing operator." },
            ],
          }}
        />
        <Panel title="Create Operator Account" subtitle="ADMIN only; passwords are hashed with Argon2">
          <form onSubmit={handleCreate} style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
            <input aria-label="New username" placeholder="Username..." value={newUser} onChange={(e) => setNewUser(e.target.value)} className="rounded border border-slate-700 bg-[#070b14] px-2.5 py-1.5 text-xs" />
            <input aria-label="New password" type="password" placeholder="Password (>=8 chars)..." value={newPass} onChange={(e) => setNewPass(e.target.value)} className="rounded border border-slate-700 bg-[#070b14] px-2.5 py-1.5 text-xs" />
            <select aria-label="New role" value={newRole} onChange={(e) => setNewRole(e.target.value as "VIEWER" | "ANALYST" | "ADMIN")} className="rounded border border-slate-700 bg-[#070b14] px-2.5 py-1.5 text-xs">
              <option value="VIEWER">VIEWER</option>
              <option value="ANALYST">ANALYST</option>
              <option value="ADMIN">ADMIN</option>
            </select>
            <button type="submit" disabled={createMut.isPending} className="t-12" style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.4rem 0.9rem", borderRadius: "0.375rem", border: "none", backgroundColor: "var(--accent)", color: "var(--accent-contrast)", fontWeight: 700, cursor: "pointer" }}>
              <UserPlus size={13} /> Create User
            </button>
          </form>
          {formErr && <div className="t-12" style={{ color: "var(--text-danger)" }}>{formErr}</div>}
        </Panel>

        <Panel title="User Accounts" subtitle="Manage roles, account status, and password resets">
          {usersQ.isLoading ? (
            <Skeleton height="180px" />
          ) : usersQ.isError ? (
            <ErrorState message={usersQ.error?.message || "Failed to load users."} onRetry={() => void usersQ.refetch()} />
          ) : list.length === 0 ? (
            <EmptyState title="No users found" description="Create an operator account above." />
          ) : (
            <div style={{ display: "grid", gap: "0.45rem" }}>
              {list.map((u) => (
                <div key={u.id} data-testid={`user-row-${u.username}`} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, padding: "0.55rem 0.75rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-ink)", border: "1px solid var(--border-hairline)" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span className="mono t-13" style={{ fontWeight: 700 }}>{u.username}</span>
                    <RoleBadge role={u.role} />
                    <span className="t-12 mono" style={{ color: u.disabled ? "var(--text-danger)" : "var(--text-success)" }}>
                      {u.disabled ? "DISABLED" : "ACTIVE"}
                    </span>
                    <RelativeTime iso={u.created_at} />
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    <select
                      aria-label={`Role for ${u.username}`}
                      data-testid={`user-role-${u.username}`}
                      value={u.role}
                      onChange={(e) => {
                        const targetRole = e.target.value as "VIEWER" | "ANALYST" | "ADMIN";
                        setPendingPatch({
                          user: u,
                          body: { role: targetRole },
                          summary: `Change ${u.username} role from ${u.role} to ${targetRole}?`,
                        });
                      }}
                      className="rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs"
                    >
                      <option value="VIEWER">VIEWER</option>
                      <option value="ANALYST">ANALYST</option>
                      <option value="ADMIN">ADMIN</option>
                    </select>
                    <button
                      type="button"
                      data-testid={`user-toggle-${u.username}`}
                      onClick={() =>
                        setPendingPatch({
                          user: u,
                          body: { disabled: !u.disabled },
                          summary: `${u.disabled ? "Enable" : "Disable"} account ${u.username}?`,
                        })
                      }
                      className="t-12"
                      style={{ padding: "0.26rem 0.55rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", backgroundColor: "transparent", color: u.disabled ? "var(--text-success)" : "var(--text-danger)", cursor: "pointer" }}
                    >
                      {u.disabled ? "Enable" : "Disable"}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setResetPw("");
                        setResetTarget(u);
                      }}
                      className="t-12"
                      style={{ display: "inline-flex", alignItems: "center", gap: 3, padding: "0.26rem 0.55rem", borderRadius: "0.3rem", border: "1px solid var(--border-subtle)", backgroundColor: "transparent", color: "var(--text-primary)", cursor: "pointer" }}
                    >
                      <KeyRound size={11} /> Reset PW
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <ConfirmDialog
        open={pendingPatch !== null}
        title="Confirm User Change"
        message={pendingPatch?.summary || ""}
        confirmLabel="Apply"
        onCancel={() => setPendingPatch(null)}
        onConfirm={() => {
          if (!pendingPatch) return;
          const p = pendingPatch;
          setPendingPatch(null);
          patchMut.mutate(
            { userId: p.user.id, body: p.body },
            {
              onSuccess: () => pushToast(`Updated ${p.user.username}`, "success"),
              onError: (e) => pushToast(e.message, "error", e instanceof ApiClientError ? e.requestId : null),
            }
          );
        }}
      />

      {resetTarget && (
        <div role="dialog" aria-modal="true" aria-label="Reset password" data-lenis-prevent style={{ position: "fixed", inset: 0, zIndex: 80, backgroundColor: "rgba(3,7,18,0.8)", display: "flex", alignItems: "center", justifyContent: "center", padding: "1rem" }}>
          <div style={{ backgroundColor: "var(--bg-panel)", border: "1px solid var(--border-subtle)", borderRadius: "0.5rem", padding: "1.2rem", maxWidth: "380px", width: "100%", display: "grid", gap: "0.75rem" }}>
            <h3 className="t-16" style={{ margin: 0 }}>Reset Password for {resetTarget.username}</h3>
            <input type="password" placeholder="New password (>=8 chars)..." value={resetPw} onChange={(e) => setResetPw(e.target.value)} className="rounded border border-slate-700 bg-[#070b14] px-3 py-1.5 text-xs" />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" onClick={() => setResetTarget(null)} className="t-12" style={{ padding: "0.34rem 0.7rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", background: "transparent", color: "var(--text-primary)", cursor: "pointer" }}>Cancel</button>
              <button
                type="button"
                disabled={resetPw.length < 8}
                onClick={() => {
                  const u = resetTarget;
                  setResetTarget(null);
                  patchMut.mutate(
                    { userId: u.id, body: { password: resetPw } },
                    {
                      onSuccess: () => pushToast(`Password updated for ${u.username}`, "success"),
                      onError: (e) => pushToast(e.message, "error"),
                    }
                  );
                }}
                className="t-12"
                style={{ padding: "0.34rem 0.7rem", borderRadius: "0.375rem", border: "none", backgroundColor: "var(--accent)", color: "#070b14", fontWeight: 700, cursor: "pointer" }}
              >
                Save Password
              </button>
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
