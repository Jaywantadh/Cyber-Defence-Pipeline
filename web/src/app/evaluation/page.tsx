"use client";

import { AppShell } from "@/components/AppShell";
import { EmptyState, ErrorState, PageHeader, Panel, Skeleton, useToast } from "@/components/ui/LayoutPrimitives";
import { ApiClientError } from "@/lib/api/client";
import { useEvaluationLatest, useEvaluationStatus, useMe, useRunEvaluation } from "@/lib/api/hooks";
import { Play } from "lucide-react";
import dynamic from "next/dynamic";
import { useMemo } from "react";

const EvaluationLatencyChart = dynamic(
  () => import("@/components/charts/EvaluationCharts").then((m) => m.EvaluationLatencyChart),
  { ssr: false, loading: () => <Skeleton height="240px" withLogo label="Loading evaluation charts…" /> }
);

export default function EvaluationPage() {
  const { pushToast } = useToast();
  const me = useMe();
  const statusQ = useEvaluationStatus();
  const latestQ = useEvaluationLatest();
  const runEval = useRunEvaluation();

  const isAdmin = (me.data?.role || "").toUpperCase() === "ADMIN";
  const evalStatus = String(statusQ.data?.status || "IDLE");

  const report = useMemo(() => {
    const raw = latestQ.data as Record<string, unknown> | undefined;
    if (!raw) return null;
    return (raw.report as Record<string, unknown> | undefined) ?? raw;
  }, [latestQ.data]);

  const domains = useMemo(() => {
    const out: Array<{ domain: string; accuracy: string; f1: string; p50: number; p95: number; p99: number; dangerousMisses: number; overEsc: number }> = [];
    if (!report) return out;
    const perDomain = (report.domains as Record<string, Record<string, unknown>> | undefined) ?? {};
    for (const [dom, d] of Object.entries(perDomain)) {
      const lat = (d.latency_ms as Record<string, number> | undefined) ?? {};
      out.push({
        domain: dom.toUpperCase(),
        accuracy: d.accuracy !== undefined ? `${(Number(d.accuracy) * 100).toFixed(2)}%` : "—",
        f1: d.f1 !== undefined ? Number(d.f1).toFixed(3) : "—",
        p50: Number(lat.p50 ?? 0),
        p95: Number(lat.p95 ?? 0),
        p99: Number(lat.p99 ?? 0),
        dangerousMisses: Number(d.dangerous_misses ?? 0),
        overEsc: Number(d.over_escalations ?? 0),
      });
    }
    return out;
  }, [report]);

  const findings = useMemo(() => {
    const raw = report?.feedback_loop_findings;
    return Array.isArray(raw) ? raw.map(String) : [];
  }, [report]);

  const markdownPath = String((latestQ.data as { markdown_path?: string } | undefined)?.markdown_path || "docs/EVALUATION_REPORT.md");

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <PageHeader
          title="Model & Safety Evaluation"
          summary="Benchmark accuracy, response speed, and missed-threat safety checks across all three domains."
          guide={{
            title: "Model & Safety Evaluation",
            whatItIs: "Runs IRIS's detection and safety rules against labeled test datasets to verify accuracy, speed (p50/p95/p99), and dangerous-miss counts.",
            howItWorks: "Admins can trigger a fresh benchmark run. Results appear below once the background job completes.",
            buttons: [
              { label: "Run Evaluation", effect: "Starts a background benchmark across Network, Host, and IAM test batches (ADMIN only)." },
            ],
          }}
        />
        <Panel
          title="Benchmark Evaluation"
          subtitle="Research mode: uses dataset labels to measure accuracy, latency, and dangerous misses"
          actions={
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span data-testid="eval-status-badge" className="t-12 mono" style={{ padding: "0.18rem 0.55rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", color: evalStatus === "RUNNING" ? "var(--accent)" : "var(--text-secondary)" }}>
                {evalStatus}
              </span>
              <button
                type="button"
                data-testid="eval-run-btn"
                disabled={!isAdmin || evalStatus === "RUNNING" || runEval.isPending}
                title={isAdmin ? "Start evaluation suite" : "Requires ADMIN role"}
                onClick={() =>
                  runEval.mutate(undefined, {
                    onSuccess: () => pushToast("Evaluation job started", "info"),
                    onError: (e) => pushToast(e.message, "error", e instanceof ApiClientError ? e.requestId : null),
                  })
                }
                className="t-12"
                style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.36rem 0.85rem", borderRadius: "0.375rem", border: "none", backgroundColor: isAdmin ? "var(--accent)" : "var(--bg-raised)", color: isAdmin ? "var(--accent-contrast)" : "var(--text-muted)", fontWeight: 700, cursor: isAdmin ? "pointer" : "not-allowed" }}
              >
                <Play size={12} /> Run evaluation
              </button>
            </div>
          }
        >
          <div className="t-12 mono" style={{ color: "var(--text-secondary)" }}>
            Markdown report path: {markdownPath}
          </div>

          {latestQ.isLoading ? (
            <Skeleton height="180px" />
          ) : latestQ.isError && !report ? (
            <EmptyState
              title="No evaluation results yet"
              description="An admin can run the evaluation benchmark to generate metrics and docs/evaluation_latest.json."
            />
          ) : !report ? (
            <ErrorState message="Evaluation payload empty." onRetry={() => void latestQ.refetch()} />
          ) : (
            <div style={{ display: "grid", gap: "1rem" }}>
              {/* Safety Cards */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                {domains.map((d) => (
                  <div key={d.domain} style={{ padding: "0.75rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)", border: "1px solid var(--border-hairline)" }}>
                    <div className="t-12 mono" style={{ color: "#7dd3fc", fontWeight: 700 }}>{d.domain}</div>
                    <div className="t-13 mono tabular" style={{ marginTop: 4 }}>Accuracy: {d.accuracy} · F1: {d.f1}</div>
                    <div className="t-12 mono tabular" style={{ color: d.dangerousMisses > 0 ? "#fca5a5" : "#86efac", marginTop: 2 }}>
                      Dangerous misses: {d.dangerousMisses} · Over-escalations: {d.overEsc}
                    </div>
                  </div>
                ))}
              </div>

              {domains.length > 0 && <EvaluationLatencyChart domains={domains} />}

              {findings.length > 0 && (
                <div style={{ padding: "0.75rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-ink)" }}>
                  <div className="t-13" style={{ fontWeight: 700, marginBottom: 4 }}>Feedback-Loop Findings</div>
                  <ul className="t-12" style={{ margin: "0 0 0 1.1rem", color: "var(--text-secondary)" }}>
                    {findings.map((f, i) => <li key={i}>{f}</li>)}
                  </ul>
                </div>
              )}
            </div>
          )}
        </Panel>
      </div>
    </AppShell>
  );
}
