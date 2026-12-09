"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "./client";
import type {
  AnalyticsAssetsRiskResponse,
  AnalyticsAttackMatrixResponse,
  AnalyticsFunnelResponse,
  AnalyticsHeatmapResponse,
  AnalyticsOutcomesResponse,
  AnalyticsResponseTimesResponse,
  AnalyticsRiskDistributionResponse,
  AnalyticsSummaryResponse,
  AnalyticsTimeseriesResponse,
  AnalyticsWindow,
  AuditHeadResponse,
  AuditVerifyResponse,
  AutonomyStatusResponse,
  DecisionsListResponse,
  LoginRequest,
  OutcomeMetricsResponse,
  OverviewResponse,
  PolicyStateResponse,
  QueueResponse,
  SimulatorStatusResponse,
  UserOut,
} from "./types";

export const queryKeys = {
  me: ["auth", "me"] as const,
  overview: ["overview"] as const,
  outcomes: ["metrics", "outcomes"] as const,
  autonomy: ["autonomy"] as const,
  auditHead: ["audit", "head"] as const,
  policy: ["policy"] as const,
  simulator: ["simulator"] as const,
  decisions: (limit: number) => ["decisions", limit] as const,
  queue: ["queue"] as const,
  users: ["users"] as const,
  analyticsSummary: (window: AnalyticsWindow) => ["analytics", "summary", window] as const,
  analyticsTimeseries: (window: AnalyticsWindow, group: "tier" | "source" | "risk_level") =>
    ["analytics", "timeseries", window, group] as const,
  analyticsFunnel: (window: AnalyticsWindow) => ["analytics", "funnel", window] as const,
  analyticsHeatmap: (window: AnalyticsWindow, x: "hour" | "day") =>
    ["analytics", "heatmap", window, x] as const,
  analyticsRiskDist: (window: AnalyticsWindow, bins: number) =>
    ["analytics", "risk-distribution", window, bins] as const,
  analyticsAttackMatrix: (window: AnalyticsWindow) => ["analytics", "attack-matrix", window] as const,
  analyticsResponseTimes: (window: AnalyticsWindow) => ["analytics", "response-times", window] as const,
  analyticsOutcomes: (window: AnalyticsWindow) => ["analytics", "outcomes", window] as const,
  analyticsAssetsRisk: (window: AnalyticsWindow) => ["analytics", "assets-risk", window] as const,
};

export function useMe(enabled = true) {
  return useQuery({
    queryKey: queryKeys.me,
    queryFn: () => apiFetch<UserOut>("/api/auth/me"),
    retry: false,
    enabled,
  });
}

export function useLogin() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: LoginRequest) =>
      apiFetch<UserOut>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify(body),
      }),
    onSuccess: (user) => {
      qc.setQueryData(queryKeys.me, user);
    },
  });
}

export function useLogout() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<{ logged_out: boolean }>("/api/auth/logout", { method: "POST" }),
    onSuccess: () => {
      qc.clear();
      if (typeof window !== "undefined") {
        window.location.assign("/login");
      }
    },
  });
}

export function useOverview() {
  return useQuery({
    queryKey: queryKeys.overview,
    queryFn: () => apiFetch<OverviewResponse>("/api/overview"),
  });
}

export function useOutcomeMetrics() {
  return useQuery({
    queryKey: queryKeys.outcomes,
    queryFn: () => apiFetch<OutcomeMetricsResponse>("/api/metrics/outcomes"),
  });
}

export function useAutonomy() {
  return useQuery({
    queryKey: queryKeys.autonomy,
    queryFn: () => apiFetch<AutonomyStatusResponse>("/api/autonomy"),
  });
}

export function usePolicy() {
  return useQuery({
    queryKey: queryKeys.policy,
    queryFn: () => apiFetch<PolicyStateResponse>("/api/policy"),
  });
}

export function useSimulatorStatus() {
  return useQuery({
    queryKey: queryKeys.simulator,
    queryFn: () => apiFetch<SimulatorStatusResponse>("/api/simulator"),
  });
}

export function useToggleSimulator() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (action: "start" | "stop") =>
      apiFetch<SimulatorStatusResponse>(`/api/simulator/${action}`, {
        method: "POST",
        body: action === "start" ? JSON.stringify({ mode: "replay", rate: 4 }) : undefined,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.simulator });
    },
  });
}

export function useAuditHead() {
  return useQuery({
    queryKey: queryKeys.auditHead,
    queryFn: () => apiFetch<AuditHeadResponse>("/api/audit/head"),
  });
}

export function useVerifyAudit() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<AuditVerifyResponse>("/api/audit/verify"),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.auditHead });
      void qc.invalidateQueries({ queryKey: queryKeys.overview });
    },
  });
}

export function useDecisions(limit = 15) {
  return useQuery({
    queryKey: queryKeys.decisions(limit),
    queryFn: () => apiFetch<DecisionsListResponse>(`/api/decisions?limit=${limit}`),
  });
}

export function useQueue(limit = 50) {
  return useQuery({
    queryKey: queryKeys.queue,
    queryFn: () => apiFetch<QueueResponse>(`/api/queue?limit=${limit}`),
  });
}

export function useUsers(enabled = true) {
  return useQuery({
    queryKey: queryKeys.users,
    queryFn: () => apiFetch<UserOut[]>("/api/users"),
    enabled,
  });
}

export function useAnalyticsSummary(window: AnalyticsWindow) {
  return useQuery({
    queryKey: queryKeys.analyticsSummary(window),
    queryFn: () => apiFetch<AnalyticsSummaryResponse>(`/api/analytics/summary?window=${window}`),
  });
}

export function useAnalyticsTimeseries(
  window: AnalyticsWindow,
  group: "tier" | "source" | "risk_level" = "tier"
) {
  return useQuery({
    queryKey: queryKeys.analyticsTimeseries(window, group),
    queryFn: () =>
      apiFetch<AnalyticsTimeseriesResponse>(`/api/analytics/timeseries?window=${window}&group=${group}`),
  });
}

export function useAnalyticsFunnel(window: AnalyticsWindow) {
  return useQuery({
    queryKey: queryKeys.analyticsFunnel(window),
    queryFn: () => apiFetch<AnalyticsFunnelResponse>(`/api/analytics/funnel?window=${window}`),
  });
}

export function useAnalyticsHeatmap(window: AnalyticsWindow) {
  const x: "hour" | "day" = window === "7d" || window === "30d" ? "day" : "hour";
  return useQuery({
    queryKey: queryKeys.analyticsHeatmap(window, x),
    queryFn: () => apiFetch<AnalyticsHeatmapResponse>(`/api/analytics/heatmap?window=${window}&x=${x}`),
  });
}

export function useAnalyticsRiskDistribution(window: AnalyticsWindow, bins = 20) {
  return useQuery({
    queryKey: queryKeys.analyticsRiskDist(window, bins),
    queryFn: () =>
      apiFetch<AnalyticsRiskDistributionResponse>(
        `/api/analytics/risk-distribution?window=${window}&bins=${bins}`
      ),
  });
}

export function useAnalyticsAttackMatrix(window: AnalyticsWindow) {
  return useQuery({
    queryKey: queryKeys.analyticsAttackMatrix(window),
    queryFn: () =>
      apiFetch<AnalyticsAttackMatrixResponse>(`/api/analytics/attack-matrix?window=${window}`),
  });
}

export function useAnalyticsResponseTimes(window: AnalyticsWindow) {
  return useQuery({
    queryKey: queryKeys.analyticsResponseTimes(window),
    queryFn: () =>
      apiFetch<AnalyticsResponseTimesResponse>(`/api/analytics/response-times?window=${window}`),
  });
}

export function useAnalyticsOutcomes(window: AnalyticsWindow) {
  return useQuery({
    queryKey: queryKeys.analyticsOutcomes(window),
    queryFn: () => apiFetch<AnalyticsOutcomesResponse>(`/api/analytics/outcomes?window=${window}`),
  });
}

export function useAnalyticsAssetsRisk(window: AnalyticsWindow) {
  return useQuery({
    queryKey: queryKeys.analyticsAssetsRisk(window),
    queryFn: () =>
      apiFetch<AnalyticsAssetsRiskResponse>(`/api/analytics/assets/risk?window=${window}`),
  });
}
