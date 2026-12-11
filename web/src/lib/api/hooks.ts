"use client";

import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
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
  AssetsResponse,
  AuditChainResponse,
  AuditHeadResponse,
  AuditVerifyResponse,
  AutonomyStatusResponse,
  BulkDecideRequest,
  BulkDecideResponse,
  DecideRequest,
  DecideResponse,
  DecisionDetailResponse,
  DecisionFilters,
  DecisionsListResponse,
  IncidentDecideResponse,
  IncidentDetailResponse,
  IncidentsListResponse,
  LoginRequest,
  NotificationsLogResponse,
  OutcomeMetricsResponse,
  OverviewResponse,
  PolicyStateResponse,
  PolicyVersionsResponse,
  QueueFilters,
  QueueResponse,
  SimResetResponse,
  SimStateResponse,
  SimulatorStatusResponse,
  UndoResponse,
  UserCreateRequest,
  UserOut,
  UserPatchRequest,
} from "./types";

export const queryKeys = {
  me: ["auth", "me"] as const,
  overview: ["overview"] as const,
  outcomes: ["metrics", "outcomes"] as const,
  autonomy: ["autonomy"] as const,
  auditHead: ["audit", "head"] as const,
  policy: ["policy"] as const,
  policyVersions: ["policy", "versions"] as const,
  notificationsLog: ["notifications", "log"] as const,
  auditChain: (typeFilter?: string) => ["audit", "chain", typeFilter || "ALL"] as const,
  evaluationLatest: ["evaluation", "latest"] as const,
  evaluationStatus: ["evaluation", "status"] as const,
  simulator: ["simulator"] as const,
  assets: ["assets"] as const,
  simState: ["simulation", "state"] as const,
  decisions: (limit: number) => ["decisions", limit] as const,
  decisionsInfinite: (filters: DecisionFilters) => ["decisions", "infinite", filters] as const,
  decisionDetail: (id: number) => ["decisions", "detail", id] as const,
  queue: ["queue"] as const,
  queueFiltered: (filters: QueueFilters) => ["queue", filters] as const,
  incidents: (status?: string) => ["incidents", status || "ALL"] as const,
  incidentDetail: (id: number) => ["incidents", "detail", id] as const,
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

function buildQs(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).trim() !== "") {
      sp.set(k, String(v).trim());
    }
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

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
    refetchInterval: (q) => (q.state.data?.state === "RUNNING" ? 1000 : false),
  });
}

export function useStartSimulator() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      apiFetch<SimulatorStatusResponse>("/api/simulator/start", {
        method: "POST",
        body: JSON.stringify(body),
      }),
    onSuccess: (data) => {
      qc.setQueryData(queryKeys.simulator, data);
    },
  });
}

export function usePauseSimulator() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<SimulatorStatusResponse>("/api/simulator/pause", { method: "POST" }),
    onSuccess: (data) => qc.setQueryData(queryKeys.simulator, data),
  });
}

export function useResumeSimulator() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<SimulatorStatusResponse>("/api/simulator/resume", { method: "POST" }),
    onSuccess: (data) => qc.setQueryData(queryKeys.simulator, data),
  });
}

export function useStopSimulator() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<SimulatorStatusResponse>("/api/simulator/stop", { method: "POST" }),
    onSuccess: (data) => qc.setQueryData(queryKeys.simulator, data),
  });
}

export function useBurstSimulator() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { domain: "NETWORK" | "HOST" | "IAM"; count: number; seed?: number }) =>
      apiFetch<Record<string, unknown>>("/api/simulator/burst", {
        method: "POST",
        body: JSON.stringify(body),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.simulator });
      void qc.invalidateQueries({ queryKey: queryKeys.overview });
    },
  });
}

export function useAssets() {
  return useQuery({
    queryKey: queryKeys.assets,
    queryFn: () => apiFetch<AssetsResponse>("/api/assets"),
  });
}

export function useSimState() {
  return useQuery({
    queryKey: queryKeys.simState,
    queryFn: () => apiFetch<SimStateResponse>("/api/simulation/state"),
  });
}

export function useResetSimState() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<SimResetResponse>("/api/simulation/reset", { method: "POST" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.assets });
      void qc.invalidateQueries({ queryKey: queryKeys.simState });
    },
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

export function useInfiniteDecisions(filters: DecisionFilters, pageSize = 50) {
  return useInfiniteQuery({
    queryKey: queryKeys.decisionsInfinite(filters),
    initialPageParam: undefined as number | undefined,
    queryFn: ({ pageParam }) => {
      const qs = buildQs({
        source: filters.source,
        risk_level: filters.risk_level,
        autonomy_tier: filters.autonomy_tier,
        human_decision: filters.human_decision,
        asset: filters.asset,
        campaign: filters.campaign,
        incident: filters.incident,
        date_from: filters.date_from,
        date_to: filters.date_to,
        search: filters.search,
        cursor: pageParam,
        limit: pageSize,
      });
      return apiFetch<DecisionsListResponse>(`/api/decisions${qs}`);
    },
    getNextPageParam: (lastPage) => lastPage.next_cursor ?? undefined,
  });
}

export function useDecisionDetail(id: number | null) {
  return useQuery({
    queryKey: queryKeys.decisionDetail(id ?? -1),
    queryFn: () => apiFetch<DecisionDetailResponse>(`/api/decisions/${id}`),
    enabled: id !== null && id > 0,
  });
}

export function useQueue(filters: QueueFilters = {}) {
  const qs = buildQs({
    source: filters.source,
    risk_level: filters.risk_level,
    asset: filters.asset,
    campaign: filters.campaign,
    incident: filters.incident,
    tier: filters.tier,
  });
  return useQuery({
    queryKey: queryKeys.queueFiltered(filters),
    queryFn: () => apiFetch<QueueResponse>(`/api/queue${qs}`),
  });
}

export function useDecideDecision() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ auditId, body }: { auditId: number; body: DecideRequest }) =>
      apiFetch<DecideResponse>(`/api/decisions/${auditId}/decide`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    onSuccess: (_, vars) => {
      void qc.invalidateQueries({ queryKey: queryKeys.queue });
      void qc.invalidateQueries({ queryKey: ["decisions"] });
      void qc.invalidateQueries({ queryKey: queryKeys.decisionDetail(vars.auditId) });
      void qc.invalidateQueries({ queryKey: queryKeys.overview });
    },
  });
}

export function useBulkDecide() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: BulkDecideRequest) =>
      apiFetch<BulkDecideResponse>("/api/decisions/bulk", {
        method: "POST",
        body: JSON.stringify(body),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.queue });
      void qc.invalidateQueries({ queryKey: ["decisions"] });
      void qc.invalidateQueries({ queryKey: queryKeys.overview });
    },
  });
}

export function useUndoDecision() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ auditId, reason }: { auditId: number; reason: string }) =>
      apiFetch<UndoResponse>(`/api/decisions/${auditId}/undo`, {
        method: "POST",
        body: JSON.stringify({ reason }),
      }),
    onSuccess: (_, vars) => {
      void qc.invalidateQueries({ queryKey: queryKeys.decisionDetail(vars.auditId) });
      void qc.invalidateQueries({ queryKey: ["decisions"] });
      void qc.invalidateQueries({ queryKey: queryKeys.overview });
    },
  });
}

export function useChallengeDecision() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (auditId: number) =>
      apiFetch<Record<string, unknown>>(`/api/decisions/${auditId}/challenge`, {
        method: "POST",
      }),
    onSuccess: (_, auditId) => {
      void qc.invalidateQueries({ queryKey: queryKeys.decisionDetail(auditId) });
    },
  });
}

export function useExplainDecision() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (auditId: number) =>
      apiFetch<Record<string, unknown>>(`/api/decisions/${auditId}/explain`, {
        method: "POST",
      }),
    onSuccess: (_, auditId) => {
      void qc.invalidateQueries({ queryKey: queryKeys.decisionDetail(auditId) });
    },
  });
}

export function useIncidents(status?: string) {
  const qs = buildQs({ status });
  return useQuery({
    queryKey: queryKeys.incidents(status),
    queryFn: () => apiFetch<IncidentsListResponse>(`/api/incidents${qs}`),
  });
}

export function useIncidentDetail(id: number) {
  return useQuery({
    queryKey: queryKeys.incidentDetail(id),
    queryFn: () => apiFetch<IncidentDetailResponse>(`/api/incidents/${id}`),
    enabled: id > 0,
  });
}

export function useDecideIncident() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      incidentId,
      decision,
      note,
    }: {
      incidentId: number;
      decision: "APPROVED" | "REJECTED";
      note: string;
    }) =>
      apiFetch<IncidentDecideResponse>(`/api/incidents/${incidentId}/decide`, {
        method: "POST",
        body: JSON.stringify({ decision, note }),
      }),
    onSuccess: (_, vars) => {
      void qc.invalidateQueries({ queryKey: queryKeys.incidentDetail(vars.incidentId) });
      void qc.invalidateQueries({ queryKey: ["incidents"] });
      void qc.invalidateQueries({ queryKey: queryKeys.queue });
    },
  });
}

export function useUsers(enabled = true) {
  return useQuery({
    queryKey: queryKeys.users,
    queryFn: () => apiFetch<UserOut[]>("/api/users"),
    enabled,
  });
}

export function useCreateUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: UserCreateRequest) =>
      apiFetch<UserOut>("/api/users", { method: "POST", body: JSON.stringify(body) }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: queryKeys.users }),
  });
}

export function usePatchUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ userId, body }: { userId: number; body: UserPatchRequest }) =>
      apiFetch<UserOut>(`/api/users/${userId}`, { method: "PATCH", body: JSON.stringify(body) }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: queryKeys.users }),
  });
}

export function usePolicyVersions() {
  return useQuery({
    queryKey: queryKeys.policyVersions,
    queryFn: () => apiFetch<PolicyVersionsResponse>("/api/policy/versions"),
  });
}

export function useUpdatePolicy() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { changes: Record<string, unknown>; reason: string }) =>
      apiFetch<PolicyStateResponse>("/api/policy", { method: "PUT", body: JSON.stringify(body) }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.policy });
      void qc.invalidateQueries({ queryKey: queryKeys.policyVersions });
      void qc.invalidateQueries({ queryKey: queryKeys.autonomy });
    },
  });
}

export function useRollbackPolicy() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { version: number; reason: string }) =>
      apiFetch<PolicyStateResponse>("/api/policy/rollback", { method: "POST", body: JSON.stringify(body) }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.policy });
      void qc.invalidateQueries({ queryKey: queryKeys.policyVersions });
      void qc.invalidateQueries({ queryKey: queryKeys.autonomy });
    },
  });
}

export function useResetBreaker() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (reason: string) =>
      apiFetch<AutonomyStatusResponse>("/api/autonomy/reset-breaker", {
        method: "POST",
        body: JSON.stringify({ reason }),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.autonomy });
      void qc.invalidateQueries({ queryKey: queryKeys.overview });
    },
  });
}

export function useNotificationsLog() {
  return useQuery({
    queryKey: queryKeys.notificationsLog,
    queryFn: () => apiFetch<NotificationsLogResponse>("/api/notifications/log"),
  });
}

export function useInfiniteAuditChain(limit = 50) {
  return useInfiniteQuery({
    queryKey: queryKeys.auditChain(),
    initialPageParam: undefined as number | undefined,
    queryFn: ({ pageParam }) => {
      const qs = buildQs({ cursor: pageParam, limit });
      return apiFetch<AuditChainResponse>(`/api/audit/chain${qs}`);
    },
    getNextPageParam: (lastPage) => lastPage.next_cursor ?? undefined,
  });
}

export function useEvaluationStatus() {
  return useQuery({
    queryKey: queryKeys.evaluationStatus,
    queryFn: () => apiFetch<Record<string, unknown>>("/api/evaluation/status"),
    refetchInterval: (q) => (q.state.data?.status === "RUNNING" ? 1500 : false),
  });
}

export function useEvaluationLatest() {
  return useQuery({
    queryKey: queryKeys.evaluationLatest,
    queryFn: () => apiFetch<Record<string, unknown>>("/api/evaluation"),
    retry: false,
  });
}

export function useRunEvaluation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<Record<string, unknown>>("/api/evaluation/run", { method: "POST" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.evaluationStatus });
      void qc.invalidateQueries({ queryKey: queryKeys.evaluationLatest });
    },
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
