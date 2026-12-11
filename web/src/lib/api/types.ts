import type { components } from "./schema";

export type AnalyticsWindow = "1h" | "24h" | "7d" | "30d";

export type UserOut = components["schemas"]["UserOut"];
export type LoginRequest = components["schemas"]["LoginRequest"];
export type OverviewResponse = components["schemas"]["OverviewResponse"];
export type OutcomeMetricsResponse = components["schemas"]["OutcomeMetricsResponse"];
export type AutonomyStatusResponse = components["schemas"]["AutonomyStatusResponse"];
export type AuditHeadResponse = components["schemas"]["AuditHeadResponse"];
export type AuditVerifyResponse = components["schemas"]["AuditVerifyResponse"];
export type DecisionsListResponse = components["schemas"]["DecisionsListResponse"];
export type DecisionDetailResponse = components["schemas"]["DecisionDetailResponse"];
export type QueueItem = components["schemas"]["QueueItem"];
export type QueueResponse = components["schemas"]["QueueResponse"];
export type DecideRequest = components["schemas"]["DecideRequest"];
export type DecideResponse = components["schemas"]["DecideResponse"];
export type BulkDecideRequest = components["schemas"]["BulkDecideRequest"];
export type BulkDecideResponse = components["schemas"]["BulkDecideResponse"];
export type UndoResponse = components["schemas"]["UndoResponse"];
export type IncidentDetailResponse = components["schemas"]["IncidentDetailResponse"];

export type PolicyStateResponse = Record<string, unknown> & {
  version?: number;
};

export type SimulatorStatusResponse = {
  state: string;
  config?: Record<string, unknown>;
  max_rate?: number;
  events_emitted?: number;
  uptime_seconds?: number;
  queue_depth?: number;
  errors?: number;
  last_error?: string | null;
  started_at?: string | null;
  pools_ready?: boolean;
};

export type AssetsResponse = components["schemas"]["AssetsResponse"];
export type SimStateResponse = components["schemas"]["SimStateResponse"];
export type SimResetResponse = components["schemas"]["SimResetResponse"];
export type PolicyVersionsResponse = components["schemas"]["PolicyVersionsResponse"];
export type AuditChainResponse = components["schemas"]["AuditChainResponse"];
export type NotificationsLogResponse = components["schemas"]["NotificationsLogResponse"];
export type UserCreateRequest = components["schemas"]["UserCreateRequest"];
export type UserPatchRequest = components["schemas"]["UserPatchRequest"];

export type AnalyticsSummaryResponse = components["schemas"]["AnalyticsSummaryResponse"];
export type AnalyticsTimeseriesResponse = components["schemas"]["AnalyticsTimeseriesResponse"];
export type AnalyticsFunnelResponse = components["schemas"]["AnalyticsFunnelResponse"];
export type AnalyticsHeatmapResponse = components["schemas"]["AnalyticsHeatmapResponse"];
export type AnalyticsRiskDistributionResponse = components["schemas"]["AnalyticsRiskDistributionResponse"];
export type AnalyticsAttackMatrixResponse = components["schemas"]["AnalyticsAttackMatrixResponse"];
export type AnalyticsResponseTimesResponse = components["schemas"]["AnalyticsResponseTimesResponse"];
export type AnalyticsOutcomesResponse = components["schemas"]["AnalyticsOutcomesResponse"];
export type AnalyticsAssetsRiskResponse = components["schemas"]["AnalyticsAssetsRiskResponse"];

export interface IncidentListItem {
  incident_id: number;
  group_key: string;
  computer?: string | null;
  campaign_id?: string | null;
  opened_at?: string | null;
  updated_at?: string | null;
  status: string;
  combined_decision?: string | null;
  execution_order: string[];
  audit_ids: number[];
}

export interface IncidentsListResponse {
  items: IncidentListItem[];
  total: number;
}

export interface IncidentDecideResponse {
  incident_id: number;
  results: Array<{ audit_id: number; ok: boolean; reason: string; execution?: Record<string, unknown> | null }>;
  stopped_early: boolean;
}

export interface QueueFilters {
  source?: string;
  risk_level?: string;
  asset?: string;
  campaign?: string;
  incident?: string;
  tier?: string;
}

export interface DecisionFilters {
  source?: string;
  risk_level?: string;
  autonomy_tier?: string;
  human_decision?: string;
  asset?: string;
  campaign?: string;
  incident?: string;
  date_from?: string;
  date_to?: string;
  search?: string;
}

export interface DecisionRow {
  id: number;
  event_id: string | number;
  timestamp?: string | null;
  source_agent?: string | null;
  proposed_action?: string | null;
  final_action?: string | null;
  risk_score?: number | null;
  risk_level?: string | null;
  autonomy_tier?: string | null;
  gate_decision?: string | null;
  human_decision?: string | null;
  target_entity?: string | null;
  asset_id?: string | null;
  campaign_id?: string | null;
}

export interface HourlyPoint {
  hour: string;
  count: number;
}
