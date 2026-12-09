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
export type QueueResponse = components["schemas"]["QueueResponse"];
export type PolicyStateResponse = Record<string, unknown> & {
  version?: number;
};

export type SimulatorStatusResponse = {
  state: string;
  mode?: string | null;
  events_processed?: number;
};

export type AnalyticsSummaryResponse = components["schemas"]["AnalyticsSummaryResponse"];
export type AnalyticsTimeseriesResponse = components["schemas"]["AnalyticsTimeseriesResponse"];
export type AnalyticsFunnelResponse = components["schemas"]["AnalyticsFunnelResponse"];
export type AnalyticsHeatmapResponse = components["schemas"]["AnalyticsHeatmapResponse"];
export type AnalyticsRiskDistributionResponse = components["schemas"]["AnalyticsRiskDistributionResponse"];
export type AnalyticsAttackMatrixResponse = components["schemas"]["AnalyticsAttackMatrixResponse"];
export type AnalyticsResponseTimesResponse = components["schemas"]["AnalyticsResponseTimesResponse"];
export type AnalyticsOutcomesResponse = components["schemas"]["AnalyticsOutcomesResponse"];
export type AnalyticsAssetsRiskResponse = components["schemas"]["AnalyticsAssetsRiskResponse"];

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
