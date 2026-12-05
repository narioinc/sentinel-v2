export interface AppSummaryDto {
  appId: string;
  namespace: string;
  displayName: string;
  activeVersion: number;
  latestVersion: number;
}

export interface ComponentHealthDto {
  name: string;
  category: string;
  status: string;
  latencyMs: number;
  summary: string;
  metadata: Record<string, string>;
}

export interface SystemHealthDashboardDto {
  overallStatus: string;
  serverRole: string;
  runtimeVersion: string;
  cedarLanguageVersion: string;
  checkedAtUtc: string;
  uptimeSeconds: number;
  workingSetMb: number;
  registeredAppsCount: number;
  compiledBundlesCount: number;
  components: ComponentHealthDto[];
}

export interface AuditTrailEventDto {
  eventId: string;
  timestampUtc: string;
  appId: string;
  category: string;
  eventType: string;
  actorOrPrincipal: string;
  action?: string | null;
  resource?: string | null;
  policyVersion?: number | null;
  outcome: string;
  summary: string;
  determiningPolicies: string[];
  durationMs?: number | null;
  tenantId?: string | null;
  policyId?: string | null;
}

export interface AuditTrailSummaryDto {
  totalEvents: number;
  policyChangeCount: number;
  policyEvaluationCount: number;
  roleGrantCount: number;
  allowedEvaluations: number;
  deniedEvaluations: number;
  avgEvaluationDurationMs: number;
}

export interface AuditTrailResponseDto {
  summary: AuditTrailSummaryDto;
  events: AuditTrailEventDto[];
}

export interface OtelSpanDto {
  traceId: string;
  spanId: string;
  parentSpanId?: string | null;
  operationName: string;
  sourceName: string;
  kind: string;
  status: string;
  statusDescription?: string | null;
  startTimeUtc: string;
  durationMs: number;
  tags: Record<string, string>;
}

export interface OtelMetricsSnapshotDto {
  totalCapturedSpans: number;
  errorSpanCount: number;
  errorRatePercent: number;
  p50DurationMs: number;
  p95DurationMs: number;
  p99DurationMs: number;
  gcHeapMb: number;
  workingSetMb: number;
  gen0Collections: number;
  gen1Collections: number;
  gen2Collections: number;
  threadPoolThreads: number;
  uptimeSeconds: number;
}

export interface OtelDiagnosticsResponseDto {
  enabled: boolean;
  serviceName: string;
  serviceVersion: string;
  serverRole: string;
  otlpEndpoint: string;
  jaegerQueryUrl?: string | null;
  jaegerError?: string | null;
  docsPath: string;
  capturedAtUtc: string;
  resourceAttributes: Record<string, string>;
  metrics: OtelMetricsSnapshotDto;
  spans: OtelSpanDto[];
  availableServices?: string[];
}
