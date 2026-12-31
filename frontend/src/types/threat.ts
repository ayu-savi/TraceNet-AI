export type AlertSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type AlertStatus = 'OPEN' | 'ACKNOWLEDGED' | 'DISMISSED' | 'RESOLVED';

export interface AlertResponse {
  id: string;
  investigationId: string;
  title: string;
  description: string;
  ruleCode: string;
  severity: AlertSeverity;
  status: AlertStatus;
  riskScore: number;
  confidenceScore: number;
  mitreTactic: string | null;
  mitreTechniqueId: string | null;
  mitreTechniqueName: string | null;
  primaryEntityId: string | null;
  primaryEntityLabel: string | null;
  supportingEventIds: string;
  scoreBreakdown: string;
  triagedById: string | null;
  triagedAt: string | null;
  triageNotes: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface TriageAlertRequest {
  status: AlertStatus;
  triageNotes?: string;
}

export interface ThreatAssessmentSummaryResponse {
  investigationId: string;
  riskScore: number;
  overallSeverity: AlertSeverity;
  totalAlerts: number;
  openAlerts: number;
  acknowledgedAlerts: number;
  dismissedAlerts: number;
  resolvedAlerts: number;
  alertsGeneratedOrUpdated: number;
  entitiesScored: number;
  causalPivotBonusCount: number;
  severityBreakdown: Record<string, number>;
  assessedAt: string;
}

export interface MitreTechniqueHit {
  techniqueId: string;
  techniqueName: string;
  alertCount: number;
  maxSeverity: AlertSeverity;
  maxRiskScore: number;
}

export interface MitreTacticGroup {
  tactic: string;
  alertCount: number;
  techniques: MitreTechniqueHit[];
}

export interface MitreSummaryResponse {
  investigationId: string;
  activeTechniqueCount: number;
  tactics: MitreTacticGroup[];
}

export interface ListAlertsParams {
  status?: AlertStatus;
  severity?: AlertSeverity;
  ruleCode?: string;
  mitreTechniqueId?: string;
  page?: number;
  size?: number;
}
