import { apiClient } from './client';
import { ApiResponse } from '../types/auth';
import { PagedResponse } from '../types/investigation';
import {
  AlertResponse,
  ListAlertsParams,
  MitreSummaryResponse,
  ThreatAssessmentSummaryResponse,
  TriageAlertRequest,
} from '../types/threat';

function unwrap<T>(envelope: ApiResponse<T>, fallbackMessage: string): T {
  if (!envelope.success || envelope.data === null) {
    throw new Error(envelope.error?.message || fallbackMessage);
  }
  return envelope.data;
}

export async function runThreatAssessment(
  investigationId: string
): Promise<ThreatAssessmentSummaryResponse> {
  const res = await apiClient.post<ApiResponse<ThreatAssessmentSummaryResponse>>(
    `/investigations/${investigationId}/threats/assess`
  );
  return unwrap(res.data, 'Failed to run threat assessment');
}

export async function getThreatSummary(
  investigationId: string
): Promise<ThreatAssessmentSummaryResponse> {
  const res = await apiClient.get<ApiResponse<ThreatAssessmentSummaryResponse>>(
    `/investigations/${investigationId}/threats/summary`
  );
  return unwrap(res.data, 'Failed to load threat summary');
}

export async function getMitreSummary(
  investigationId: string
): Promise<MitreSummaryResponse> {
  const res = await apiClient.get<ApiResponse<MitreSummaryResponse>>(
    `/investigations/${investigationId}/threats/mitre`
  );
  return unwrap(res.data, 'Failed to load MITRE ATT&CK summary');
}

export async function listAlerts(
  investigationId: string,
  params: ListAlertsParams = {}
): Promise<PagedResponse<AlertResponse>> {
  const res = await apiClient.get<ApiResponse<PagedResponse<AlertResponse>>>(
    `/investigations/${investigationId}/alerts`,
    { params }
  );
  return unwrap(res.data, 'Failed to load alerts');
}

export async function getAlert(
  investigationId: string,
  alertId: string
): Promise<AlertResponse> {
  const res = await apiClient.get<ApiResponse<AlertResponse>>(
    `/investigations/${investigationId}/alerts/${alertId}`
  );
  return unwrap(res.data, 'Failed to load alert detail');
}

export async function triageAlert(
  investigationId: string,
  alertId: string,
  payload: TriageAlertRequest
): Promise<AlertResponse> {
  const res = await apiClient.patch<ApiResponse<AlertResponse>>(
    `/investigations/${investigationId}/alerts/${alertId}/triage`,
    payload
  );
  return unwrap(res.data, 'Failed to triage alert');
}
