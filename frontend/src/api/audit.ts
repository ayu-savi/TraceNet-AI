import { apiClient } from './client';
import { ApiResponse } from '../types/auth';
import { PagedResponse } from '../types/investigation';
import { AuditLogEntry, ListAuditLogsParams } from '../types/audit';

function unwrap<T>(envelope: ApiResponse<T>, fallbackMessage: string): T {
  if (!envelope.success || envelope.data === null) {
    throw new Error(envelope.error?.message || fallbackMessage);
  }
  return envelope.data;
}

export async function listSystemAuditLogs(
  params: ListAuditLogsParams = {}
): Promise<PagedResponse<AuditLogEntry>> {
  const res = await apiClient.get<ApiResponse<PagedResponse<AuditLogEntry>>>('/audit-logs', {
    params,
  });
  return unwrap(res.data, 'Failed to load system audit logs');
}

export async function listInvestigationAuditLogs(
  investigationId: string,
  params: Omit<ListAuditLogsParams, 'investigationId' | 'userId'> = {}
): Promise<PagedResponse<AuditLogEntry>> {
  const res = await apiClient.get<ApiResponse<PagedResponse<AuditLogEntry>>>(
    `/investigations/${investigationId}/audit-logs`,
    { params }
  );
  return unwrap(res.data, 'Failed to load investigation audit logs');
}
