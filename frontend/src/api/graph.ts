import { apiClient } from './client';
import { ApiResponse } from '../types/auth';
import { GraphFilterParams, GraphResponse } from '../types/graph';

function unwrap<T>(envelope: ApiResponse<T>, fallbackMessage: string): T {
  if (!envelope.success || envelope.data === null) {
    throw new Error(envelope.error?.message || fallbackMessage);
  }
  return envelope.data;
}

export async function getInvestigationGraph(
  investigationId: string,
  filters: GraphFilterParams = {}
): Promise<GraphResponse> {
  const params: Record<string, string | number> = {};
  if (filters.entityTypes?.length) {
    params.entityTypes = filters.entityTypes.join(',');
  }
  if (filters.relationshipTypes?.length) {
    params.relationshipTypes = filters.relationshipTypes.join(',');
  }
  if (filters.minConfidence !== undefined) {
    params.minConfidence = filters.minConfidence;
  }
  if (filters.ruleCodes?.length) {
    params.ruleCodes = filters.ruleCodes.join(',');
  }

  const res = await apiClient.get<ApiResponse<GraphResponse>>(
    `/investigations/${investigationId}/graph`,
    { params }
  );
  return unwrap(res.data, 'Failed to load relationship graph');
}

export async function expandGraphNode(
  investigationId: string,
  entityId: string
): Promise<GraphResponse> {
  const res = await apiClient.get<ApiResponse<GraphResponse>>(
    `/investigations/${investigationId}/graph/nodes/${entityId}/expand`
  );
  return unwrap(res.data, 'Failed to expand node neighbors');
}
