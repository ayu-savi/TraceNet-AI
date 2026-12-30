import { apiClient } from './client';
import { ApiResponse } from '../types/auth';
import { PagedResponse } from '../types/investigation';
import {
  AnalysisSummaryResponse,
  EntityResponse,
  ListEntitiesParams,
  ListRelationshipsParams,
  RelationshipResponse,
} from '../types/entity';

function unwrap<T>(envelope: ApiResponse<T>, fallbackMessage: string): T {
  if (!envelope.success || envelope.data === null) {
    throw new Error(envelope.error?.message || fallbackMessage);
  }
  return envelope.data;
}

export async function runAnalysisPass(investigationId: string): Promise<AnalysisSummaryResponse> {
  const res = await apiClient.post<ApiResponse<AnalysisSummaryResponse>>(
    `/investigations/${investigationId}/analysis/run`
  );
  return unwrap(res.data, 'Failed to run deterministic analysis pass');
}

export async function listEntities(
  investigationId: string,
  params: ListEntitiesParams = {}
): Promise<PagedResponse<EntityResponse>> {
  const res = await apiClient.get<ApiResponse<PagedResponse<EntityResponse>>>(
    `/investigations/${investigationId}/entities`,
    { params }
  );
  return unwrap(res.data, 'Failed to load extracted entities');
}

export async function getEntity(
  investigationId: string,
  entityId: string
): Promise<EntityResponse> {
  const res = await apiClient.get<ApiResponse<EntityResponse>>(
    `/investigations/${investigationId}/entities/${entityId}`
  );
  return unwrap(res.data, 'Failed to load entity details');
}

export async function listRelationships(
  investigationId: string,
  params: ListRelationshipsParams = {}
): Promise<PagedResponse<RelationshipResponse>> {
  const res = await apiClient.get<ApiResponse<PagedResponse<RelationshipResponse>>>(
    `/investigations/${investigationId}/relationships`,
    { params }
  );
  return unwrap(res.data, 'Failed to load correlated relationships');
}
