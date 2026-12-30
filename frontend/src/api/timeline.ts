import { apiClient } from './client';
import { ApiResponse } from '../types/auth';
import { TimelineFilterParams, TimelineResponse } from '../types/timeline';

function unwrap<T>(envelope: ApiResponse<T>, fallbackMessage: string): T {
  if (!envelope.success || envelope.data === null) {
    throw new Error(envelope.error?.message || fallbackMessage);
  }
  return envelope.data;
}

export async function getInvestigationTimeline(
  investigationId: string,
  filters: TimelineFilterParams = {}
): Promise<TimelineResponse> {
  const params: Record<string, string | number> = {};
  if (filters.startUtc) params.startUtc = filters.startUtc;
  if (filters.endUtc) params.endUtc = filters.endUtc;
  if (filters.categories?.length) params.categories = filters.categories.join(',');
  if (filters.severities?.length) params.severities = filters.severities.join(',');
  if (filters.search?.trim()) params.search = filters.search.trim();
  if (filters.page !== undefined) params.page = filters.page;
  if (filters.size !== undefined) params.size = filters.size;

  const res = await apiClient.get<ApiResponse<TimelineResponse>>(
    `/investigations/${investigationId}/timeline`,
    { params }
  );
  return unwrap(res.data, 'Failed to load incident timeline');
}
