import { apiClient } from './client';
import { ApiResponse } from '../types/auth';
import {
  AddMemberRequest,
  CreateInvestigationRequest,
  DashboardSummary,
  Investigation,
  InvestigationMember,
  ListInvestigationsParams,
  PagedResponse,
  UpdateInvestigationRequest,
} from '../types/investigation';

function unwrap<T>(envelope: ApiResponse<T>, fallbackMessage: string): T {
  if (!envelope.success || envelope.data === null) {
    throw new Error(envelope.error?.message || fallbackMessage);
  }
  return envelope.data;
}

export async function getDashboardSummary(): Promise<DashboardSummary> {
  const res = await apiClient.get<ApiResponse<DashboardSummary>>('/dashboard/summary');
  return unwrap(res.data, 'Failed to load dashboard summary');
}

export async function listInvestigations(
  params: ListInvestigationsParams = {}
): Promise<PagedResponse<Investigation>> {
  const res = await apiClient.get<ApiResponse<PagedResponse<Investigation>>>('/investigations', {
    params,
  });
  return unwrap(res.data, 'Failed to load investigations');
}

export async function getInvestigation(id: string): Promise<Investigation> {
  const res = await apiClient.get<ApiResponse<Investigation>>(`/investigations/${id}`);
  return unwrap(res.data, 'Failed to load investigation');
}

export async function createInvestigation(
  payload: CreateInvestigationRequest
): Promise<Investigation> {
  const res = await apiClient.post<ApiResponse<Investigation>>('/investigations', payload);
  return unwrap(res.data, 'Failed to create investigation');
}

export async function updateInvestigation(
  id: string,
  payload: UpdateInvestigationRequest
): Promise<Investigation> {
  const res = await apiClient.put<ApiResponse<Investigation>>(`/investigations/${id}`, payload);
  return unwrap(res.data, 'Failed to update investigation');
}

export async function addInvestigationMember(
  id: string,
  payload: AddMemberRequest
): Promise<InvestigationMember> {
  const res = await apiClient.post<ApiResponse<InvestigationMember>>(
    `/investigations/${id}/members`,
    payload
  );
  return unwrap(res.data, 'Failed to add member to investigation');
}

export async function removeInvestigationMember(id: string, userId: string): Promise<void> {
  const res = await apiClient.delete<ApiResponse<null>>(`/investigations/${id}/members/${userId}`);
  if (!res.data.success) {
    throw new Error(res.data.error?.message || 'Failed to remove member from investigation');
  }
}
