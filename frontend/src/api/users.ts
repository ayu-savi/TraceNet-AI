import { apiClient } from './client';
import { ApiResponse, UserRole } from '../types/auth';

export interface DirectoryUser {
  id: string;
  username: string;
  fullName: string;
  role: UserRole;
}

export async function listDirectoryUsers(search?: string): Promise<DirectoryUser[]> {
  const res = await apiClient.get<ApiResponse<DirectoryUser[]>>('/users', {
    params: search?.trim() ? { search: search.trim() } : undefined,
  });
  if (!res.data.success || !res.data.data) {
    throw new Error(res.data.error?.message || 'Failed to load user directory');
  }
  return res.data.data;
}
