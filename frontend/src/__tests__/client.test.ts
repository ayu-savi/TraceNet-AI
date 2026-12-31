import { describe, it, expect, beforeEach } from 'vitest';
import { AxiosError, AxiosHeaders, InternalAxiosRequestConfig } from 'axios';
import { apiClient, extractApiErrorMessage } from '../api/client';
import { useAuthStore } from '../stores/authStore';
import { User } from '../types/auth';

const sampleUser: User = {
  id: '00000000-0000-0000-0000-000000000002',
  username: 'lead',
  email: 'lead@tracenet.local',
  fullName: 'Lead User',
  role: 'ROLE_LEAD_INVESTIGATOR',
  createdAt: '2026-12-31T00:00:00Z',
};

describe('apiClient helpers and interceptors', () => {
  beforeEach(() => {
    localStorage.clear();
    useAuthStore.getState().logout();
  });

  it('extracts structured backend ApiResponse error message', () => {
    const err = new AxiosError(
      'Request failed with status code 401',
      'ERR_BAD_REQUEST',
      undefined,
      undefined,
      {
        status: 401,
        statusText: 'Unauthorized',
        headers: {},
        config: { headers: new AxiosHeaders() },
        data: { error: { code: 'UNAUTHORIZED', message: 'Session expired' } },
      }
    );

    expect(extractApiErrorMessage(err, 'Fallback')).toBe('Session expired');
    expect(extractApiErrorMessage(new Error('Boom'), 'Fallback')).toBe('Boom');
    expect(extractApiErrorMessage(null, 'Fallback')).toBe('Fallback');
  });

  it('clears auth state on 401 from protected endpoint without touching login errors', async () => {
    useAuthStore.getState().setAuth(sampleUser, 'active-token');

    const responseHandlers = (
      apiClient.interceptors.response as unknown as {
        handlers: Array<{ rejected: (err: AxiosError) => Promise<never> }>;
      }
    ).handlers;
    const rejected = responseHandlers[0].rejected;

    const login401 = new AxiosError(
      'Unauthorized',
      'ERR_BAD_REQUEST',
      { url: '/auth/login', headers: new AxiosHeaders() } as InternalAxiosRequestConfig,
      undefined,
      {
        status: 401,
        statusText: 'Unauthorized',
        headers: {},
        config: { url: '/auth/login', headers: new AxiosHeaders() } as InternalAxiosRequestConfig,
        data: {},
      }
    );
    await expect(rejected(login401)).rejects.toBe(login401);
    expect(useAuthStore.getState().isAuthenticated).toBe(true);

    const protected401 = new AxiosError(
      'Unauthorized',
      'ERR_BAD_REQUEST',
      { url: '/investigations', headers: new AxiosHeaders() } as InternalAxiosRequestConfig,
      undefined,
      {
        status: 401,
        statusText: 'Unauthorized',
        headers: {},
        config: { url: '/investigations', headers: new AxiosHeaders() } as InternalAxiosRequestConfig,
        data: {},
      }
    );
    await expect(rejected(protected401)).rejects.toBe(protected401);
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });
});
