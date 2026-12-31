import { describe, it, expect, beforeEach } from 'vitest';
import { readStoredUser, useAuthStore } from '../stores/authStore';
import { User } from '../types/auth';

const sampleUser: User = {
  id: '00000000-0000-0000-0000-000000000001',
  username: 'analyst',
  email: 'analyst@tracenet.local',
  fullName: 'Test Analyst',
  role: 'ROLE_INVESTIGATOR',
  createdAt: '2026-12-31T00:00:00Z',
};

describe('authStore', () => {
  beforeEach(() => {
    localStorage.clear();
    useAuthStore.getState().logout();
  });

  it('persists and clears user session on setAuth and logout', () => {
    useAuthStore.getState().setAuth(sampleUser, 'jwt-token-123');

    expect(useAuthStore.getState().isAuthenticated).toBe(true);
    expect(useAuthStore.getState().isBootstrapping).toBe(false);
    expect(useAuthStore.getState().user?.username).toBe('analyst');
    expect(localStorage.getItem('tracenet_token')).toBe('jwt-token-123');

    useAuthStore.getState().logout();

    expect(useAuthStore.getState().isAuthenticated).toBe(false);
    expect(useAuthStore.getState().user).toBeNull();
    expect(localStorage.getItem('tracenet_token')).toBeNull();
    expect(localStorage.getItem('tracenet_user')).toBeNull();
  });

  it('handles corrupted localStorage JSON gracefully without throwing', () => {
    localStorage.setItem('tracenet_user', '{not-valid-json');

    expect(readStoredUser()).toBeNull();
    expect(localStorage.getItem('tracenet_user')).toBeNull();
  });

  it('rejects incomplete stored user payloads', () => {
    localStorage.setItem('tracenet_user', JSON.stringify({ username: 'incomplete' }));

    expect(readStoredUser()).toBeNull();
    expect(localStorage.getItem('tracenet_user')).toBeNull();
  });
});
