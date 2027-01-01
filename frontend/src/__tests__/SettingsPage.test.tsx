import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { SettingsPage } from '../pages/SettingsPage';
import { useAuthStore } from '../stores/authStore';
import { apiClient } from '../api/client';
import * as auditApi from '../api/audit';

vi.mock('../api/audit', () => ({
  listSystemAuditLogs: vi.fn(),
  listInvestigationAuditLogs: vi.fn(),
}));

function renderSettings() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <SettingsPage />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe('SettingsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(apiClient, 'get').mockResolvedValue({
      data: {
        success: true,
        data: {
          profile: 'local',
          telemetry: {
            database: 'H2 (PostgreSQL Mode)',
            databaseStatus: 'UP',
            schemaVersion: 'HIBERNATE-CREATE-DROP',
            security: 'Spring Security Stateless JWT',
          },
        },
      },
    });
  });

  it('restricts system-wide audit logs UI for ROLE_INVESTIGATOR', async () => {
    useAuthStore.getState().setAuth(
      {
        id: 'u-inv',
        username: 'inv1',
        email: 'inv1@tracenet.local',
        fullName: 'Investigator One',
        role: 'ROLE_INVESTIGATOR',
        createdAt: '2026-12-31T00:00:00Z',
      },
      'tok-inv'
    );

    renderSettings();

    expect(
      screen.getByText(/System-wide audit logs require ADMIN or AUDITOR role/i)
    ).toBeInTheDocument();
    expect(auditApi.listSystemAuditLogs).not.toHaveBeenCalled();
  });

  it('loads system-wide audit logs for ROLE_AUDITOR', async () => {
    vi.mocked(auditApi.listSystemAuditLogs).mockResolvedValue({
      items: [],
      page: 0,
      size: 20,
      totalElements: 0,
      totalPages: 0,
      first: true,
      last: true,
    });
    useAuthStore.getState().setAuth(
      {
        id: 'u-aud',
        username: 'aud1',
        email: 'aud1@tracenet.local',
        fullName: 'Auditor One',
        role: 'ROLE_AUDITOR',
        createdAt: '2026-12-31T00:00:00Z',
      },
      'tok-aud'
    );

    renderSettings();

    await waitFor(() => {
      expect(screen.getByText(/System-Wide Audit Logs/i)).toBeInTheDocument();
    });
    expect(auditApi.listSystemAuditLogs).toHaveBeenCalled();
  });
});
