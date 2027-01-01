import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuditLogsTable } from '../components/audit/AuditLogsTable';
import * as auditApi from '../api/audit';

vi.mock('../api/audit', () => ({
  listSystemAuditLogs: vi.fn(),
  listInvestigationAuditLogs: vi.fn(),
}));

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

describe('AuditLogsTable', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders audit entries and expands JSON details safely', async () => {
    vi.mocked(auditApi.listInvestigationAuditLogs).mockResolvedValue({
      items: [
        {
          id: 'log-1',
          userId: 'u-1',
          username: 'alice',
          investigationId: 'case-1',
          action: 'EVIDENCE_INTEGRITY_VERIFIED',
          resourceType: 'EVIDENCE',
          resourceId: 'ev-12345678-90ab',
          ipAddress: '127.0.0.1',
          userAgent: 'Vitest',
          details: '{"verificationStatus":"VERIFIED"}',
          createdAt: '2026-12-31T10:00:00Z',
        },
      ],
      page: 0,
      size: 20,
      totalElements: 1,
      totalPages: 1,
      first: true,
      last: true,
    });

    renderWithQuery(<AuditLogsTable investigationId="case-1" title="Case Audit Trail" />);

    await waitFor(() => {
      expect(screen.getByText('EVIDENCE_INTEGRITY_VERIFIED')).toBeInTheDocument();
    });
    expect(screen.getByText('@alice')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Inspect/i }));
    expect(screen.getByText(/"verificationStatus": "VERIFIED"/)).toBeInTheDocument();
  });

  it('renders empty and error states cleanly', async () => {
    vi.mocked(auditApi.listSystemAuditLogs).mockResolvedValueOnce({
      items: [],
      page: 0,
      size: 20,
      totalElements: 0,
      totalPages: 0,
      first: true,
      last: true,
    });

    const { unmount } = renderWithQuery(<AuditLogsTable />);
    await waitFor(() => {
      expect(screen.getByText(/No audit events match/i)).toBeInTheDocument();
    });
    unmount();

    vi.mocked(auditApi.listSystemAuditLogs).mockRejectedValueOnce(new Error('Forbidden'));
    renderWithQuery(<AuditLogsTable />);
    await waitFor(() => {
      expect(screen.getByText(/Failed to load audit logs/i)).toBeInTheDocument();
    });
  });
});
