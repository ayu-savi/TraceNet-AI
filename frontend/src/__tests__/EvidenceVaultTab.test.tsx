import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { EvidenceVaultTab } from '../components/evidence/EvidenceVaultTab';
import * as evidenceApi from '../api/evidence';

vi.mock('../api/evidence', () => ({
  listEvidence: vi.fn(),
  uploadEvidence: vi.fn(),
  retryEvidence: vi.fn(),
  verifyEvidenceIntegrity: vi.fn(),
  getEvidenceProvenance: vi.fn(),
  downloadEvidenceBlob: vi.fn(),
}));

function renderVault() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <EvidenceVaultTab investigationId="case-1" />
    </QueryClientProvider>
  );
}

describe('EvidenceVaultTab', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('displays retry badge and triggers retry API on FAILED evidence', async () => {
    const failedItem = {
      id: 'ev-fail',
      investigationId: 'case-1',
      fileName: 'bad_stream.jsonl',
      fileSizeBytes: 2048,
      fileType: 'JSON' as const,
      sha256Hash: 'a'.repeat(64),
      sourceAttribution: 'edge-01',
      description: null,
      status: 'FAILED' as const,
      errorMessage: 'Malformed record threshold exceeded',
      uploadedById: 'u-1',
      uploadedAt: '2026-12-31T10:00:00Z',
      latestJob: {
        id: 'job-1',
        evidenceId: 'ev-fail',
        stage: 'PARSING' as const,
        status: 'FAILED' as const,
        progressPercent: 25,
        recordsProcessed: 100,
        recordsFailed: 600,
        retryCount: 3,
        maxRetries: 3,
        errorMessage: 'Malformed record threshold exceeded',
        startedAt: '2026-12-31T10:00:00Z',
        completedAt: '2026-12-31T10:00:05Z',
      },
    };

    vi.mocked(evidenceApi.listEvidence).mockResolvedValue({
      items: [failedItem],
      page: 0,
      size: 20,
      totalElements: 1,
      totalPages: 1,
      first: true,
      last: true,
    });
    vi.mocked(evidenceApi.retryEvidence).mockResolvedValue({
      ...failedItem,
      status: 'UPLOADED',
    });

    renderVault();

    await waitFor(() => {
      expect(screen.getByText('bad_stream.jsonl')).toBeInTheDocument();
    });
    expect(screen.getByText('Retry 3/3')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Retry processing/i }));
    await waitFor(() => {
      expect(evidenceApi.retryEvidence).toHaveBeenCalledWith('case-1', 'ev-fail');
    });
  });

  it('passes status filter to backend API', async () => {
    vi.mocked(evidenceApi.listEvidence).mockResolvedValue({
      items: [],
      page: 0,
      size: 20,
      totalElements: 0,
      totalPages: 0,
      first: true,
      last: true,
    });

    renderVault();

    await waitFor(() => {
      expect(evidenceApi.listEvidence).toHaveBeenCalled();
    });

    fireEvent.change(screen.getByLabelText('Filter evidence by status'), {
      target: { value: 'FAILED' },
    });

    await waitFor(() => {
      expect(evidenceApi.listEvidence).toHaveBeenLastCalledWith('case-1', {
        page: 0,
        size: 20,
        search: undefined,
        status: 'FAILED',
        fileType: undefined,
      });
    });
  });
});
