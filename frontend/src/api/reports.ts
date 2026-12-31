import { apiClient } from './client';
import { ApiResponse } from '../types/auth';
import { GenerateReportRequest, ReportResponse } from '../types/report';

function unwrap<T>(envelope: ApiResponse<T>, fallbackMessage: string): T {
  if (!envelope.success || envelope.data === null) {
    throw new Error(envelope.error?.message || fallbackMessage);
  }
  return envelope.data;
}

export async function generateReport(
  investigationId: string,
  payload: GenerateReportRequest
): Promise<ReportResponse> {
  const res = await apiClient.post<ApiResponse<ReportResponse>>(
    `/investigations/${investigationId}/reports/generate`,
    payload
  );
  return unwrap(res.data, 'Failed to generate forensic PDF report');
}

export async function listReports(investigationId: string): Promise<ReportResponse[]> {
  const res = await apiClient.get<ApiResponse<ReportResponse[]>>(
    `/investigations/${investigationId}/reports`
  );
  return unwrap(res.data, 'Failed to load forensic reports');
}

export interface DownloadedPdf {
  blob: Blob;
  sha256Header: string | null;
  fileName: string;
}

export async function downloadReport(
  investigationId: string,
  report: ReportResponse
): Promise<DownloadedPdf> {
  const res = await apiClient.get<Blob>(
    `/investigations/${investigationId}/reports/${report.id}/download`,
    { responseType: 'blob' }
  );
  const sha256Header = (res.headers['x-content-sha256'] as string | undefined) ?? null;
  const safeName = report.title.replace(/[^A-Za-z0-9._-]/g, '_') + '.pdf';
  return {
    blob: res.data,
    sha256Header,
    fileName: safeName,
  };
}
