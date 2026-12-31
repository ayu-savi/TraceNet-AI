export type ReportType = 'EXECUTIVE_SUMMARY' | 'FULL_FORENSIC';

export interface ReportResponse {
  id: string;
  investigationId: string;
  title: string;
  reportType: ReportType;
  sha256Hash: string;
  fileSizeBytes: number;
  generatedById: string;
  generatedAt: string;
}

export interface GenerateReportRequest {
  reportType: ReportType;
  title?: string;
}
