export type EvidenceFileType = 'CSV' | 'JSON' | 'SYSLOG' | 'APACHE_LOG' | 'AUTH_LOG';

export type EvidenceStatus =
  | 'UPLOADED'
  | 'PROCESSING'
  | 'ANALYZED'
  | 'FAILED'
  | 'CORRUPTED_MISSING_PAYLOAD';

export type JobStage =
  | 'PENDING'
  | 'PARSING'
  | 'EXTRACTING'
  | 'CORRELATING'
  | 'ANALYZING'
  | 'FINALIZING'
  | 'COMPLETED';

export type JobStatus = 'PENDING' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';

export type EventCategory =
  | 'AUTHENTICATION'
  | 'NETWORK'
  | 'DNS'
  | 'WEB'
  | 'ENDPOINT'
  | 'SYSTEM';

export type EventSeverity = 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type EventOutcome = 'SUCCESS' | 'FAILURE' | 'BLOCKED' | 'UNKNOWN';

export interface ProcessingJobResponse {
  id: string;
  evidenceId: string;
  stage: JobStage;
  status: JobStatus;
  progressPercent: number;
  recordsProcessed: number;
  recordsFailed: number;
  retryCount: number;
  maxRetries: number;
  errorMessage: string | null;
  startedAt: string | null;
  completedAt: string | null;
}

export interface ListEvidenceParams {
  status?: EvidenceStatus;
  fileType?: EvidenceFileType;
  search?: string;
  page?: number;
  size?: number;
}

export interface EvidenceResponse {
  id: string;
  investigationId: string;
  fileName: string;
  fileSizeBytes: number;
  fileType: EvidenceFileType;
  sha256Hash: string;
  sourceAttribution: string | null;
  description: string | null;
  status: EvidenceStatus;
  errorMessage: string | null;
  uploadedById: string;
  uploadedAt: string;
  latestJob: ProcessingJobResponse | null;
}

export interface ForensicEventResponse {
  id: string;
  evidenceId: string;
  timestampUtc: string;
  eventType: string;
  category: EventCategory;
  severity: EventSeverity;
  outcome: EventOutcome;
  sourceIp: string | null;
  destinationIp: string | null;
  username: string | null;
  hostname: string | null;
  domain: string | null;
  action: string | null;
  parserName: string;
  rawRecordNumber: number;
  eventFingerprint: string;
  rawPayload: string;
  parsedAttributes: string;
}

export interface UploadEvidencePayload {
  file: File;
  fileType?: EvidenceFileType;
  sourceAttribution?: string;
  description?: string;
}

import { AuditLogEntry } from './audit';

export interface EvidenceIntegrityResponse {
  evidenceId: string;
  investigationId: string;
  fileName: string;
  status: string;
  verified: boolean;
  expectedSha256: string;
  actualSha256: string | null;
  fileSizeBytes: number | null;
  readOnly: boolean;
  storagePath: string;
  message: string;
  verifiedAt: string;
}

export interface EvidenceProvenanceResponse {
  evidenceId: string;
  investigationId: string;
  fileName: string;
  fileSizeBytes: number;
  fileType: EvidenceFileType;
  mimeType: string | null;
  sha256Hash: string;
  storagePath: string;
  sourceAttribution: string | null;
  description: string | null;
  status: EvidenceStatus;
  uploadedById: string;
  uploadedByUsername: string;
  uploadedAt: string;
  extractedEventCount: number;
  latestJob: ProcessingJobResponse | null;
  recentAuditEntries: AuditLogEntry[];
}

export interface ListEventsParams {
  evidenceId?: string;
  category?: EventCategory;
  severity?: EventSeverity;
  search?: string;
  page?: number;
  size?: number;
}
