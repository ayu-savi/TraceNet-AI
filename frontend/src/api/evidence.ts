import { apiClient } from './client';
import { ApiResponse } from '../types/auth';
import { PagedResponse } from '../types/investigation';
import {
  EvidenceIntegrityResponse,
  EvidenceProvenanceResponse,
  EvidenceResponse,
  ForensicEventResponse,
  ListEventsParams,
  ListEvidenceParams,
  ProcessingJobResponse,
  UploadEvidencePayload,
} from '../types/evidence';

function unwrap<T>(envelope: ApiResponse<T>, fallbackMessage: string): T {
  if (!envelope.success || envelope.data === null) {
    throw new Error(envelope.error?.message || fallbackMessage);
  }
  return envelope.data;
}

export async function uploadEvidence(
  investigationId: string,
  payload: UploadEvidencePayload,
  onProgress?: (percent: number) => void
): Promise<EvidenceResponse> {
  const formData = new FormData();
  formData.append('file', payload.file);
  if (payload.fileType) {
    formData.append('fileType', payload.fileType);
  }
  if (payload.sourceAttribution?.trim()) {
    formData.append('sourceAttribution', payload.sourceAttribution.trim());
  }
  if (payload.description?.trim()) {
    formData.append('description', payload.description.trim());
  }

  const res = await apiClient.post<ApiResponse<EvidenceResponse>>(
    `/investigations/${investigationId}/evidence`,
    formData,
    {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
      onUploadProgress: (event) => {
        if (onProgress && event.total && event.total > 0) {
          onProgress(Math.min(100, Math.round((event.loaded * 100) / event.total)));
        }
      },
    }
  );
  return unwrap(res.data, 'Failed to upload evidence file');
}

export async function listEvidence(
  investigationId: string,
  params: ListEvidenceParams = {}
): Promise<PagedResponse<EvidenceResponse>> {
  const res = await apiClient.get<ApiResponse<PagedResponse<EvidenceResponse>>>(
    `/investigations/${investigationId}/evidence`,
    { params }
  );
  return unwrap(res.data, 'Failed to load evidence vault');
}

export async function retryEvidence(
  investigationId: string,
  evidenceId: string
): Promise<EvidenceResponse> {
  const res = await apiClient.post<ApiResponse<EvidenceResponse>>(
    `/investigations/${investigationId}/evidence/${evidenceId}/retry`
  );
  return unwrap(res.data, 'Failed to retry evidence processing');
}

export async function getEvidence(
  investigationId: string,
  evidenceId: string
): Promise<EvidenceResponse> {
  const res = await apiClient.get<ApiResponse<EvidenceResponse>>(
    `/investigations/${investigationId}/evidence/${evidenceId}`
  );
  return unwrap(res.data, 'Failed to load evidence record');
}

export async function listEvidenceJobs(
  investigationId: string,
  evidenceId: string
): Promise<ProcessingJobResponse[]> {
  const res = await apiClient.get<ApiResponse<ProcessingJobResponse[]>>(
    `/investigations/${investigationId}/evidence/${evidenceId}/jobs`
  );
  return unwrap(res.data, 'Failed to load processing jobs');
}

export async function listEvents(
  investigationId: string,
  params: ListEventsParams = {}
): Promise<PagedResponse<ForensicEventResponse>> {
  const res = await apiClient.get<ApiResponse<PagedResponse<ForensicEventResponse>>>(
    `/investigations/${investigationId}/events`,
    { params }
  );
  return unwrap(res.data, 'Failed to load parsed forensic events');
}

export async function getEvent(
  investigationId: string,
  eventId: string
): Promise<ForensicEventResponse> {
  const res = await apiClient.get<ApiResponse<ForensicEventResponse>>(
    `/investigations/${investigationId}/events/${eventId}`
  );
  return unwrap(res.data, 'Failed to load forensic event');
}

export async function verifyEvidenceIntegrity(
  investigationId: string,
  evidenceId: string
): Promise<EvidenceIntegrityResponse> {
  const res = await apiClient.post<ApiResponse<EvidenceIntegrityResponse>>(
    `/investigations/${investigationId}/evidence/${evidenceId}/verify`
  );
  return unwrap(res.data, 'Failed to verify evidence integrity');
}

export async function getEvidenceProvenance(
  investigationId: string,
  evidenceId: string
): Promise<EvidenceProvenanceResponse> {
  const res = await apiClient.get<ApiResponse<EvidenceProvenanceResponse>>(
    `/investigations/${investigationId}/evidence/${evidenceId}/provenance`
  );
  return unwrap(res.data, 'Failed to load evidence provenance');
}

export async function downloadEvidenceBlob(
  investigationId: string,
  evidenceId: string
): Promise<{ blob: Blob; sha256Header: string | null }> {
  const res = await apiClient.get<Blob>(
    `/investigations/${investigationId}/evidence/${evidenceId}/download`,
    { responseType: 'blob' }
  );
  const sha256Header = (res.headers['x-content-sha256'] as string | undefined) ?? null;
  return { blob: res.data, sha256Header };
}
