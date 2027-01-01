import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  downloadEvidenceBlob,
  getEvidenceProvenance,
  listEvidence,
  retryEvidence,
  verifyEvidenceIntegrity,
} from '../../api/evidence';
import { extractApiErrorMessage } from '../../api/client';
import {
  EvidenceFileType,
  EvidenceIntegrityResponse,
  EvidenceResponse,
  EvidenceStatus,
} from '../../types/evidence';
import { EvidenceUploadZone } from './EvidenceUploadZone';
import {
  AlertTriangle,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  FileSearch,
  History,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';

interface EvidenceVaultTabProps {
  investigationId: string;
  onInspectEvents?: (evidenceId: string) => void;
}

const STATUS_BADGE_STYLES: Record<EvidenceStatus, string> = {
  UPLOADED: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30',
  PROCESSING: 'bg-gold-500/10 text-gold-400 border-gold-500/30',
  ANALYZED: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  FAILED: 'bg-rose-500/15 text-rose-400 border-rose-500/40',
  CORRUPTED_MISSING_PAYLOAD: 'bg-rose-500/20 text-rose-300 border-rose-500/50',
};

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const EvidenceVaultTab: React.FC<EvidenceVaultTabProps> = ({
  investigationId,
  onInspectEvents,
}) => {
  const queryClient = useQueryClient();
  const [page, setPage] = useState(0);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'' | EvidenceStatus>('');
  const [fileTypeFilter, setFileTypeFilter] = useState<'' | EvidenceFileType>('');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [verifyResults, setVerifyResults] = useState<Record<string, EvidenceIntegrityResponse>>({});
  const [actionError, setActionError] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [provenanceEvidenceId, setProvenanceEvidenceId] = useState<string | null>(null);
  const pageSize = 20;

  const { data, isLoading, isError, isFetching } = useQuery({
    queryKey: ['evidence', investigationId, { page, pageSize, search, statusFilter, fileTypeFilter }],
    queryFn: () =>
      listEvidence(investigationId, {
        page,
        size: pageSize,
        search: search.trim() || undefined,
        status: statusFilter || undefined,
        fileType: fileTypeFilter || undefined,
      }),
    refetchInterval: (query) => {
      const items = query.state.data?.items ?? [];
      const hasInFlight = items.some(
        (ev) => ev.status === 'UPLOADED' || ev.status === 'PROCESSING'
      );
      return hasInFlight ? 2500 : false;
    },
  });

  const retryMutation = useMutation({
    mutationFn: (evidenceId: string) => retryEvidence(investigationId, evidenceId),
    onSuccess: () => {
      setActionError(null);
      queryClient.invalidateQueries({ queryKey: ['evidence', investigationId] });
      queryClient.invalidateQueries({ queryKey: ['audit-logs', investigationId] });
    },
    onError: (err) => {
      setActionError(extractApiErrorMessage(err, 'Failed to queue evidence retry'));
    },
  });

  const {
    data: provenance,
    isLoading: provenanceLoading,
    isError: provenanceError,
  } = useQuery({
    queryKey: ['evidence-provenance', investigationId, provenanceEvidenceId],
    queryFn: () => getEvidenceProvenance(investigationId, provenanceEvidenceId as string),
    enabled: Boolean(provenanceEvidenceId),
  });

  const verifyMutation = useMutation({
    mutationFn: (evidenceId: string) => verifyEvidenceIntegrity(investigationId, evidenceId),
    onSuccess: (result) => {
      setActionError(null);
      setVerifyResults((prev) => ({ ...prev, [result.evidenceId]: result }));
      queryClient.invalidateQueries({ queryKey: ['evidence', investigationId] });
      queryClient.invalidateQueries({ queryKey: ['audit-logs', investigationId] });
      if (provenanceEvidenceId === result.evidenceId) {
        queryClient.invalidateQueries({
          queryKey: ['evidence-provenance', investigationId, result.evidenceId],
        });
      }
    },
    onError: (err) => {
      setActionError(extractApiErrorMessage(err, 'Integrity verification failed'));
    },
  });

  const hasInFlight = (data?.items ?? []).some(
    (ev) => ev.status === 'UPLOADED' || ev.status === 'PROCESSING'
  );

  const handleCopyHash = async (item: EvidenceResponse) => {
    try {
      await navigator.clipboard.writeText(item.sha256Hash);
      setCopiedId(item.id);
      window.setTimeout(() => setCopiedId((prev) => (prev === item.id ? null : prev)), 1800);
    } catch {
      // Clipboard API may be blocked in non-HTTPS contexts
    }
  };

  const handleDownload = async (item: EvidenceResponse) => {
    setActionError(null);
    setDownloadingId(item.id);
    try {
      const { blob, sha256Header } = await downloadEvidenceBlob(investigationId, item.id);
      if (sha256Header && sha256Header.toLowerCase() !== item.sha256Hash.toLowerCase()) {
        setActionError('Downloaded SHA-256 header did not match recorded evidence hash.');
        return;
      }
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = item.fileName;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      queryClient.invalidateQueries({ queryKey: ['audit-logs', investigationId] });
    } catch (err) {
      setActionError(extractApiErrorMessage(err, 'Failed to download evidence artifact'));
    } finally {
      setDownloadingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <EvidenceUploadZone
        investigationId={investigationId}
        onUploaded={() => {
          setPage(0);
          queryClient.invalidateQueries({ queryKey: ['evidence', investigationId] });
        }}
      />

      {actionError && (
        <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs font-mono text-rose-300 flex items-center justify-between gap-2">
          <div className="flex items-center space-x-2">
            <AlertTriangle className="w-4 h-4 flex-shrink-0" />
            <span>{actionError}</span>
          </div>
          <button
            type="button"
            onClick={() => setActionError(null)}
            className="text-rose-300 hover:text-rose-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-obsidian-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex items-center space-x-2">
            <FileSearch className="w-4 h-4 text-cyan-400" />
            <h3 className="text-xs font-mono font-semibold text-slate-200 uppercase tracking-wider">
              Stored Artifacts ({data?.totalElements ?? 0})
            </h3>
            {hasInFlight && (
              <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded bg-gold-500/10 border border-gold-500/30 text-[10px] font-mono text-gold-400">
                <RefreshCw className="w-2.5 h-2.5 animate-spin" />
                <span>POLLING</span>
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(0);
                }}
                placeholder="Search file, hash, source..."
                aria-label="Search evidence"
                className="pl-8 pr-3 py-1.5 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500 w-48"
              />
            </div>
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as '' | EvidenceStatus);
                setPage(0);
              }}
              aria-label="Filter evidence by status"
              className="px-2.5 py-1.5 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
            >
              <option value="">ALL STATUSES</option>
              <option value="UPLOADED">UPLOADED</option>
              <option value="PROCESSING">PROCESSING</option>
              <option value="ANALYZED">ANALYZED</option>
              <option value="FAILED">FAILED</option>
              <option value="CORRUPTED_MISSING_PAYLOAD">MISSING PAYLOAD</option>
            </select>
            <select
              value={fileTypeFilter}
              onChange={(e) => {
                setFileTypeFilter(e.target.value as '' | EvidenceFileType);
                setPage(0);
              }}
              aria-label="Filter evidence by file type"
              className="px-2.5 py-1.5 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
            >
              <option value="">ALL TYPES</option>
              <option value="CSV">CSV</option>
              <option value="JSON">JSON</option>
              <option value="SYSLOG">SYSLOG</option>
              <option value="AUTH_LOG">AUTH_LOG</option>
            </select>
            <button
              type="button"
              onClick={() => queryClient.invalidateQueries({ queryKey: ['evidence', investigationId] })}
              className="inline-flex items-center space-x-1.5 text-[11px] font-mono text-slate-400 hover:text-gold-400 transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-obsidian-950/80 border-b border-obsidian-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">File</th>
                <th className="py-3 px-4">Type</th>
                <th className="py-3 px-4 text-right">Size</th>
                <th className="py-3 px-4">SHA-256 / Integrity</th>
                <th className="py-3 px-4">Status / Progress</th>
                <th className="py-3 px-4 text-right">Events</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-obsidian-800 text-xs">
              {isLoading ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center font-mono text-slate-400">
                    Loading evidence vault…
                  </td>
                </tr>
              ) : isError ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center font-mono text-rose-400">
                    Failed to load evidence records.
                  </td>
                </tr>
              ) : data && data.items.length > 0 ? (
                data.items.map((ev) => {
                  const job = ev.latestJob;
                  const showProgress =
                    ev.status === 'UPLOADED' ||
                    ev.status === 'PROCESSING' ||
                    job?.status === 'PENDING' ||
                    job?.status === 'RUNNING';
                  const progress = job?.progressPercent ?? (ev.status === 'ANALYZED' ? 100 : 0);
                  const verify = verifyResults[ev.id];
                  const isVerifying =
                    verifyMutation.isPending && verifyMutation.variables === ev.id;

                  return (
                    <tr key={ev.id} className="hover:bg-obsidian-850/60 transition-colors">
                      <td className="py-3 px-4">
                        <div className="font-medium text-slate-100 truncate max-w-xs">
                          {ev.fileName}
                        </div>
                        {ev.sourceAttribution && (
                          <div className="text-[10px] font-mono text-slate-400 truncate max-w-xs">
                            Source: {ev.sourceAttribution}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-cyan-400 whitespace-nowrap">
                        {ev.fileType}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-300 text-right whitespace-nowrap">
                        {formatBytes(ev.fileSizeBytes)}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap space-y-1">
                        <button
                          type="button"
                          onClick={() => handleCopyHash(ev)}
                          title={ev.sha256Hash}
                          className="inline-flex items-center space-x-1.5 px-2 py-0.5 rounded bg-obsidian-950 border border-obsidian-800 hover:border-cyan-500/40 font-mono text-[11px] text-slate-300 transition-colors"
                        >
                          <span>{ev.sha256Hash.slice(0, 12)}…</span>
                          {copiedId === ev.id ? (
                            <Check className="w-3 h-3 text-emerald-400" />
                          ) : (
                            <Copy className="w-3 h-3 text-slate-400" />
                          )}
                        </button>
                        {verify && (
                          <div
                            title={verify.message}
                            className={`text-[10px] font-mono font-semibold ${
                              verify.verified ? 'text-emerald-400' : 'text-rose-400'
                            }`}
                          >
                            {verify.status} · {new Date(verify.verifiedAt).toLocaleTimeString()}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 min-w-[160px]">
                        <div className="flex items-center space-x-2">
                          <span
                            className={`inline-flex items-center px-2 py-0.5 rounded border text-[10px] font-mono font-semibold uppercase tracking-wide ${STATUS_BADGE_STYLES[ev.status]}`}
                          >
                            {ev.status.replace(/_/g, ' ')}
                          </span>
                          {job && showProgress && (
                            <span className="text-[10px] font-mono text-slate-400">
                              {job.stage} · {progress}%
                            </span>
                          )}
                        </div>
                        {showProgress && (
                          <div className="w-full h-1.5 bg-obsidian-950 rounded-full overflow-hidden mt-1.5 border border-obsidian-800">
                            <div
                              className="h-full bg-gold-500 transition-all duration-300"
                              style={{ width: `${Math.max(5, progress)}%` }}
                            />
                          </div>
                        )}
                        {job && job.retryCount > 0 && (
                          <div className="text-[10px] font-mono text-gold-400 mt-1">
                            Retry {job.retryCount}/{job.maxRetries}
                          </div>
                        )}
                        {ev.errorMessage && (
                          <div
                            className="text-[10px] font-mono text-rose-400 mt-1 truncate max-w-xs"
                            title={ev.errorMessage}
                          >
                            {ev.errorMessage}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right font-mono whitespace-nowrap">
                        {job ? (
                          <div className="space-y-0.5">
                            <button
                              type="button"
                              onClick={() => onInspectEvents?.(ev.id)}
                              className="text-emerald-400 hover:text-emerald-300 underline decoration-dotted"
                              title="View parsed events for this artifact"
                            >
                              {job.recordsProcessed} ok
                            </button>
                            {job.recordsFailed > 0 && (
                              <div className="text-[10px] text-gold-400">
                                {job.recordsFailed} skipped
                              </div>
                            )}
                          </div>
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center space-x-1">
                          {ev.status === 'FAILED' && (
                            <button
                              type="button"
                              onClick={() => retryMutation.mutate(ev.id)}
                              disabled={retryMutation.isPending && retryMutation.variables === ev.id}
                              title="Retry evidence processing"
                              aria-label="Retry processing"
                              className="p-1.5 rounded border border-gold-500/40 bg-gold-500/10 text-gold-400 hover:bg-gold-500/20 disabled:opacity-40 transition-colors"
                            >
                              <RotateCcw className="w-3.5 h-3.5" />
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => verifyMutation.mutate(ev.id)}
                            disabled={isVerifying}
                            title="Re-compute SHA-256 on disk and verify integrity"
                            className="p-1.5 rounded border border-obsidian-800 text-slate-300 hover:border-emerald-500/40 hover:text-emerald-400 disabled:opacity-40 transition-colors"
                          >
                            <ShieldCheck className={`w-3.5 h-3.5 ${isVerifying ? 'animate-pulse' : ''}`} />
                          </button>
                          <button
                            type="button"
                            onClick={() => setProvenanceEvidenceId(ev.id)}
                            title="Inspect provenance & audit history"
                            className="p-1.5 rounded border border-obsidian-800 text-slate-300 hover:border-gold-500/40 hover:text-gold-400 transition-colors"
                          >
                            <History className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDownload(ev)}
                            disabled={downloadingId === ev.id}
                            title="Download original untouched artifact"
                            className="p-1.5 rounded border border-obsidian-800 text-slate-300 hover:border-cyan-500/40 hover:text-cyan-400 disabled:opacity-40 transition-colors"
                          >
                            <Download className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={7} className="py-10 text-center font-mono text-slate-400">
                    No evidence artifacts uploaded yet. Drop a log file above to begin ingestion.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {data && data.totalPages > 1 && (
          <div className="px-4 py-3 border-t border-obsidian-800 bg-obsidian-950/60 flex items-center justify-between text-xs font-mono text-slate-400">
            <span>
              Page {data.page + 1} of {data.totalPages} · {data.totalElements} artifacts
            </span>
            <div className="flex items-center space-x-2">
              <button
                type="button"
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                disabled={data.first}
                className="p-1.5 rounded border border-obsidian-800 hover:border-gold-500/40 disabled:opacity-40"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => setPage((p) => p + 1)}
                disabled={data.last}
                className="p-1.5 rounded border border-obsidian-800 hover:border-gold-500/40 disabled:opacity-40"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Provenance Modal */}
      {provenanceEvidenceId && (
        <div
          className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Evidence provenance"
        >
          <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl w-full max-w-2xl max-h-[85vh] overflow-y-auto">
            <div className="px-5 py-4 border-b border-obsidian-800 flex items-center justify-between">
              <div className="flex items-center space-x-2 font-mono text-xs font-semibold text-gold-400 uppercase tracking-wider">
                <History className="w-4 h-4" />
                <span>Evidence Provenance &amp; Audit Trail</span>
              </div>
              <button
                type="button"
                onClick={() => setProvenanceEvidenceId(null)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-4 font-mono text-xs">
              {provenanceLoading ? (
                <div className="py-8 text-center text-slate-400">Loading provenance…</div>
              ) : provenanceError || !provenance ? (
                <div className="py-8 text-center text-rose-400">
                  Failed to load provenance record.
                </div>
              ) : (
                <>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="p-3 bg-obsidian-950/70 border border-obsidian-800 rounded-lg">
                      <div className="text-[10px] text-slate-400">FILE NAME</div>
                      <div className="text-slate-100 break-all">{provenance.fileName}</div>
                    </div>
                    <div className="p-3 bg-obsidian-950/70 border border-obsidian-800 rounded-lg">
                      <div className="text-[10px] text-slate-400">UPLOADED BY</div>
                      <div className="text-cyan-400">@{provenance.uploadedByUsername}</div>
                    </div>
                    <div className="p-3 bg-obsidian-950/70 border border-obsidian-800 rounded-lg sm:col-span-2">
                      <div className="text-[10px] text-slate-400">SHA-256 CHECKSUM</div>
                      <div className="text-emerald-400 break-all">{provenance.sha256Hash}</div>
                    </div>
                    <div className="p-3 bg-obsidian-950/70 border border-obsidian-800 rounded-lg sm:col-span-2">
                      <div className="text-[10px] text-slate-400">CAS STORAGE PATH</div>
                      <div className="text-slate-300 break-all">{provenance.storagePath}</div>
                    </div>
                    <div className="p-3 bg-obsidian-950/70 border border-obsidian-800 rounded-lg">
                      <div className="text-[10px] text-slate-400">EXTRACTED EVENTS</div>
                      <div className="text-slate-100">{provenance.extractedEventCount}</div>
                    </div>
                    <div className="p-3 bg-obsidian-950/70 border border-obsidian-800 rounded-lg">
                      <div className="text-[10px] text-slate-400">UPLOADED AT (UTC)</div>
                      <div className="text-slate-200">
                        {new Date(provenance.uploadedAt).toISOString()}
                      </div>
                    </div>
                  </div>

                  <div className="space-y-2">
                    <div className="text-[11px] text-slate-300 font-semibold uppercase tracking-wider">
                      Recent Audit Entries ({provenance.recentAuditEntries.length})
                    </div>
                    {provenance.recentAuditEntries.length > 0 ? (
                      <div className="space-y-2">
                        {provenance.recentAuditEntries.map((entry) => (
                          <div
                            key={entry.id}
                            className="p-2.5 bg-obsidian-950/70 border border-obsidian-800 rounded-lg flex items-center justify-between gap-2 text-[11px]"
                          >
                            <div className="min-w-0">
                              <span className="text-gold-400 font-semibold">{entry.action}</span>
                              <span className="text-slate-400 ml-2">
                                by {entry.username ? `@${entry.username}` : 'system'}
                              </span>
                            </div>
                            <span className="text-slate-500 whitespace-nowrap">
                              {new Date(entry.createdAt).toLocaleString()}
                            </span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="text-slate-400 py-3">
                        No audit entries recorded for this artifact yet.
                      </div>
                    )}
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
