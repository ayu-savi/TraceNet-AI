import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { listEvidence } from '../../api/evidence';
import { EvidenceResponse, EvidenceStatus } from '../../types/evidence';
import { EvidenceUploadZone } from './EvidenceUploadZone';
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  FileSearch,
  RefreshCw,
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
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const pageSize = 20;

  const { data, isLoading, isError, isFetching } = useQuery({
    queryKey: ['evidence', investigationId, page, pageSize],
    queryFn: () => listEvidence(investigationId, page, pageSize),
    refetchInterval: (query) => {
      const items = query.state.data?.items ?? [];
      const hasInFlight = items.some(
        (ev) => ev.status === 'UPLOADED' || ev.status === 'PROCESSING'
      );
      return hasInFlight ? 2500 : false;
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

  return (
    <div className="space-y-6">
      <EvidenceUploadZone
        investigationId={investigationId}
        onUploaded={() => {
          setPage(0);
          queryClient.invalidateQueries({ queryKey: ['evidence', investigationId] });
        }}
      />

      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-obsidian-800 flex items-center justify-between">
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
          <button
            type="button"
            onClick={() => queryClient.invalidateQueries({ queryKey: ['evidence', investigationId] })}
            className="inline-flex items-center space-x-1.5 text-[11px] font-mono text-slate-400 hover:text-gold-400 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-obsidian-950/80 border-b border-obsidian-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">File</th>
                <th className="py-3 px-4">Type</th>
                <th className="py-3 px-4 text-right">Size</th>
                <th className="py-3 px-4">SHA-256</th>
                <th className="py-3 px-4">Status / Progress</th>
                <th className="py-3 px-4 text-right">Events</th>
                <th className="py-3 px-4 text-right">Uploaded</th>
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
                      <td className="py-3 px-4 whitespace-nowrap">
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
                      </td>
                      <td className="py-3 px-4 min-w-[180px]">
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
                        {ev.errorMessage && (
                          <div className="text-[10px] font-mono text-rose-400 mt-1 truncate max-w-xs" title={ev.errorMessage}>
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
                      <td className="py-3 px-4 font-mono text-slate-400 text-right whitespace-nowrap">
                        {new Date(ev.uploadedAt).toLocaleString()}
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
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                disabled={data.first}
                className="p-1.5 rounded border border-obsidian-800 hover:border-gold-500/40 disabled:opacity-40"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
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
    </div>
  );
};
