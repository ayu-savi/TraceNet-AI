import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { getEntity, listEntities, runAnalysisPass } from '../../api/entities';
import { AnalysisSummaryResponse, EntityType } from '../../types/entity';
import { RelationshipsTable } from './RelationshipsTable';
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Fingerprint,
  GitBranch,
  Play,
  RefreshCw,
  Search,
  X,
} from 'lucide-react';

interface EntitiesTabProps {
  investigationId: string;
}

const ENTITY_TYPE_PILLS: Array<{ value: '' | EntityType; label: string }> = [
  { value: '', label: 'ALL' },
  { value: 'IP_ADDRESS', label: 'IP' },
  { value: 'DOMAIN', label: 'DOMAIN' },
  { value: 'USER_ACCOUNT', label: 'USER' },
  { value: 'HOSTNAME', label: 'HOST' },
  { value: 'EMAIL_ADDRESS', label: 'EMAIL' },
  { value: 'FILE_HASH', label: 'HASH' },
  { value: 'URL', label: 'URL' },
];

const TYPE_BADGE_STYLES: Record<EntityType, string> = {
  IP_ADDRESS: 'bg-pulse-400/10 text-pulse-300 border-pulse-400/30',
  DOMAIN: 'bg-signal-400/10 text-signal-300 border-signal-400/30',
  USER_ACCOUNT: 'bg-mint-500/10 text-mint-300 border-mint-500/30',
  HOSTNAME: 'bg-iris-400/10 text-iris-300 border-iris-400/30',
  EMAIL_ADDRESS: 'bg-pulse-300/10 text-pulse-300 border-pulse-300/25',
  FILE_HASH: 'bg-crimson-500/15 text-crimson-300 border-crimson-500/35',
  URL: 'bg-flare-400/10 text-flare-300 border-flare-400/35',
};

function formatJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function riskBadgeClass(score: number): string {
  if (score >= 70) return 'bg-crimson-500/15 text-crimson-300 border-crimson-500/40';
  if (score >= 40) return 'bg-flare-400/15 text-flare-300 border-flare-400/35';
  return 'bg-carbon-800 text-ink-300 border-line-strong';
}

export const EntitiesTab: React.FC<EntitiesTabProps> = ({ investigationId }) => {
  const queryClient = useQueryClient();

  const [viewMode, setViewMode] = useState<'entities' | 'relationships'>('entities');
  const [entityType, setEntityType] = useState<'' | EntityType>('');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(0);
  const [selectedEntityId, setSelectedEntityId] = useState<string | null>(null);
  const [lastSummary, setLastSummary] = useState<AnalysisSummaryResponse | null>(null);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const pageSize = 25;

  const analysisMutation = useMutation({
    mutationFn: () => runAnalysisPass(investigationId),
    onSuccess: (summary) => {
      setLastSummary(summary);
      setAnalysisError(null);
      queryClient.invalidateQueries({ queryKey: ['entities', investigationId] });
      queryClient.invalidateQueries({ queryKey: ['relationships', investigationId] });
      queryClient.invalidateQueries({ queryKey: ['entity-detail', investigationId] });
    },
    onError: (err: Error) => {
      setAnalysisError(err.message || 'Analysis pass failed.');
    },
  });

  const { data, isLoading, isError } = useQuery({
    queryKey: ['entities', investigationId, { entityType, search, page, pageSize }],
    queryFn: () =>
      listEntities(investigationId, {
        entityType: entityType || undefined,
        search: search.trim() || undefined,
        page,
        size: pageSize,
      }),
    enabled: viewMode === 'entities',
  });

  const { data: entityDetail, isLoading: detailLoading } = useQuery({
    queryKey: ['entity-detail', investigationId, selectedEntityId],
    queryFn: () => getEntity(investigationId, selectedEntityId as string),
    enabled: Boolean(selectedEntityId),
  });

  return (
    <div className="space-y-5">
      {/* Header Bar + Run Analysis Pass */}
      <div className="tn-panel p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-base font-semibold text-ink-100 flex items-center gap-2">
            <Fingerprint className="w-4 h-4 text-pulse-400" />
            <span>Entity Intelligence &amp; Correlation</span>
          </h2>
          <p className="text-xs text-ink-400 mt-1">
            Extract canonical IOCs from ingested events and evaluate deterministic correlation rules
            (R-AUTH-001, R-AUTH-002, R-NET-001, R-PIVOT-001).
          </p>
        </div>

        <button
          type="button"
          onClick={() => analysisMutation.mutate()}
          disabled={analysisMutation.isPending}
          className="tn-btn-primary flex-shrink-0"
        >
          {analysisMutation.isPending ? (
            <>
              <RefreshCw className="w-4 h-4 animate-spin" />
              <span>Analyzing…</span>
            </>
          ) : (
            <>
              <Play className="w-4 h-4" />
              <span>Run Analysis Pass</span>
            </>
          )}
        </button>
      </div>

      {lastSummary && (
        <div className="p-3.5 rounded-xl border bg-mint-500/10 border-mint-500/30 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-mint-300">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-mint-400 flex-shrink-0" />
            <span>
              Analysis pass complete: <strong>{lastSummary.eventsAnalyzed}</strong> events ·{' '}
              <strong>{lastSummary.entitiesUpserted}</strong> entities ·{' '}
              <strong>{lastSummary.relationshipsCorrelated}</strong> correlations ·{' '}
              <strong>{lastSummary.observationGroupsCreated}</strong> observation groups.
            </span>
          </div>
          <button
            type="button"
            onClick={() => setLastSummary(null)}
            className="text-mint-300/70 hover:text-mint-200"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {analysisError && (
        <div className="p-3.5 rounded-xl border bg-crimson-500/10 border-crimson-500/35 flex items-center gap-2 text-xs font-mono text-crimson-300">
          <AlertCircle className="w-4 h-4 flex-shrink-0" />
          <span>{analysisError}</span>
        </div>
      )}

      {/* Sub-view Toggle */}
      <div className="inline-flex items-center gap-1 p-1 rounded-xl bg-carbon-925 border border-line-subtle">
        <button
          type="button"
          onClick={() => setViewMode('entities')}
          className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors ${
            viewMode === 'entities'
              ? 'bg-pulse-400/15 text-pulse-300 border border-pulse-400/35'
              : 'text-ink-400 hover:text-ink-100 border border-transparent'
          }`}
        >
          <Fingerprint className="w-3.5 h-3.5" />
          <span>Canonical Entities</span>
        </button>
        <button
          type="button"
          onClick={() => setViewMode('relationships')}
          className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors ${
            viewMode === 'relationships'
              ? 'bg-pulse-400/15 text-pulse-300 border border-pulse-400/35'
              : 'text-ink-400 hover:text-ink-100 border border-transparent'
          }`}
        >
          <GitBranch className="w-3.5 h-3.5" />
          <span>Correlated Relationships</span>
        </button>
      </div>

      {viewMode === 'relationships' ? (
        <RelationshipsTable investigationId={investigationId} />
      ) : (
        <div className="space-y-4">
          {/* Category Pills + Search */}
          <div className="tn-panel p-4 space-y-3">
            <div className="flex flex-wrap gap-2">
              {ENTITY_TYPE_PILLS.map((pill) => {
                const active = entityType === pill.value;
                return (
                  <button
                    key={pill.label}
                    type="button"
                    onClick={() => {
                      setEntityType(pill.value);
                      setPage(0);
                    }}
                    className={`px-3 py-1 rounded-full text-[11px] font-mono border transition-colors ${
                      active
                        ? 'bg-pulse-400/15 text-pulse-300 border-pulse-400/40 font-semibold'
                        : 'bg-carbon-925 text-ink-400 border-line-subtle hover:text-ink-100 hover:border-line-strong'
                    }`}
                  >
                    {pill.label}
                  </button>
                );
              })}
            </div>

            <div className="relative">
              <Search className="w-4 h-4 text-ink-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(0);
                }}
                placeholder="Search normalized value or display name…"
                className="tn-input pl-10"
              />
            </div>
          </div>

          {/* Entities Table */}
          <div className="tn-panel overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="tn-table-head">
                    <th className="py-3 px-4">Type</th>
                    <th className="py-3 px-4">Normalized Value</th>
                    <th className="py-3 px-4">Display Name</th>
                    <th className="py-3 px-4 text-right">Occurrences</th>
                    <th className="py-3 px-4 text-right">Risk</th>
                    <th className="py-3 px-4">First / Last Seen (UTC)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line-subtle text-xs">
                  {isLoading ? (
                    <tr>
                      <td colSpan={6} className="py-10 text-center font-mono text-ink-400">
                        Loading entities…
                      </td>
                    </tr>
                  ) : isError ? (
                    <tr>
                      <td colSpan={6} className="py-10 text-center font-mono text-crimson-300">
                        Failed to load entities.
                      </td>
                    </tr>
                  ) : data && data.items.length > 0 ? (
                    data.items.map((entity) => (
                      <tr
                        key={entity.id}
                        onClick={() => setSelectedEntityId(entity.id)}
                        className="hover:bg-carbon-850/80 cursor-pointer transition-colors"
                      >
                        <td className="py-3 px-4 whitespace-nowrap">
                          <span
                            className={`inline-flex px-2 py-0.5 rounded-md border text-[10px] font-mono font-semibold uppercase ${TYPE_BADGE_STYLES[entity.entityType]}`}
                          >
                            {entity.entityType.replace('_', ' ')}
                          </span>
                        </td>
                        <td className="py-3 px-4 font-mono text-ink-100 max-w-xs truncate">
                          {entity.normalizedValue}
                        </td>
                        <td className="py-3 px-4 text-ink-300 max-w-xs truncate">
                          {entity.displayName}
                        </td>
                        <td className="py-3 px-4 font-mono text-signal-300 text-right">
                          {entity.occurrenceCount}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <span
                            className={`inline-flex px-2 py-0.5 rounded-md border text-[10px] font-mono font-semibold ${riskBadgeClass(entity.riskScore)}`}
                          >
                            {entity.riskScore}
                          </span>
                        </td>
                        <td className="py-3 px-4 font-mono text-[11px] text-ink-500 whitespace-nowrap">
                          {entity.firstSeenUtc
                            ? new Date(entity.firstSeenUtc).toISOString().replace('T', ' ').slice(0, 19)
                            : '—'}
                          {' → '}
                          {entity.lastSeenUtc
                            ? new Date(entity.lastSeenUtc).toISOString().replace('T', ' ').slice(0, 19)
                            : '—'}
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={6} className="py-10 text-center font-mono text-ink-400">
                        No entities extracted yet. Click “Run Analysis Pass” after uploading evidence.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {data && data.totalPages > 1 && (
              <div className="px-4 py-3 border-t border-line-subtle bg-carbon-925/70 flex items-center justify-between text-xs font-mono text-ink-400">
                <span>
                  Page {data.page + 1} of {data.totalPages} · {data.totalElements} entities
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                    disabled={data.first}
                    className="tn-btn-icon"
                    aria-label="Previous page"
                  >
                    <ChevronLeft className="w-4 h-4" />
                  </button>
                  <button
                    type="button"
                    onClick={() => setPage((p) => p + 1)}
                    disabled={data.last}
                    className="tn-btn-icon"
                    aria-label="Next page"
                  >
                    <ChevronRight className="w-4 h-4" />
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Entity Detail Slide-Over */}
      {selectedEntityId && (
        <div
          onClick={() => setSelectedEntityId(null)}
          className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm animate-fade-in"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-xl h-full bg-carbon-900 border-l border-line-strong flex flex-col shadow-modal overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-line-subtle bg-carbon-925/70 flex items-center justify-between">
              <div className="min-w-0">
                <div className="tn-section-label">Entity Profile</div>
                <div className="font-mono text-sm font-semibold text-ink-100 truncate">
                  {entityDetail?.normalizedValue || 'Loading…'}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEntityId(null)}
                className="tn-btn-icon"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-5 font-mono text-xs flex-1">
              {detailLoading || !entityDetail ? (
                <div className="py-10 text-center text-ink-400">Loading entity profile…</div>
              ) : (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`px-2 py-0.5 rounded-md border text-[10px] font-semibold uppercase ${TYPE_BADGE_STYLES[entityDetail.entityType]}`}
                    >
                      {entityDetail.entityType}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded-md border text-[10px] font-semibold ${riskBadgeClass(entityDetail.riskScore)}`}
                    >
                      RISK: {entityDetail.riskScore} / 100
                    </span>
                    <span className="px-2 py-0.5 rounded-md border border-line-subtle bg-carbon-925 text-[10px] text-signal-300">
                      {entityDetail.occurrenceCount} occurrences
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                      <div className="text-[10px] text-ink-500 mb-1">FIRST SEEN (UTC)</div>
                      <div className="text-ink-200">{entityDetail.firstSeenUtc || '—'}</div>
                    </div>
                    <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                      <div className="text-[10px] text-ink-500 mb-1">LAST SEEN (UTC)</div>
                      <div className="text-ink-200">{entityDetail.lastSeenUtc || '—'}</div>
                    </div>
                  </div>

                  <div>
                    <div className="tn-section-label mb-2">
                      Connected Relationships ({entityDetail.relationships?.length ?? 0})
                    </div>
                    {entityDetail.relationships && entityDetail.relationships.length > 0 ? (
                      <div className="space-y-2.5">
                        {entityDetail.relationships.map((rel) => (
                          <div
                            key={rel.id}
                            className="p-3.5 bg-carbon-925 border border-line-subtle rounded-xl space-y-1.5"
                          >
                            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                              <span className="text-pulse-300">{rel.sourceEntityLabel}</span>
                              <ArrowRight className="w-3 h-3 text-ink-500" />
                              <span className="text-ink-100">{rel.targetEntityLabel}</span>
                              {rel.ruleCode && (
                                <span className="px-1.5 py-0.5 rounded bg-flare-400/10 border border-flare-400/30 text-[10px] text-flare-300">
                                  {rel.ruleCode}
                                </span>
                              )}
                            </div>
                            <p className="text-[11px] font-sans text-ink-300 leading-relaxed">
                              {rel.explanation}
                            </p>
                            <div className="text-[10px] text-ink-500">
                              Confidence: {Math.round(Number(rel.confidenceScore) * 100)}% ·{' '}
                              {rel.supportingEventCount} supporting event(s)
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="p-4 bg-carbon-925/50 border border-line-subtle rounded-xl text-ink-400 text-center">
                        No correlated relationships linked to this entity.
                      </div>
                    )}
                  </div>

                  <div>
                    <div className="tn-section-label mb-1.5">Metadata</div>
                    <pre className="p-3.5 bg-carbon-950 border border-line-subtle rounded-xl text-[11px] text-pulse-300 overflow-x-auto">
                      <code>{formatJson(entityDetail.metadata)}</code>
                    </pre>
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
