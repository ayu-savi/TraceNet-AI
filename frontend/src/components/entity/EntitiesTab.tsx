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
  IP_ADDRESS: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30',
  DOMAIN: 'bg-gold-500/10 text-gold-400 border-gold-500/30',
  USER_ACCOUNT: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  HOSTNAME: 'bg-violet-500/10 text-violet-300 border-violet-500/30',
  EMAIL_ADDRESS: 'bg-sky-500/10 text-sky-400 border-sky-500/30',
  FILE_HASH: 'bg-rose-500/10 text-rose-400 border-rose-500/30',
  URL: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
};

function formatJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function riskBadgeClass(score: number): string {
  if (score >= 70) return 'bg-rose-500/15 text-rose-400 border-rose-500/40';
  if (score >= 40) return 'bg-gold-500/15 text-gold-400 border-gold-500/40';
  return 'bg-slate-800 text-slate-300 border-slate-700';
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
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-mono font-semibold text-slate-100 uppercase tracking-wider flex items-center space-x-2">
            <Fingerprint className="w-4 h-4 text-gold-500" />
            <span>Entity Intelligence &amp; Correlation</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Extract canonical IOCs from ingested events and evaluate deterministic correlation rules
            (R-AUTH-001, R-AUTH-002, R-NET-001, R-PIVOT-001).
          </p>
        </div>

        <button
          type="button"
          onClick={() => analysisMutation.mutate()}
          disabled={analysisMutation.isPending}
          className="inline-flex items-center space-x-2 px-4 py-2.5 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs font-mono uppercase tracking-wider disabled:opacity-50 transition-colors flex-shrink-0"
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

      {/* Analysis Result Banner */}
      {lastSummary && (
        <div className="p-3.5 rounded-xl border bg-emerald-950/35 border-emerald-800/80 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-emerald-300">
          <div className="flex items-center space-x-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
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
            className="text-emerald-400/70 hover:text-emerald-300"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {analysisError && (
        <div className="p-3.5 rounded-xl border bg-rose-950/40 border-rose-800/80 flex items-center space-x-2 text-xs font-mono text-rose-300">
          <AlertCircle className="w-4 h-4 flex-shrink-0" />
          <span>{analysisError}</span>
        </div>
      )}

      {/* Sub-view Toggle */}
      <div className="flex items-center space-x-2">
        <button
          type="button"
          onClick={() => setViewMode('entities')}
          className={`inline-flex items-center space-x-1.5 px-3.5 py-2 rounded-lg text-xs font-mono border transition-colors ${
            viewMode === 'entities'
              ? 'bg-gold-500/10 text-gold-400 border-gold-500/30'
              : 'bg-obsidian-900 text-slate-400 border-obsidian-800 hover:text-slate-200'
          }`}
        >
          <Fingerprint className="w-3.5 h-3.5" />
          <span>Canonical Entities</span>
        </button>
        <button
          type="button"
          onClick={() => setViewMode('relationships')}
          className={`inline-flex items-center space-x-1.5 px-3.5 py-2 rounded-lg text-xs font-mono border transition-colors ${
            viewMode === 'relationships'
              ? 'bg-gold-500/10 text-gold-400 border-gold-500/30'
              : 'bg-obsidian-900 text-slate-400 border-obsidian-800 hover:text-slate-200'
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
          <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-4 space-y-3">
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
                        ? 'bg-cyan-500/15 text-cyan-400 border-cyan-500/40 font-semibold'
                        : 'bg-obsidian-950 text-slate-400 border-obsidian-800 hover:text-slate-200'
                    }`}
                  >
                    {pill.label}
                  </button>
                );
              })}
            </div>

            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(0);
                }}
                placeholder="Search normalized value or display name…"
                className="w-full pl-9 pr-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500"
              />
            </div>
          </div>

          {/* Entities Table */}
          <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-obsidian-950/80 border-b border-obsidian-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                    <th className="py-3 px-4">Type</th>
                    <th className="py-3 px-4">Normalized Value</th>
                    <th className="py-3 px-4">Display Name</th>
                    <th className="py-3 px-4 text-right">Occurrences</th>
                    <th className="py-3 px-4 text-right">Risk</th>
                    <th className="py-3 px-4">First / Last Seen (UTC)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-obsidian-800 text-xs">
                  {isLoading ? (
                    <tr>
                      <td colSpan={6} className="py-10 text-center font-mono text-slate-400">
                        Loading entities…
                      </td>
                    </tr>
                  ) : isError ? (
                    <tr>
                      <td colSpan={6} className="py-10 text-center font-mono text-rose-400">
                        Failed to load entities.
                      </td>
                    </tr>
                  ) : data && data.items.length > 0 ? (
                    data.items.map((entity) => (
                      <tr
                        key={entity.id}
                        onClick={() => setSelectedEntityId(entity.id)}
                        className="hover:bg-obsidian-850 cursor-pointer transition-colors"
                      >
                        <td className="py-3 px-4 whitespace-nowrap">
                          <span
                            className={`inline-flex px-2 py-0.5 rounded border text-[10px] font-mono font-semibold uppercase ${TYPE_BADGE_STYLES[entity.entityType]}`}
                          >
                            {entity.entityType.replace('_', ' ')}
                          </span>
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-100 max-w-xs truncate">
                          {entity.normalizedValue}
                        </td>
                        <td className="py-3 px-4 text-slate-300 max-w-xs truncate">
                          {entity.displayName}
                        </td>
                        <td className="py-3 px-4 font-mono text-cyan-400 text-right">
                          {entity.occurrenceCount}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <span
                            className={`inline-flex px-2 py-0.5 rounded border text-[10px] font-mono font-semibold ${riskBadgeClass(entity.riskScore)}`}
                          >
                            {entity.riskScore}
                          </span>
                        </td>
                        <td className="py-3 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">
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
                      <td colSpan={6} className="py-10 text-center font-mono text-slate-400">
                        No entities extracted yet. Click “Run Analysis Pass” after uploading evidence.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {data && data.totalPages > 1 && (
              <div className="px-4 py-3 border-t border-obsidian-800 bg-obsidian-950/60 flex items-center justify-between text-xs font-mono text-slate-400">
                <span>
                  Page {data.page + 1} of {data.totalPages} · {data.totalElements} entities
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
      )}

      {/* Entity Detail Slide-Over / Modal */}
      {selectedEntityId && (
        <div
          onClick={() => setSelectedEntityId(null)}
          className="fixed inset-0 z-50 flex justify-end bg-obsidian-950/80 backdrop-blur-sm"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-xl h-full bg-obsidian-900 border-l border-obsidian-800 flex flex-col shadow-2xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-obsidian-800 flex items-center justify-between">
              <div className="min-w-0">
                <div className="text-[10px] font-mono text-slate-400 uppercase">Entity Profile</div>
                <div className="text-sm font-mono font-semibold text-slate-100 truncate">
                  {entityDetail?.normalizedValue || 'Loading…'}
                </div>
              </div>
              <button
                onClick={() => setSelectedEntityId(null)}
                className="p-1.5 text-slate-400 hover:text-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-5 font-mono text-xs flex-1">
              {detailLoading || !entityDetail ? (
                <div className="py-10 text-center text-slate-400">Loading entity profile…</div>
              ) : (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${TYPE_BADGE_STYLES[entityDetail.entityType]}`}
                    >
                      {entityDetail.entityType}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${riskBadgeClass(entityDetail.riskScore)}`}
                    >
                      RISK: {entityDetail.riskScore} / 100
                    </span>
                    <span className="px-2 py-0.5 rounded border border-obsidian-800 bg-obsidian-950 text-[10px] text-cyan-400">
                      {entityDetail.occurrenceCount} occurrences
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="p-3 bg-obsidian-950/70 rounded border border-obsidian-800">
                      <div className="text-[10px] text-slate-400 mb-1">FIRST SEEN (UTC)</div>
                      <div className="text-slate-200">{entityDetail.firstSeenUtc || '—'}</div>
                    </div>
                    <div className="p-3 bg-obsidian-950/70 rounded border border-obsidian-800">
                      <div className="text-[10px] text-slate-400 mb-1">LAST SEEN (UTC)</div>
                      <div className="text-slate-200">{entityDetail.lastSeenUtc || '—'}</div>
                    </div>
                  </div>

                  <div>
                    <div className="text-[10px] text-slate-400 uppercase mb-2">
                      Connected Relationships ({entityDetail.relationships?.length ?? 0})
                    </div>
                    {entityDetail.relationships && entityDetail.relationships.length > 0 ? (
                      <div className="space-y-2.5">
                        {entityDetail.relationships.map((rel) => (
                          <div
                            key={rel.id}
                            className="p-3 bg-obsidian-950/70 border border-obsidian-800 rounded-lg space-y-1.5"
                          >
                            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                              <span className="text-cyan-400">{rel.sourceEntityLabel}</span>
                              <ArrowRight className="w-3 h-3 text-slate-500" />
                              <span className="text-slate-100">{rel.targetEntityLabel}</span>
                              {rel.ruleCode && (
                                <span className="px-1.5 py-0.5 rounded bg-gold-500/10 border border-gold-500/30 text-[10px] text-gold-400">
                                  {rel.ruleCode}
                                </span>
                              )}
                            </div>
                            <p className="text-[11px] font-sans text-slate-300 leading-relaxed">
                              {rel.explanation}
                            </p>
                            <div className="text-[10px] text-slate-400">
                              Confidence: {Math.round(Number(rel.confidenceScore) * 100)}% ·{' '}
                              {rel.supportingEventCount} supporting event(s)
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="p-4 bg-obsidian-950/40 border border-obsidian-800 rounded-lg text-slate-400 text-center">
                        No correlated relationships linked to this entity.
                      </div>
                    )}
                  </div>

                  <div>
                    <div className="text-[10px] text-slate-400 uppercase mb-1.5">Metadata</div>
                    <pre className="p-3 bg-obsidian-950 border border-obsidian-800 rounded-lg text-[11px] text-cyan-300 overflow-x-auto">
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
