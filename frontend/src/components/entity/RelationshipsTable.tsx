import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { listRelationships } from '../../api/entities';
import { RelationshipType } from '../../types/entity';
import { ArrowRight, ChevronLeft, ChevronRight, GitBranch } from 'lucide-react';

interface RelationshipsTableProps {
  investigationId: string;
}

const RELATIONSHIP_TYPE_OPTIONS: Array<{ value: '' | RelationshipType; label: string }> = [
  { value: '', label: 'All Types' },
  { value: 'BRUTE_FORCE_TARGET', label: 'Brute Force Target' },
  { value: 'LOGIN_AFTER_FAILURE', label: 'Login After Failure' },
  { value: 'COMMUNICATED_WITH', label: 'Communicated With' },
  { value: 'QUERIED_DOMAIN', label: 'Queried Domain' },
  { value: 'PIVOTED_TO', label: 'Pivoted To' },
  { value: 'AUTHENTICATED_AS', label: 'Authenticated As' },
  { value: 'EXECUTED_ON', label: 'Executed On' },
];

const RULE_CODE_OPTIONS = ['', 'R-AUTH-001', 'R-AUTH-002', 'R-NET-001', 'R-PIVOT-001'];

const RULE_BADGE_STYLES: Record<string, string> = {
  'R-AUTH-001': 'bg-rose-500/15 text-rose-400 border-rose-500/40',
  'R-AUTH-002': 'bg-gold-500/15 text-gold-400 border-gold-500/40',
  'R-NET-001': 'bg-cyan-500/15 text-cyan-400 border-cyan-500/40',
  'R-PIVOT-001': 'bg-violet-500/15 text-violet-300 border-violet-500/40',
};

export const RelationshipsTable: React.FC<RelationshipsTableProps> = ({ investigationId }) => {
  const [relationshipType, setRelationshipType] = useState<'' | RelationshipType>('');
  const [ruleCode, setRuleCode] = useState('');
  const [page, setPage] = useState(0);
  const pageSize = 25;

  const { data, isLoading, isError } = useQuery({
    queryKey: ['relationships', investigationId, { relationshipType, ruleCode, page, pageSize }],
    queryFn: () =>
      listRelationships(investigationId, {
        relationshipType: relationshipType || undefined,
        ruleCode: ruleCode || undefined,
        page,
        size: pageSize,
      }),
  });

  return (
    <div className="space-y-4">
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
        <select
          value={relationshipType}
          onChange={(e) => {
            setRelationshipType(e.target.value as '' | RelationshipType);
            setPage(0);
          }}
          className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
        >
          {RELATIONSHIP_TYPE_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          value={ruleCode}
          onChange={(e) => {
            setRuleCode(e.target.value);
            setPage(0);
          }}
          className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
        >
          {RULE_CODE_OPTIONS.map((code) => (
            <option key={code || 'all'} value={code}>
              {code || 'All Correlation Rules'}
            </option>
          ))}
        </select>
      </div>

      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-obsidian-800 flex items-center space-x-2">
          <GitBranch className="w-4 h-4 text-gold-500" />
          <h3 className="text-xs font-mono font-semibold text-slate-200 uppercase tracking-wider">
            Correlated Relationships ({data?.totalElements ?? 0})
          </h3>
        </div>

        <div className="divide-y divide-obsidian-800">
          {isLoading ? (
            <div className="py-10 text-center text-xs font-mono text-slate-400">
              Loading correlated relationships…
            </div>
          ) : isError ? (
            <div className="py-10 text-center text-xs font-mono text-rose-400">
              Failed to load relationships.
            </div>
          ) : data && data.items.length > 0 ? (
            data.items.map((rel) => {
              const badgeStyle =
                (rel.ruleCode && RULE_BADGE_STYLES[rel.ruleCode]) ||
                'bg-slate-800 text-slate-300 border-slate-700';

              return (
                <div
                  key={rel.id}
                  className="p-4 hover:bg-obsidian-850/60 transition-colors space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                      <span className="text-cyan-400 font-semibold">{rel.sourceEntityLabel}</span>
                      <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
                      <span className="text-slate-100 font-semibold">{rel.targetEntityLabel}</span>
                      <span className="px-2 py-0.5 rounded bg-obsidian-950 border border-obsidian-800 text-[10px] text-slate-300">
                        {rel.relationshipType}
                      </span>
                      {rel.ruleCode && (
                        <span
                          className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${badgeStyle}`}
                        >
                          {rel.ruleCode}
                        </span>
                      )}
                    </div>

                    <div className="flex items-center space-x-3 font-mono text-[11px] text-slate-400">
                      <span>Confidence: {Math.round(Number(rel.confidenceScore) * 100)}%</span>
                      <span className="text-emerald-400">
                        {rel.supportingEventCount} supporting event
                        {rel.supportingEventCount === 1 ? '' : 's'}
                      </span>
                    </div>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{rel.explanation}</p>
                </div>
              );
            })
          ) : (
            <div className="py-10 text-center text-xs font-mono text-slate-400">
              No correlated relationships found. Upload evidence and click “Run Analysis Pass”.
            </div>
          )}
        </div>

        {data && data.totalPages > 1 && (
          <div className="px-4 py-3 border-t border-obsidian-800 bg-obsidian-950/60 flex items-center justify-between text-xs font-mono text-slate-400">
            <span>
              Page {data.page + 1} of {data.totalPages} · {data.totalElements} links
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
