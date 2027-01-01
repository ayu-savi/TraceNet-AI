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
  'R-AUTH-001': 'bg-crimson-500/15 text-crimson-300 border-crimson-500/40',
  'R-AUTH-002': 'bg-flare-400/15 text-flare-300 border-flare-400/35',
  'R-NET-001': 'bg-pulse-400/10 text-pulse-300 border-pulse-400/30',
  'R-PIVOT-001': 'bg-iris-400/15 text-iris-300 border-iris-400/35',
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
      <div className="tn-panel p-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
        <select
          value={relationshipType}
          onChange={(e) => {
            setRelationshipType(e.target.value as '' | RelationshipType);
            setPage(0);
          }}
          className="tn-select w-full"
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
          className="tn-select w-full"
        >
          {RULE_CODE_OPTIONS.map((code) => (
            <option key={code || 'all'} value={code}>
              {code || 'All Correlation Rules'}
            </option>
          ))}
        </select>
      </div>

      <div className="tn-panel overflow-hidden">
        <div className="px-5 py-3.5 border-b border-line-subtle flex items-center gap-2">
          <GitBranch className="w-4 h-4 text-pulse-400" />
          <h3 className="font-display text-sm font-semibold text-ink-100">
            Correlated Relationships{' '}
            <span className="font-mono text-xs text-ink-500 font-normal">
              ({data?.totalElements ?? 0})
            </span>
          </h3>
        </div>

        <div className="divide-y divide-line-subtle">
          {isLoading ? (
            <div className="py-10 text-center text-xs font-mono text-ink-400">
              Loading correlated relationships…
            </div>
          ) : isError ? (
            <div className="py-10 text-center text-xs font-mono text-crimson-300">
              Failed to load relationships.
            </div>
          ) : data && data.items.length > 0 ? (
            data.items.map((rel) => {
              const badgeStyle =
                (rel.ruleCode && RULE_BADGE_STYLES[rel.ruleCode]) ||
                'bg-carbon-800 text-ink-300 border-line-strong';

              return (
                <div
                  key={rel.id}
                  className="p-4 hover:bg-carbon-850/70 transition-colors space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                      <span className="text-pulse-300 font-semibold">{rel.sourceEntityLabel}</span>
                      <ArrowRight className="w-3.5 h-3.5 text-ink-500" />
                      <span className="text-ink-100 font-semibold">{rel.targetEntityLabel}</span>
                      <span className="px-2 py-0.5 rounded-md bg-carbon-925 border border-line-subtle text-[10px] text-ink-300">
                        {rel.relationshipType}
                      </span>
                      {rel.ruleCode && (
                        <span
                          className={`px-2 py-0.5 rounded-md border text-[10px] font-semibold ${badgeStyle}`}
                        >
                          {rel.ruleCode}
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-3 font-mono text-[11px] text-ink-400">
                      <span>Confidence: {Math.round(Number(rel.confidenceScore) * 100)}%</span>
                      <span className="text-mint-300">
                        {rel.supportingEventCount} supporting event
                        {rel.supportingEventCount === 1 ? '' : 's'}
                      </span>
                    </div>
                  </div>
                  <p className="text-xs text-ink-300 leading-relaxed">{rel.explanation}</p>
                </div>
              );
            })
          ) : (
            <div className="py-10 text-center text-xs font-mono text-ink-400">
              No correlated relationships found. Upload evidence and click “Run Analysis Pass”.
            </div>
          )}
        </div>

        {data && data.totalPages > 1 && (
          <div className="px-4 py-3 border-t border-line-subtle bg-carbon-925/70 flex items-center justify-between text-xs font-mono text-ink-400">
            <span>
              Page {data.page + 1} of {data.totalPages} · {data.totalElements} links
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
  );
};
