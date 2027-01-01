import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { listInvestigationAuditLogs, listSystemAuditLogs } from '../../api/audit';
import { AuditLogEntry } from '../../types/audit';
import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  RefreshCw,
  ScrollText,
  Search,
} from 'lucide-react';

interface AuditLogsTableProps {
  investigationId?: string;
  title?: string;
}

const RESOURCE_TYPES = [
  '',
  'USER',
  'INVESTIGATION',
  'EVIDENCE',
  'ANALYSIS',
  'ALERT',
  'AI_CONVERSATION',
  'REPORT',
];

function formatDetails(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function actionBadgeStyle(action: string): string {
  if (action.includes('FAILED') || action.includes('DENIED') || action.includes('TAMPER')) {
    return 'bg-crimson-500/15 text-crimson-300 border-crimson-500/40';
  }
  if (action.includes('VERIFIED') || action.includes('CREATED') || action.includes('SUCCESS')) {
    return 'bg-mint-500/10 text-mint-300 border-mint-500/30';
  }
  if (action.includes('LOGOUT') || action.includes('REMOVED') || action.includes('DISMISSED')) {
    return 'bg-flare-400/10 text-flare-300 border-flare-400/35';
  }
  return 'bg-signal-400/10 text-signal-300 border-signal-400/30';
}

export const AuditLogsTable: React.FC<AuditLogsTableProps> = ({
  investigationId,
  title = 'Tamper-Evident Audit Logs',
}) => {
  const [page, setPage] = useState(0);
  const [search, setSearch] = useState('');
  const [resourceType, setResourceType] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const pageSize = 20;

  const { data, isLoading, isError, isFetching, refetch } = useQuery({
    queryKey: ['audit-logs', investigationId ?? 'system', { page, search, resourceType }],
    queryFn: () => {
      const params = {
        page,
        size: pageSize,
        search: search.trim() || undefined,
        resourceType: resourceType || undefined,
      };
      return investigationId
        ? listInvestigationAuditLogs(investigationId, params)
        : listSystemAuditLogs(params);
    },
  });

  return (
    <div className="tn-panel overflow-hidden">
      <div className="px-5 py-4 border-b border-line-subtle flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <ScrollText className="w-4 h-4 text-pulse-400" />
          <h3 className="font-display text-sm font-semibold text-ink-100">
            {title}{' '}
            <span className="font-mono text-xs text-ink-500 font-normal">
              ({data?.totalElements ?? 0})
            </span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-ink-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(0);
              }}
              placeholder="Search action, IP, ID..."
              aria-label="Search audit logs"
              className="tn-input pl-8 py-1.5 w-48"
            />
          </div>

          <select
            value={resourceType}
            onChange={(e) => {
              setResourceType(e.target.value);
              setPage(0);
            }}
            aria-label="Filter by resource type"
            className="tn-select py-1.5"
          >
            {RESOURCE_TYPES.map((rt) => (
              <option key={rt || 'ALL'} value={rt}>
                {rt || 'ALL RESOURCES'}
              </option>
            ))}
          </select>

          <button type="button" onClick={() => refetch()} className="tn-btn-secondary py-1.5">
            <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="tn-table-head">
              <th className="py-3 px-4">Timestamp</th>
              <th className="py-3 px-4">Actor</th>
              <th className="py-3 px-4">Action</th>
              <th className="py-3 px-4">Resource</th>
              <th className="py-3 px-4">IP</th>
              <th className="py-3 px-4 text-right">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line-subtle text-xs font-mono">
            {isLoading ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-ink-400">
                  Loading audit logs…
                </td>
              </tr>
            ) : isError ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-crimson-300">
                  Failed to load audit logs. Verify your role permits access.
                </td>
              </tr>
            ) : data && data.items.length > 0 ? (
              data.items.map((entry: AuditLogEntry) => {
                const isExpanded = expandedId === entry.id;
                return (
                  <React.Fragment key={entry.id}>
                    <tr className="hover:bg-carbon-850/70 transition-colors">
                      <td className="py-3 px-4 text-ink-400 whitespace-nowrap">
                        {new Date(entry.createdAt).toLocaleString()}
                      </td>
                      <td className="py-3 px-4 text-ink-100 whitespace-nowrap">
                        {entry.username ? `@${entry.username}` : 'system'}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`inline-flex px-2 py-0.5 rounded-md border text-[10px] font-semibold ${actionBadgeStyle(entry.action)}`}
                        >
                          {entry.action}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-ink-300 whitespace-nowrap">
                        <span className="text-signal-300">{entry.resourceType}</span>
                        {entry.resourceId && (
                          <span className="text-ink-500 ml-1.5" title={entry.resourceId}>
                            {entry.resourceId.slice(0, 8)}…
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-ink-400 whitespace-nowrap">
                        {entry.ipAddress}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => setExpandedId(isExpanded ? null : entry.id)}
                          className="inline-flex items-center gap-1 text-[11px] text-pulse-400 hover:text-pulse-300"
                        >
                          <span>{isExpanded ? 'Hide' : 'Inspect'}</span>
                          {isExpanded ? (
                            <ChevronUp className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronDown className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="bg-carbon-925/90">
                        <td colSpan={6} className="px-5 py-3.5 space-y-2">
                          {entry.userAgent && (
                            <div className="text-[10px] text-ink-500 truncate">
                              User-Agent: {entry.userAgent}
                            </div>
                          )}
                          <pre className="p-3.5 bg-carbon-950 border border-line-subtle rounded-xl text-[11px] text-pulse-300 overflow-x-auto whitespace-pre-wrap">
                            {formatDetails(entry.details)}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            ) : (
              <tr>
                <td colSpan={6} className="py-10 text-center text-ink-400">
                  No audit events match the current filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {data && data.totalPages > 1 && (
        <div className="px-4 py-3 border-t border-line-subtle bg-carbon-925/70 flex items-center justify-between text-xs font-mono text-ink-400">
          <span>
            Page {data.page + 1} of {data.totalPages} · {data.totalElements} entries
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
  );
};
