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
    return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
  }
  if (action.includes('VERIFIED') || action.includes('CREATED') || action.includes('SUCCESS')) {
    return 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30';
  }
  if (action.includes('LOGOUT') || action.includes('REMOVED') || action.includes('DISMISSED')) {
    return 'bg-gold-500/10 text-gold-400 border-gold-500/30';
  }
  return 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30';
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
    <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl overflow-hidden">
      <div className="px-5 py-4 border-b border-obsidian-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex items-center space-x-2">
          <ScrollText className="w-4 h-4 text-gold-500" />
          <h3 className="text-xs font-mono font-semibold text-slate-200 uppercase tracking-wider">
            {title} ({data?.totalElements ?? 0})
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(0);
              }}
              placeholder="Search action, IP, ID..."
              aria-label="Search audit logs"
              className="pl-8 pr-3 py-1.5 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500 w-48"
            />
          </div>

          <select
            value={resourceType}
            onChange={(e) => {
              setResourceType(e.target.value);
              setPage(0);
            }}
            aria-label="Filter by resource type"
            className="px-2.5 py-1.5 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
          >
            {RESOURCE_TYPES.map((rt) => (
              <option key={rt || 'ALL'} value={rt}>
                {rt || 'ALL RESOURCES'}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => refetch()}
            className="inline-flex items-center space-x-1 px-2.5 py-1.5 rounded-lg border border-obsidian-800 text-[11px] font-mono text-slate-300 hover:border-gold-500/40 hover:text-gold-400 transition-colors"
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
              <th className="py-3 px-4">Timestamp</th>
              <th className="py-3 px-4">Actor</th>
              <th className="py-3 px-4">Action</th>
              <th className="py-3 px-4">Resource</th>
              <th className="py-3 px-4">IP</th>
              <th className="py-3 px-4 text-right">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-obsidian-800 text-xs font-mono">
            {isLoading ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-slate-400">
                  Loading audit logs…
                </td>
              </tr>
            ) : isError ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-rose-400">
                  Failed to load audit logs. Verify your role permits access.
                </td>
              </tr>
            ) : data && data.items.length > 0 ? (
              data.items.map((entry: AuditLogEntry) => {
                const isExpanded = expandedId === entry.id;
                return (
                  <React.Fragment key={entry.id}>
                    <tr className="hover:bg-obsidian-850/60 transition-colors">
                      <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                        {new Date(entry.createdAt).toLocaleString()}
                      </td>
                      <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">
                        {entry.username ? `@${entry.username}` : 'system'}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <span
                          className={`inline-flex px-2 py-0.5 rounded border text-[10px] font-semibold ${actionBadgeStyle(entry.action)}`}
                        >
                          {entry.action}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">
                        <span className="text-cyan-400">{entry.resourceType}</span>
                        {entry.resourceId && (
                          <span className="text-slate-500 ml-1.5" title={entry.resourceId}>
                            {entry.resourceId.slice(0, 8)}…
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                        {entry.ipAddress}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => setExpandedId(isExpanded ? null : entry.id)}
                          className="inline-flex items-center space-x-1 text-[11px] text-gold-400 hover:text-gold-300"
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
                      <tr className="bg-obsidian-950/90">
                        <td colSpan={6} className="px-5 py-3 space-y-2">
                          {entry.userAgent && (
                            <div className="text-[10px] text-slate-400 truncate">
                              User-Agent: {entry.userAgent}
                            </div>
                          )}
                          <pre className="p-3 bg-obsidian-900 border border-obsidian-800 rounded-lg text-[11px] text-slate-200 overflow-x-auto whitespace-pre-wrap">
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
                <td colSpan={6} className="py-10 text-center text-slate-400">
                  No audit events match the current filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {data && data.totalPages > 1 && (
        <div className="px-4 py-3 border-t border-obsidian-800 bg-obsidian-950/60 flex items-center justify-between text-xs font-mono text-slate-400">
          <span>
            Page {data.page + 1} of {data.totalPages} · {data.totalElements} entries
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
  );
};
