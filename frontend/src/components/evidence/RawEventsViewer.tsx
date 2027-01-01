import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { listEvents, listEvidence } from '../../api/evidence';
import {
  EventCategory,
  EventSeverity,
  ForensicEventResponse,
} from '../../types/evidence';
import {
  ChevronLeft,
  ChevronRight,
  Layers,
  Search,
  X,
} from 'lucide-react';

interface RawEventsViewerProps {
  investigationId: string;
  initialEvidenceId?: string;
}

const CATEGORY_OPTIONS: Array<{ value: '' | EventCategory; label: string }> = [
  { value: '', label: 'All Categories' },
  { value: 'AUTHENTICATION', label: 'Authentication' },
  { value: 'NETWORK', label: 'Network' },
  { value: 'DNS', label: 'DNS' },
  { value: 'WEB', label: 'Web' },
  { value: 'ENDPOINT', label: 'Endpoint' },
  { value: 'SYSTEM', label: 'System' },
];

const SEVERITY_OPTIONS: Array<{ value: '' | EventSeverity; label: string }> = [
  { value: '', label: 'All Severities' },
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH', label: 'High' },
  { value: 'MEDIUM', label: 'Medium' },
  { value: 'LOW', label: 'Low' },
  { value: 'INFORMATIONAL', label: 'Informational' },
];

const SEVERITY_STYLES: Record<EventSeverity, string> = {
  CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/50',
  HIGH: 'bg-rose-500/10 text-rose-400 border-rose-500/30',
  MEDIUM: 'bg-gold-500/10 text-gold-400 border-gold-500/30',
  LOW: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30',
  INFORMATIONAL: 'bg-slate-800 text-slate-300 border-slate-700',
};

function formatJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export const RawEventsViewer: React.FC<RawEventsViewerProps> = ({
  investigationId,
  initialEvidenceId = '',
}) => {
  const [evidenceId, setEvidenceId] = useState(initialEvidenceId);
  const [category, setCategory] = useState<'' | EventCategory>('');
  const [severity, setSeverity] = useState<'' | EventSeverity>('');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(0);
  const [selectedEvent, setSelectedEvent] = useState<ForensicEventResponse | null>(null);
  const pageSize = 25;

  const { data: evidencePage } = useQuery({
    queryKey: ['evidence', investigationId, 0, 100],
    queryFn: () => listEvidence(investigationId, { page: 0, size: 100 }),
  });

  const { data, isLoading, isError } = useQuery({
    queryKey: ['events', investigationId, { evidenceId, category, severity, search, page, pageSize }],
    queryFn: () =>
      listEvents(investigationId, {
        evidenceId: evidenceId || undefined,
        category: category || undefined,
        severity: severity || undefined,
        search: search.trim() || undefined,
        page,
        size: pageSize,
      }),
  });

  return (
    <div className="space-y-4">
      {/* Filters */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-4 grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
            placeholder="Search IP, user, host, raw log…"
            className="w-full pl-9 pr-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500"
          />
        </div>

        <select
          value={evidenceId}
          onChange={(e) => {
            setEvidenceId(e.target.value);
            setPage(0);
          }}
          className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
        >
          <option value="">All Evidence Files</option>
          {(evidencePage?.items ?? []).map((ev) => (
            <option key={ev.id} value={ev.id}>
              {ev.fileName} ({ev.fileType})
            </option>
          ))}
        </select>

        <select
          value={category}
          onChange={(e) => {
            setCategory(e.target.value as '' | EventCategory);
            setPage(0);
          }}
          className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
        >
          {CATEGORY_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value as '' | EventSeverity);
            setPage(0);
          }}
          className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
        >
          {SEVERITY_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {/* Events Table */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-obsidian-800 flex items-center space-x-2">
          <Layers className="w-4 h-4 text-emerald-400" />
          <h3 className="text-xs font-mono font-semibold text-slate-200 uppercase tracking-wider">
            Parsed Forensic Events ({data?.totalElements ?? 0})
          </h3>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-obsidian-950/80 border-b border-obsidian-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">Timestamp (UTC)</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Category</th>
                <th className="py-3 px-4">Event Type</th>
                <th className="py-3 px-4">Source / Dest IP</th>
                <th className="py-3 px-4">User / Host</th>
                <th className="py-3 px-4">Line #</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-obsidian-800 text-xs">
              {isLoading ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center font-mono text-slate-400">
                    Loading parsed events…
                  </td>
                </tr>
              ) : isError ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center font-mono text-rose-400">
                    Failed to load forensic events.
                  </td>
                </tr>
              ) : data && data.items.length > 0 ? (
                data.items.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-obsidian-850 cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                      {new Date(ev.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}Z
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span
                        className={`inline-flex px-2 py-0.5 rounded border text-[10px] font-mono font-semibold uppercase ${SEVERITY_STYLES[ev.severity]}`}
                      >
                        {ev.severity}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-cyan-400 whitespace-nowrap">
                      {ev.category}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-100 whitespace-nowrap">
                      {ev.eventType}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                      {ev.sourceIp || '—'}
                      {ev.destinationIp ? ` → ${ev.destinationIp}` : ''}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                      {ev.username || '—'}
                      {ev.hostname ? ` @ ${ev.hostname}` : ''}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {ev.rawRecordNumber}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-10 text-center font-mono text-slate-400">
                    No parsed events found matching your filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {data && data.totalPages > 1 && (
          <div className="px-4 py-3 border-t border-obsidian-800 bg-obsidian-950/60 flex items-center justify-between text-xs font-mono text-slate-400">
            <span>
              Page {data.page + 1} of {data.totalPages} · {data.totalElements} events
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

      {/* Event Detail Modal */}
      {selectedEvent && (
        <div
          onClick={() => setSelectedEvent(null)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-obsidian-950/80 backdrop-blur-sm p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-2xl max-h-[85vh] flex flex-col bg-obsidian-900 border border-obsidian-800 rounded-xl shadow-2xl overflow-hidden"
          >
            <div className="flex items-center justify-between px-6 py-4 border-b border-obsidian-800">
              <div className="flex items-center space-x-2">
                <span
                  className={`inline-flex px-2 py-0.5 rounded border text-[10px] font-mono font-semibold uppercase ${SEVERITY_STYLES[selectedEvent.severity]}`}
                >
                  {selectedEvent.severity}
                </span>
                <h3 className="text-sm font-mono font-semibold text-slate-100">
                  {selectedEvent.eventType}
                </h3>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="p-1 text-slate-400 hover:text-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-4 font-mono text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-3 bg-obsidian-950/70 rounded border border-obsidian-800">
                  <div className="text-[10px] text-slate-400 mb-1">TIMESTAMP (UTC)</div>
                  <div className="text-slate-100">{selectedEvent.timestampUtc}</div>
                </div>
                <div className="p-3 bg-obsidian-950/70 rounded border border-obsidian-800">
                  <div className="text-[10px] text-slate-400 mb-1">PARSER / LOCATOR</div>
                  <div className="text-cyan-400">
                    {selectedEvent.parserName} · line #{selectedEvent.rawRecordNumber}
                  </div>
                </div>
                <div className="p-3 bg-obsidian-950/70 rounded border border-obsidian-800 sm:col-span-2">
                  <div className="text-[10px] text-slate-400 mb-1">EVENT FINGERPRINT (SHA-256)</div>
                  <div className="text-gold-400 break-all text-[11px]">
                    {selectedEvent.eventFingerprint}
                  </div>
                </div>
              </div>

              <div>
                <div className="text-[10px] text-slate-400 uppercase mb-1.5">Raw Log Payload</div>
                <pre className="p-3 bg-obsidian-950 border border-obsidian-800 rounded-lg text-[11px] text-slate-200 whitespace-pre-wrap break-all overflow-x-auto">
                  <code>{selectedEvent.rawPayload}</code>
                </pre>
              </div>

              <div>
                <div className="text-[10px] text-slate-400 uppercase mb-1.5">Parsed Attributes</div>
                <pre className="p-3 bg-obsidian-950 border border-obsidian-800 rounded-lg text-[11px] text-cyan-300 overflow-x-auto">
                  <code>{formatJson(selectedEvent.parsedAttributes)}</code>
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
