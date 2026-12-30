import React, { useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useVirtualizer } from '@tanstack/react-virtual';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { getInvestigationTimeline } from '../../api/timeline';
import { EventCategory, EventSeverity, ForensicEventResponse } from '../../types/evidence';
import { Clock, Flag, Search, X } from 'lucide-react';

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

const SEVERITY_BADGE: Record<EventSeverity, string> = {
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

interface TimelineTabProps {
  investigationId: string;
}

export const TimelineTab: React.FC<TimelineTabProps> = ({ investigationId }) => {
  const scrollParentRef = useRef<HTMLDivElement | null>(null);

  const [startLocal, setStartLocal] = useState('');
  const [endLocal, setEndLocal] = useState('');
  const [category, setCategory] = useState<'' | EventCategory>('');
  const [severity, setSeverity] = useState<'' | EventSeverity>('');
  const [search, setSearch] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<ForensicEventResponse | null>(null);

  const { data, isLoading, isError } = useQuery({
    queryKey: ['timeline', investigationId, { startLocal, endLocal, category, severity, search }],
    queryFn: () =>
      getInvestigationTimeline(investigationId, {
        startUtc: startLocal ? new Date(startLocal).toISOString() : undefined,
        endUtc: endLocal ? new Date(endLocal).toISOString() : undefined,
        categories: category ? [category] : undefined,
        severities: severity ? [severity] : undefined,
        search: search.trim() || undefined,
        page: 0,
        size: 500,
      }),
  });

  const events = data?.events ?? [];
  const buckets = data?.buckets ?? [];
  const milestones = data?.milestones ?? [];

  const chartData = useMemo(
    () =>
      buckets.map((b) => ({
        label: new Date(b.bucketStartUtc).toISOString().slice(11, 16),
        count: b.count,
        criticalCount: b.criticalCount,
        highCount: b.highCount,
      })),
    [buckets]
  );

  const virtualizer = useVirtualizer({
    count: events.length,
    getScrollElement: () => scrollParentRef.current,
    estimateSize: () => 56,
    overscan: 10,
  });

  return (
    <div className="space-y-4">
      {/* Filters */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-4 grid grid-cols-1 md:grid-cols-5 gap-3">
        <div className="relative md:col-span-2">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, user, host, raw payload…"
            className="w-full pl-9 pr-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500"
          />
        </div>

        <select
          value={category}
          onChange={(e) => setCategory(e.target.value as '' | EventCategory)}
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
          onChange={(e) => setSeverity(e.target.value as '' | EventSeverity)}
          className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
        >
          {SEVERITY_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <div className="flex items-center space-x-1.5">
          <input
            type="datetime-local"
            value={startLocal}
            onChange={(e) => setStartLocal(e.target.value)}
            title="Start time"
            className="w-1/2 px-2 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-[10px] font-mono text-slate-200 focus:outline-none focus:border-gold-500"
          />
          <input
            type="datetime-local"
            value={endLocal}
            onChange={(e) => setEndLocal(e.target.value)}
            title="End time"
            className="w-1/2 px-2 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-[10px] font-mono text-slate-200 focus:outline-none focus:border-gold-500"
          />
        </div>
      </div>

      {/* Density Histogram (Recharts) */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-4">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-xs font-mono font-semibold text-slate-200 uppercase tracking-wider flex items-center space-x-2">
            <Clock className="w-4 h-4 text-cyan-400" />
            <span>Temporal Event Density ({data?.totalEvents ?? 0} total)</span>
          </h3>
          <div className="flex items-center space-x-3 text-[10px] font-mono text-slate-400">
            <span className="text-cyan-400">● Total</span>
            <span className="text-gold-400">● High</span>
            <span className="text-rose-400">● Critical</span>
          </div>
        </div>
        {chartData.length > 0 ? (
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="label" stroke="#64748b" fontSize={10} />
                <YAxis stroke="#64748b" fontSize={10} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#1e293b',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="count"
                  name="Total Events"
                  stroke="#06b6d4"
                  fill="#06b6d4"
                  fillOpacity={0.2}
                />
                <Area
                  type="monotone"
                  dataKey="highCount"
                  name="High"
                  stroke="#f59e0b"
                  fill="#f59e0b"
                  fillOpacity={0.25}
                />
                <Area
                  type="monotone"
                  dataKey="criticalCount"
                  name="Critical"
                  stroke="#f43f5e"
                  fill="#f43f5e"
                  fillOpacity={0.3}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="py-8 text-center text-xs font-mono text-slate-400">
            No timeline buckets available yet.
          </div>
        )}
      </div>

      {/* Milestones Strip */}
      {milestones.length > 0 && (
        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-4 space-y-2.5">
          <div className="text-xs font-mono font-semibold text-gold-400 uppercase tracking-wider flex items-center space-x-1.5">
            <Flag className="w-3.5 h-3.5" />
            <span>Key Milestones ({milestones.length})</span>
          </div>
          <div className="flex gap-2 overflow-x-auto pb-1">
            {milestones.map((m) => (
              <div
                key={m.id}
                className="flex-shrink-0 w-60 p-2.5 rounded-lg bg-obsidian-950/70 border border-obsidian-800 font-mono text-[11px] space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`px-1.5 py-0.5 rounded border text-[9px] font-semibold uppercase ${SEVERITY_BADGE[m.severity]}`}
                  >
                    {m.severity}
                  </span>
                  <span className="text-[10px] text-slate-400">
                    {new Date(m.timestampUtc).toISOString().slice(11, 19)}Z
                  </span>
                </div>
                <div className="text-slate-100 font-semibold truncate">{m.title}</div>
                <div className="text-[10px] text-slate-400 truncate">{m.description}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Virtualized Chronological Feed */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl overflow-hidden">
        <div className="px-4 py-2.5 bg-obsidian-950/80 border-b border-obsidian-800 grid grid-cols-12 gap-2 text-[10px] font-mono uppercase tracking-wider text-slate-400">
          <div className="col-span-2">UTC Timestamp</div>
          <div className="col-span-1">Severity</div>
          <div className="col-span-2">Event Type</div>
          <div className="col-span-3">Source / Dest</div>
          <div className="col-span-4">User / Host / Summary</div>
        </div>

        {isLoading ? (
          <div className="py-12 text-center font-mono text-xs text-slate-400">
            Reconstructing incident timeline…
          </div>
        ) : isError ? (
          <div className="py-12 text-center font-mono text-xs text-rose-400">
            Failed to load timeline.
          </div>
        ) : events.length === 0 ? (
          <div className="py-12 text-center font-mono text-xs text-slate-400">
            No events match your timeline filters.
          </div>
        ) : (
          <div ref={scrollParentRef} className="h-[420px] overflow-y-auto relative">
            <div style={{ height: `${virtualizer.getTotalSize()}px`, position: 'relative' }}>
              {virtualizer.getVirtualItems().map((virtualRow) => {
                const ev = events[virtualRow.index];
                return (
                  <div
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    style={{
                      position: 'absolute',
                      top: 0,
                      left: 0,
                      width: '100%',
                      height: `${virtualRow.size}px`,
                      transform: `translateY(${virtualRow.start}px)`,
                    }}
                    className="px-4 grid grid-cols-12 gap-2 items-center border-b border-obsidian-800/70 hover:bg-obsidian-850 cursor-pointer font-mono text-[11px]"
                  >
                    <div className="col-span-2 text-slate-300 truncate">
                      {new Date(ev.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}Z
                    </div>
                    <div className="col-span-1">
                      <span
                        className={`inline-flex px-1.5 py-0.5 rounded border text-[9px] font-semibold uppercase ${SEVERITY_BADGE[ev.severity]}`}
                      >
                        {ev.severity.slice(0, 4)}
                      </span>
                    </div>
                    <div className="col-span-2 text-cyan-400 truncate">{ev.eventType}</div>
                    <div className="col-span-3 text-slate-300 truncate">
                      {ev.sourceIp || '—'}
                      {ev.destinationIp ? ` → ${ev.destinationIp}` : ''}
                    </div>
                    <div className="col-span-4 text-slate-400 truncate">
                      {ev.username ? `${ev.username} ` : ''}
                      {ev.hostname ? `@${ev.hostname} ` : ''}
                      <span className="text-slate-500">{ev.rawPayload}</span>
                    </div>
                  </div>
                );
              })}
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
                  className={`px-2 py-0.5 rounded border text-[10px] font-mono font-semibold uppercase ${SEVERITY_BADGE[selectedEvent.severity]}`}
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
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 bg-obsidian-950/70 rounded border border-obsidian-800">
                  <div className="text-[10px] text-slate-400 mb-1">TIMESTAMP (UTC)</div>
                  <div className="text-slate-100">{selectedEvent.timestampUtc}</div>
                </div>
                <div className="p-3 bg-obsidian-950/70 rounded border border-obsidian-800">
                  <div className="text-[10px] text-slate-400 mb-1">PARSER / LINE</div>
                  <div className="text-cyan-400">
                    {selectedEvent.parserName} · #{selectedEvent.rawRecordNumber}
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
