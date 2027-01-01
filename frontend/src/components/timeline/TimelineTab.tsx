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
import { VIZ_THEME } from '../../theme/vizTheme';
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
  CRITICAL: 'bg-crimson-500/20 text-crimson-300 border-crimson-500/45',
  HIGH: 'bg-flare-400/15 text-flare-300 border-flare-400/35',
  MEDIUM: 'bg-pulse-400/10 text-pulse-300 border-pulse-400/30',
  LOW: 'bg-signal-400/10 text-signal-300 border-signal-400/30',
  INFORMATIONAL: 'bg-carbon-800 text-ink-300 border-line-strong',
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
      <div className="tn-panel p-4 grid grid-cols-1 md:grid-cols-5 gap-3">
        <div className="relative md:col-span-2">
          <Search className="w-4 h-4 text-ink-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, user, host, raw payload…"
            className="tn-input pl-10"
          />
        </div>

        <select
          value={category}
          onChange={(e) => setCategory(e.target.value as '' | EventCategory)}
          className="tn-select w-full"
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
          className="tn-select w-full"
        >
          {SEVERITY_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <div className="flex items-center gap-1.5">
          <input
            type="datetime-local"
            value={startLocal}
            onChange={(e) => setStartLocal(e.target.value)}
            title="Start time"
            className="tn-input w-1/2 px-2 text-[10px]"
          />
          <input
            type="datetime-local"
            value={endLocal}
            onChange={(e) => setEndLocal(e.target.value)}
            title="End time"
            className="tn-input w-1/2 px-2 text-[10px]"
          />
        </div>
      </div>

      {/* Density Histogram */}
      <div className="tn-panel p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <h3 className="font-display text-sm font-semibold text-ink-100 flex items-center gap-2">
            <Clock className="w-4 h-4 text-pulse-400" />
            <span>
              Temporal Event Density{' '}
              <span className="font-mono text-xs text-ink-500 font-normal">
                ({data?.totalEvents ?? 0} total)
              </span>
            </span>
          </h3>
          <div className="flex items-center gap-3 text-[10px] font-mono text-ink-400">
            <span className="text-pulse-400">● Total</span>
            <span className="text-flare-400">● High</span>
            <span className="text-crimson-400">● Critical</span>
          </div>
        </div>
        {chartData.length > 0 ? (
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke={VIZ_THEME.gridLine} />
                <XAxis dataKey="label" stroke={VIZ_THEME.axisText} fontSize={10} />
                <YAxis stroke={VIZ_THEME.axisText} fontSize={10} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: VIZ_THEME.surface,
                    borderColor: VIZ_THEME.borderStrong,
                    borderRadius: '10px',
                    fontSize: '11px',
                    fontFamily: '"JetBrains Mono", monospace',
                    color: VIZ_THEME.labelText,
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="count"
                  name="Total Events"
                  stroke={VIZ_THEME.pulse}
                  fill={VIZ_THEME.pulse}
                  fillOpacity={0.18}
                />
                <Area
                  type="monotone"
                  dataKey="highCount"
                  name="High"
                  stroke={VIZ_THEME.flare}
                  fill={VIZ_THEME.flare}
                  fillOpacity={0.22}
                />
                <Area
                  type="monotone"
                  dataKey="criticalCount"
                  name="Critical"
                  stroke={VIZ_THEME.crimson}
                  fill={VIZ_THEME.crimson}
                  fillOpacity={0.28}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="py-8 text-center text-xs font-mono text-ink-400">
            No timeline buckets available yet.
          </div>
        )}
      </div>

      {/* Milestones Strip */}
      {milestones.length > 0 && (
        <div className="tn-panel p-5 space-y-3">
          <div className="text-xs font-display font-semibold text-pulse-300 flex items-center gap-1.5">
            <Flag className="w-3.5 h-3.5" />
            <span>Key Milestones ({milestones.length})</span>
          </div>
          <div className="flex gap-2.5 overflow-x-auto pb-1">
            {milestones.map((m) => (
              <div
                key={m.id}
                className="flex-shrink-0 w-64 p-3 rounded-xl bg-carbon-925 border border-line-subtle hover:border-pulse-400/35 transition-colors font-mono text-[11px] space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`px-1.5 py-0.5 rounded-md border text-[9px] font-semibold uppercase ${SEVERITY_BADGE[m.severity]}`}
                  >
                    {m.severity}
                  </span>
                  <span className="text-[10px] text-ink-500">
                    {new Date(m.timestampUtc).toISOString().slice(11, 19)}Z
                  </span>
                </div>
                <div className="font-sans text-xs text-ink-100 font-semibold truncate">{m.title}</div>
                <div className="font-sans text-[11px] text-ink-400 truncate">{m.description}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Virtualized Chronological Feed */}
      <div className="tn-panel overflow-hidden">
        <div className="px-4 py-3 tn-table-head grid grid-cols-12 gap-2">
          <div className="col-span-2">UTC Timestamp</div>
          <div className="col-span-1">Severity</div>
          <div className="col-span-2">Event Type</div>
          <div className="col-span-3">Source / Dest</div>
          <div className="col-span-4">User / Host / Summary</div>
        </div>

        {isLoading ? (
          <div className="py-12 text-center font-mono text-xs text-ink-400">
            Reconstructing incident timeline…
          </div>
        ) : isError ? (
          <div className="py-12 text-center font-mono text-xs text-crimson-300">
            Failed to load timeline.
          </div>
        ) : events.length === 0 ? (
          <div className="py-12 text-center font-mono text-xs text-ink-400">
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
                    className="px-4 grid grid-cols-12 gap-2 items-center border-b border-line-subtle/70 hover:bg-carbon-850/80 cursor-pointer font-mono text-[11px] transition-colors"
                  >
                    <div className="col-span-2 text-ink-300 truncate">
                      {new Date(ev.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}Z
                    </div>
                    <div className="col-span-1">
                      <span
                        className={`inline-flex px-1.5 py-0.5 rounded-md border text-[9px] font-semibold uppercase ${SEVERITY_BADGE[ev.severity]}`}
                      >
                        {ev.severity.slice(0, 4)}
                      </span>
                    </div>
                    <div className="col-span-2 text-signal-300 truncate">{ev.eventType}</div>
                    <div className="col-span-3 text-ink-300 truncate">
                      {ev.sourceIp || '—'}
                      {ev.destinationIp ? ` → ${ev.destinationIp}` : ''}
                    </div>
                    <div className="col-span-4 text-ink-400 truncate">
                      {ev.username ? `${ev.username} ` : ''}
                      {ev.hostname ? `@${ev.hostname} ` : ''}
                      <span className="text-ink-500">{ev.rawPayload}</span>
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
        <div onClick={() => setSelectedEvent(null)} className="tn-modal-overlay">
          <div
            onClick={(e) => e.stopPropagation()}
            className="tn-modal-card w-full max-w-2xl max-h-[85vh] flex flex-col"
          >
            <div className="flex items-center justify-between px-6 py-4 border-b border-line-subtle bg-carbon-925/60">
              <div className="flex items-center gap-2.5">
                <span
                  className={`px-2 py-0.5 rounded-md border text-[10px] font-mono font-semibold uppercase ${SEVERITY_BADGE[selectedEvent.severity]}`}
                >
                  {selectedEvent.severity}
                </span>
                <h3 className="font-display text-sm font-semibold text-ink-100">
                  {selectedEvent.eventType}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="tn-btn-icon"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-6 overflow-y-auto space-y-4 font-mono text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                  <div className="text-[10px] text-ink-500 mb-1">TIMESTAMP (UTC)</div>
                  <div className="text-ink-100">{selectedEvent.timestampUtc}</div>
                </div>
                <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                  <div className="text-[10px] text-ink-500 mb-1">PARSER / LINE</div>
                  <div className="text-signal-300">
                    {selectedEvent.parserName} · #{selectedEvent.rawRecordNumber}
                  </div>
                </div>
              </div>
              <div>
                <div className="tn-section-label mb-1.5">Raw Log Payload</div>
                <pre className="p-3.5 bg-carbon-950 border border-line-subtle rounded-xl text-[11px] text-ink-200 whitespace-pre-wrap break-all overflow-x-auto">
                  <code>{selectedEvent.rawPayload}</code>
                </pre>
              </div>
              <div>
                <div className="tn-section-label mb-1.5">Parsed Attributes</div>
                <pre className="p-3.5 bg-carbon-950 border border-line-subtle rounded-xl text-[11px] text-pulse-300 overflow-x-auto">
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
