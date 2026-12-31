import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  getMitreSummary,
  getThreatSummary,
  listAlerts,
  runThreatAssessment,
  triageAlert,
} from '../../api/threats';
import {
  AlertResponse,
  AlertSeverity,
  AlertStatus,
  ThreatAssessmentSummaryResponse,
} from '../../types/threat';
import { ThreatScoreGauge } from './ThreatScoreGauge';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Play,
  RefreshCw,
  ShieldAlert,
  Target,
  X,
} from 'lucide-react';

interface ThreatsTabProps {
  investigationId: string;
}

const SEVERITY_BADGES: Record<AlertSeverity, string> = {
  CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/50',
  HIGH: 'bg-orange-500/15 text-orange-400 border-orange-500/40',
  MEDIUM: 'bg-gold-500/10 text-gold-400 border-gold-500/30',
  LOW: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30',
};

const STATUS_BADGES: Record<AlertStatus, string> = {
  OPEN: 'bg-rose-500/10 text-rose-400 border-rose-500/30',
  ACKNOWLEDGED: 'bg-gold-500/10 text-gold-400 border-gold-500/30',
  DISMISSED: 'bg-slate-800 text-slate-400 border-slate-700',
  RESOLVED: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
};

function formatJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export const ThreatsTab: React.FC<ThreatsTabProps> = ({ investigationId }) => {
  const queryClient = useQueryClient();

  const [statusFilter, setStatusFilter] = useState<'' | AlertStatus>('');
  const [severityFilter, setSeverityFilter] = useState<'' | AlertSeverity>('');
  const [ruleCodeFilter, setRuleCodeFilter] = useState('');
  const [mitreFilter, setMitreFilter] = useState('');
  const [page, setPage] = useState(0);
  const [expandedAlertId, setExpandedAlertId] = useState<string | null>(null);
  const [triageNotesByAlert, setTriageNotesByAlert] = useState<Record<string, string>>({});
  const [lastAssessment, setLastAssessment] = useState<ThreatAssessmentSummaryResponse | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const pageSize = 20;

  const { data: summary } = useQuery({
    queryKey: ['threat-summary', investigationId],
    queryFn: () => getThreatSummary(investigationId),
  });

  const { data: mitre } = useQuery({
    queryKey: ['mitre-summary', investigationId],
    queryFn: () => getMitreSummary(investigationId),
  });

  const { data: alertsPage, isLoading: alertsLoading, isError: alertsError } = useQuery({
    queryKey: ['alerts', investigationId, { statusFilter, severityFilter, ruleCodeFilter, mitreFilter, page, pageSize }],
    queryFn: () =>
      listAlerts(investigationId, {
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
        ruleCode: ruleCodeFilter || undefined,
        mitreTechniqueId: mitreFilter || undefined,
        page,
        size: pageSize,
      }),
  });

  const assessMutation = useMutation({
    mutationFn: () => runThreatAssessment(investigationId),
    onSuccess: (result) => {
      setLastAssessment(result);
      setErrorMsg(null);
      queryClient.invalidateQueries({ queryKey: ['threat-summary', investigationId] });
      queryClient.invalidateQueries({ queryKey: ['mitre-summary', investigationId] });
      queryClient.invalidateQueries({ queryKey: ['alerts', investigationId] });
      queryClient.invalidateQueries({ queryKey: ['entities', investigationId] });
    },
    onError: (err: Error) => {
      setErrorMsg(err.message || 'Threat assessment failed.');
    },
  });

  const triageMutation = useMutation({
    mutationFn: ({ alertId, status, triageNotes }: { alertId: string; status: AlertStatus; triageNotes?: string }) =>
      triageAlert(investigationId, alertId, { status, triageNotes }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['alerts', investigationId] });
      queryClient.invalidateQueries({ queryKey: ['threat-summary', investigationId] });
      queryClient.invalidateQueries({ queryKey: ['mitre-summary', investigationId] });
    },
  });

  const handleTriage = (alert: AlertResponse, targetStatus: AlertStatus) => {
    const notes = triageNotesByAlert[alert.id]?.trim();
    triageMutation.mutate({
      alertId: alert.id,
      status: targetStatus,
      triageNotes: notes || undefined,
    });
  };

  return (
    <div className="space-y-5">
      {/* Header + Assess Button */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-mono font-semibold text-slate-100 uppercase tracking-wider flex items-center space-x-2">
            <ShieldAlert className="w-4 h-4 text-gold-500" />
            <span>Threat Assessment, MITRE ATT&amp;CK &amp; Alert Triage</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Auditable incident-scoped scoring with per-rule caps, observation-group duplicate
            damping, and strict 4-node causal pivot bonuses.
          </p>
        </div>

        <button
          type="button"
          onClick={() => assessMutation.mutate()}
          disabled={assessMutation.isPending}
          className="inline-flex items-center space-x-2 px-4 py-2.5 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs font-mono uppercase tracking-wider disabled:opacity-50 transition-colors flex-shrink-0"
        >
          {assessMutation.isPending ? (
            <>
              <RefreshCw className="w-4 h-4 animate-spin" />
              <span>Assessing…</span>
            </>
          ) : (
            <>
              <Play className="w-4 h-4" />
              <span>Run Threat Assessment</span>
            </>
          )}
        </button>
      </div>

      {lastAssessment && (
        <div className="p-3.5 rounded-xl border bg-emerald-950/35 border-emerald-800/80 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-emerald-300">
          <div className="flex items-center space-x-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
            <span>
              Assessment complete: Risk <strong>{lastAssessment.riskScore}/100</strong> (
              {lastAssessment.overallSeverity}) ·{' '}
              <strong>{lastAssessment.alertsGeneratedOrUpdated}</strong> alerts updated ·{' '}
              <strong>{lastAssessment.entitiesScored}</strong> entities scored ·{' '}
              <strong>{lastAssessment.causalPivotBonusCount}</strong> pivot bonus(es).
            </span>
          </div>
          <button
            type="button"
            onClick={() => setLastAssessment(null)}
            className="text-emerald-400/70 hover:text-emerald-300"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {errorMsg && (
        <div className="p-3.5 rounded-xl border bg-rose-950/40 border-rose-800/80 flex items-center space-x-2 text-xs font-mono text-rose-300">
          <AlertCircle className="w-4 h-4 flex-shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Gauge + Alert Status Counters */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 flex items-center">
          <ThreatScoreGauge
            score={summary?.riskScore ?? 0}
            severity={summary?.overallSeverity ?? 'LOW'}
          />
        </div>

        <div className="lg:col-span-2 bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono">
          <div className="p-3 bg-obsidian-950/60 border border-obsidian-800 rounded-lg">
            <div className="text-[10px] text-slate-400">OPEN</div>
            <div className="text-xl font-bold text-rose-400 mt-1">{summary?.openAlerts ?? 0}</div>
          </div>
          <div className="p-3 bg-obsidian-950/60 border border-obsidian-800 rounded-lg">
            <div className="text-[10px] text-slate-400">ACKNOWLEDGED</div>
            <div className="text-xl font-bold text-gold-400 mt-1">
              {summary?.acknowledgedAlerts ?? 0}
            </div>
          </div>
          <div className="p-3 bg-obsidian-950/60 border border-obsidian-800 rounded-lg">
            <div className="text-[10px] text-slate-400">RESOLVED</div>
            <div className="text-xl font-bold text-emerald-400 mt-1">
              {summary?.resolvedAlerts ?? 0}
            </div>
          </div>
          <div className="p-3 bg-obsidian-950/60 border border-obsidian-800 rounded-lg">
            <div className="text-[10px] text-slate-400">DISMISSED</div>
            <div className="text-xl font-bold text-slate-400 mt-1">
              {summary?.dismissedAlerts ?? 0}
            </div>
          </div>
        </div>
      </div>

      {/* MITRE ATT&CK Matrix Navigator */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-mono font-semibold text-slate-200 uppercase tracking-wider flex items-center space-x-2">
            <Target className="w-4 h-4 text-cyan-400" />
            <span>
              MITRE ATT&amp;CK Matrix ({mitre?.activeTechniqueCount ?? 0} active techniques)
            </span>
          </h3>
          {mitreFilter && (
            <button
              type="button"
              onClick={() => {
                setMitreFilter('');
                setPage(0);
              }}
              className="text-[11px] font-mono text-gold-400 hover:text-gold-300"
            >
              Clear Filter ({mitreFilter})
            </button>
          )}
        </div>

        {mitre && mitre.tactics.length > 0 ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {mitre.tactics.map((group) => (
              <div
                key={group.tactic}
                className="bg-obsidian-950/70 border border-obsidian-800 rounded-lg p-3 space-y-2"
              >
                <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
                  <span className="text-slate-300 font-semibold truncate">{group.tactic}</span>
                  <span className="text-cyan-400">{group.alertCount}</span>
                </div>
                <div className="space-y-1.5">
                  {group.techniques.map((tech) => {
                    const active = mitreFilter === tech.techniqueId;
                    return (
                      <button
                        key={tech.techniqueId}
                        type="button"
                        onClick={() => {
                          setMitreFilter(active ? '' : tech.techniqueId);
                          setPage(0);
                        }}
                        className={`w-full text-left p-2 rounded border transition-colors font-mono ${
                          active
                            ? 'bg-gold-500/15 border-gold-500/50 text-gold-300'
                            : 'bg-obsidian-900 border-obsidian-800 hover:border-cyan-500/40 text-slate-200'
                        }`}
                      >
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="font-semibold text-cyan-400">{tech.techniqueId}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded border text-[9px] font-semibold uppercase ${SEVERITY_BADGES[tech.maxSeverity]}`}
                          >
                            {tech.alertCount} hit{tech.alertCount === 1 ? '' : 's'}
                          </span>
                        </div>
                        <div className="text-[10px] text-slate-400 truncate mt-0.5">
                          {tech.techniqueName}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="py-6 text-center text-xs font-mono text-slate-400">
            No MITRE ATT&amp;CK techniques triggered yet. Run Threat Assessment after analyzing
            correlated entities.
          </div>
        )}
      </div>

      {/* Alert Filters */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-4 grid grid-cols-1 sm:grid-cols-4 gap-3">
        <select
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value as '' | AlertStatus);
            setPage(0);
          }}
          className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
        >
          <option value="">All Statuses</option>
          <option value="OPEN">OPEN</option>
          <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
          <option value="RESOLVED">RESOLVED</option>
          <option value="DISMISSED">DISMISSED</option>
        </select>

        <select
          value={severityFilter}
          onChange={(e) => {
            setSeverityFilter(e.target.value as '' | AlertSeverity);
            setPage(0);
          }}
          className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>

        <select
          value={ruleCodeFilter}
          onChange={(e) => {
            setRuleCodeFilter(e.target.value);
            setPage(0);
          }}
          className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
        >
          <option value="">All Rules</option>
          <option value="R-AUTH-001">R-AUTH-001</option>
          <option value="R-AUTH-002">R-AUTH-002</option>
          <option value="R-NET-001">R-NET-001</option>
          <option value="R-PIVOT-001">R-PIVOT-001</option>
        </select>

        <input
          type="text"
          value={mitreFilter}
          onChange={(e) => {
            setMitreFilter(e.target.value.toUpperCase());
            setPage(0);
          }}
          placeholder="MITRE ID (e.g., T1110)"
          className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500"
        />
      </div>

      {/* Alerts Triage List */}
      <div className="space-y-3">
        {alertsLoading ? (
          <div className="p-10 text-center bg-obsidian-900 border border-obsidian-800 rounded-xl font-mono text-xs text-slate-400">
            Loading threat alerts…
          </div>
        ) : alertsError ? (
          <div className="p-10 text-center bg-obsidian-900 border border-obsidian-800 rounded-xl font-mono text-xs text-rose-400">
            Failed to load alerts.
          </div>
        ) : alertsPage && alertsPage.items.length > 0 ? (
          alertsPage.items.map((alert) => {
            const expanded = expandedAlertId === alert.id;
            return (
              <div
                key={alert.id}
                className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 space-y-3"
              >
                <div className="flex flex-col md:flex-row md:items-start justify-between gap-3">
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
                      <span
                        className={`px-2 py-0.5 rounded border font-semibold uppercase ${SEVERITY_BADGES[alert.severity]}`}
                      >
                        {alert.severity} · {alert.riskScore}/100
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded border font-semibold uppercase ${STATUS_BADGES[alert.status]}`}
                      >
                        {alert.status}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-obsidian-950 border border-obsidian-800 text-gold-400">
                        {alert.ruleCode}
                      </span>
                      {alert.mitreTechniqueId && (
                        <span className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
                          {alert.mitreTechniqueId} · {alert.mitreTechniqueName}
                        </span>
                      )}
                    </div>
                    <h4 className="text-sm font-semibold text-slate-100">{alert.title}</h4>
                    <p className="text-xs text-slate-300 leading-relaxed">{alert.description}</p>
                    {alert.primaryEntityLabel && (
                      <div className="text-[11px] font-mono text-slate-400">
                        Primary Entity:{' '}
                        <span className="text-cyan-400">{alert.primaryEntityLabel}</span>
                      </div>
                    )}
                  </div>

                  <button
                    type="button"
                    onClick={() => setExpandedAlertId(expanded ? null : alert.id)}
                    className="inline-flex items-center space-x-1 px-2.5 py-1.5 rounded border border-obsidian-800 bg-obsidian-950 text-[11px] font-mono text-slate-300 hover:border-gold-500/40 flex-shrink-0"
                  >
                    <span>Score Breakdown</span>
                    {expanded ? (
                      <ChevronUp className="w-3.5 h-3.5" />
                    ) : (
                      <ChevronDown className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>

                {expanded && (
                  <div className="space-y-2 pt-2 border-t border-obsidian-800">
                    <div className="text-[10px] font-mono text-slate-400 uppercase">
                      Auditable Risk Score Breakdown
                    </div>
                    <pre className="p-3 bg-obsidian-950 border border-obsidian-800 rounded-lg text-[11px] font-mono text-cyan-300 overflow-x-auto">
                      <code>{formatJson(alert.scoreBreakdown)}</code>
                    </pre>
                    {alert.triageNotes && (
                      <div className="text-[11px] font-mono text-slate-300 bg-obsidian-950/60 border border-obsidian-800 rounded p-2.5">
                        Last triage note: {alert.triageNotes}
                      </div>
                    )}
                  </div>
                )}

                {/* Triage Controls */}
                <div className="pt-3 border-t border-obsidian-800 flex flex-col sm:flex-row sm:items-center gap-2">
                  <input
                    type="text"
                    value={triageNotesByAlert[alert.id] ?? ''}
                    onChange={(e) =>
                      setTriageNotesByAlert((prev) => ({
                        ...prev,
                        [alert.id]: e.target.value,
                      }))
                    }
                    placeholder="Optional triage notes…"
                    className="flex-1 px-3 py-1.5 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500"
                  />
                  <div className="flex items-center space-x-2 flex-shrink-0 font-mono text-[11px]">
                    <button
                      type="button"
                      onClick={() => handleTriage(alert, 'ACKNOWLEDGED')}
                      disabled={triageMutation.isPending}
                      className="px-2.5 py-1.5 rounded border border-gold-500/40 bg-gold-500/10 text-gold-400 hover:bg-gold-500/20 disabled:opacity-40"
                    >
                      Acknowledge
                    </button>
                    <button
                      type="button"
                      onClick={() => handleTriage(alert, 'RESOLVED')}
                      disabled={triageMutation.isPending}
                      className="px-2.5 py-1.5 rounded border border-emerald-500/40 bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20 disabled:opacity-40"
                    >
                      Resolve
                    </button>
                    <button
                      type="button"
                      onClick={() => handleTriage(alert, 'DISMISSED')}
                      disabled={triageMutation.isPending}
                      className="px-2.5 py-1.5 rounded border border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700 disabled:opacity-40"
                    >
                      Dismiss
                    </button>
                  </div>
                </div>
              </div>
            );
          })
        ) : (
          <div className="p-10 text-center bg-obsidian-900 border border-obsidian-800 rounded-xl font-mono text-xs text-slate-400">
            No alerts match your current filters. Click “Run Threat Assessment” to evaluate this
            investigation.
          </div>
        )}

        {alertsPage && alertsPage.totalPages > 1 && (
          <div className="px-4 py-3 border border-obsidian-800 rounded-xl bg-obsidian-900 flex items-center justify-between text-xs font-mono text-slate-400">
            <span>
              Page {alertsPage.page + 1} of {alertsPage.totalPages} · {alertsPage.totalElements}{' '}
              alerts
            </span>
            <div className="flex items-center space-x-2">
              <button
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                disabled={alertsPage.first}
                className="p-1.5 rounded border border-obsidian-800 hover:border-gold-500/40 disabled:opacity-40"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                onClick={() => setPage((p) => p + 1)}
                disabled={alertsPage.last}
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
