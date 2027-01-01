import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { apiClient } from '../api/client';
import { getDashboardSummary } from '../api/investigations';
import { useAuthStore } from '../stores/authStore';
import {
  PriorityBadge,
  StatusBadge,
} from '../components/investigation/InvestigationBadges';
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  FileSearch,
  FolderKanban,
  Layers,
  Plus,
  Server,
  ShieldAlert,
} from 'lucide-react';

interface HealthTelemetry {
  platform?: string;
  framework?: string;
  database?: string;
  databaseStatus?: string;
  schemaVersion?: string;
  security?: string;
}

interface HealthStatus {
  status: string;
  service?: string;
  profile?: string;
  version?: string;
  timestamp?: string;
  telemetry?: HealthTelemetry;
}

interface HealthQueryResult {
  health: HealthStatus;
  latencyMs: number | null;
}

const PRIORITY_ACCENT: Record<string, string> = {
  CRITICAL: 'bg-crimson-500',
  HIGH: 'bg-flare-400',
  MEDIUM: 'bg-signal-400',
  LOW: 'bg-ink-600',
};

export const DashboardPage: React.FC = () => {
  const { user } = useAuthStore();

  const { data: healthResult } = useQuery<HealthQueryResult>({
    queryKey: ['system-health'],
    queryFn: async () => {
      const start = performance.now();
      try {
        const res = await apiClient.get('/health');
        return {
          health: res.data.data as HealthStatus,
          latencyMs: Math.round(performance.now() - start),
        };
      } catch {
        return {
          health: { status: 'OFFLINE' },
          latencyMs: null,
        };
      }
    },
    staleTime: 30_000,
  });

  const {
    data: summary,
    isLoading: summaryLoading,
    isError: summaryError,
  } = useQuery({
    queryKey: ['dashboard-summary'],
    queryFn: getDashboardSummary,
  });

  const healthStatus = healthResult?.health ?? null;
  const backendLatency = healthResult?.latencyMs ?? null;

  const kpis = [
    {
      label: 'Total Cases',
      value: summary?.totalInvestigations ?? 0,
      sub: summary
        ? `${summary.openInvestigations} open · ${summary.activeInvestigations} active`
        : 'Accessible workspaces',
      icon: FolderKanban,
      accent: 'text-pulse-400 bg-pulse-400/10 border-pulse-400/25',
    },
    {
      label: 'CAS Vault Objects',
      value: summary?.totalEvidenceIngested ?? 0,
      sub: 'Immutable SHA-256 blobs',
      icon: FileSearch,
      accent: 'text-signal-400 bg-signal-400/10 border-signal-400/25',
    },
    {
      label: 'Parsed Events',
      value: summary?.totalEventsProcessed ?? 0,
      sub: 'Normalized forensic records',
      icon: Layers,
      accent: 'text-mint-400 bg-mint-400/10 border-mint-400/25',
    },
    {
      label: 'Critical Alerts',
      value: summary?.criticalAlertsCount ?? 0,
      sub: 'Open high-severity findings',
      icon: ShieldAlert,
      accent: 'text-crimson-400 bg-crimson-500/10 border-crimson-500/30',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Hero Command Banner */}
      <section className="tn-panel p-6 sm:p-7 relative overflow-hidden">
        <div
          aria-hidden="true"
          className="absolute -right-24 -top-24 w-72 h-72 rounded-full bg-pulse-400/10 blur-3xl pointer-events-none"
        />
        <div className="relative z-10 flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="space-y-2 max-w-2xl">
            <div className="inline-flex items-center gap-2 text-[10px] font-mono font-semibold text-pulse-400 uppercase tracking-[0.16em]">
              <span className="w-1.5 h-1.5 rounded-full bg-pulse-400 animate-pulse-dot" />
              <span>Investigation Terminal Operational</span>
            </div>
            <h1 className="font-display text-2xl sm:text-3xl font-bold text-ink-50 tracking-tight">
              Welcome back, {user?.fullName || 'Investigator'}
            </h1>
            <p className="text-[13px] text-ink-400 leading-relaxed">
              Running on {healthStatus?.telemetry?.framework || 'Spring Boot 3.4.3'} ·{' '}
              {healthStatus?.telemetry?.security || 'Stateless JWT RBAC'} ·{' '}
              {healthStatus?.telemetry?.database || 'PostgreSQL'}.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-3 px-4 py-2.5 rounded-xl bg-carbon-925 border border-line-subtle font-mono text-xs">
              <Server className="w-4 h-4 text-signal-400" />
              <div>
                <div className="text-[9px] text-ink-500 uppercase tracking-widest">
                  API Telemetry
                </div>
                <div
                  className={`font-semibold flex items-center gap-1.5 ${
                    healthStatus?.status === 'OFFLINE' ? 'text-crimson-400' : 'text-mint-300'
                  }`}
                >
                  <span>{healthStatus?.status || 'CHECKING'}</span>
                  {backendLatency !== null && (
                    <span className="text-ink-500 font-normal">{backendLatency}ms</span>
                  )}
                </div>
              </div>
            </div>

            <Link to="/investigations" className="tn-btn-primary">
              <Plus className="w-4 h-4" />
              <span>Open Registry</span>
            </Link>
          </div>
        </div>
      </section>

      {/* Bento KPI Row */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {kpis.map((kpi) => (
          <div
            key={kpi.label}
            className="tn-panel-interactive p-5 flex flex-col justify-between gap-4 group"
          >
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-mono font-medium uppercase tracking-wider text-ink-400">
                {kpi.label}
              </span>
              <div className={`w-8 h-8 rounded-xl border flex items-center justify-center ${kpi.accent}`}>
                <kpi.icon className="w-4 h-4" />
              </div>
            </div>
            <div>
              {summaryLoading ? (
                <div className="h-8 w-20 rounded-lg tn-shimmer" />
              ) : (
                <div className="font-mono text-3xl font-bold text-ink-50 tracking-tight">
                  {kpi.value}
                </div>
              )}
              <div className="text-[11px] font-mono text-ink-500 mt-1">{kpi.sub}</div>
            </div>
          </div>
        ))}
      </section>

      {/* Asymmetric 12-Col Bento: Recent Cases + System Invariants */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 tn-panel overflow-hidden">
          <div className="px-6 py-4 border-b border-line-subtle flex items-center justify-between">
            <h2 className="text-sm font-display font-semibold text-ink-100 flex items-center gap-2">
              <Clock className="w-4 h-4 text-pulse-400" />
              <span>Recent Investigations</span>
            </h2>
            <Link
              to="/investigations"
              className="text-xs font-mono text-pulse-400 hover:text-pulse-300 inline-flex items-center gap-1 transition-colors"
            >
              <span>View All</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          {summaryLoading ? (
            <div className="p-6 space-y-3">
              {[1, 2, 3].map((n) => (
                <div key={n} className="h-16 rounded-xl tn-shimmer" />
              ))}
            </div>
          ) : summaryError ? (
            <div className="py-12 px-6 text-center text-xs font-mono text-crimson-300">
              Failed to load dashboard summary. Verify backend availability.
            </div>
          ) : summary && summary.recentInvestigations.length > 0 ? (
            <div className="divide-y divide-line-subtle">
              {summary.recentInvestigations.map((inv) => (
                <Link
                  key={inv.id}
                  to={`/investigations/${inv.id}`}
                  className="relative flex items-center justify-between gap-4 px-6 py-4 hover:bg-carbon-850/75 transition-colors group"
                >
                  <span
                    aria-hidden="true"
                    className={`absolute left-0 top-3 bottom-3 w-[3px] rounded-r-full ${
                      PRIORITY_ACCENT[inv.priority] ?? 'bg-ink-600'
                    }`}
                  />
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[11px] font-mono font-semibold text-pulse-400">
                        {inv.referenceCode}
                      </span>
                      <StatusBadge status={inv.status} />
                      <PriorityBadge priority={inv.priority} />
                    </div>
                    <div className="text-sm font-medium text-ink-100 truncate group-hover:text-pulse-300 transition-colors">
                      {inv.title}
                    </div>
                    <div className="text-[11px] font-mono text-ink-500">
                      Lead: {inv.leadInvestigatorName} · {inv.memberCount}{' '}
                      {inv.memberCount === 1 ? 'member' : 'members'}
                    </div>
                  </div>
                  <div className="flex items-center gap-3 flex-shrink-0">
                    <span className="hidden sm:inline text-[11px] font-mono text-ink-500">
                      {new Date(inv.updatedAt).toLocaleDateString()}
                    </span>
                    <ArrowUpRight className="w-4 h-4 text-ink-500 group-hover:text-pulse-400 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 transition-all" />
                  </div>
                </Link>
              ))}
            </div>
          ) : (
            <div className="py-12 px-6 text-center space-y-4">
              <div className="text-xs font-mono text-ink-400">
                No accessible investigations yet.
              </div>
              <Link to="/investigations" className="tn-btn-primary">
                <span>Open Investigations</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          )}
        </div>

        <div className="lg:col-span-4 tn-panel p-6 flex flex-col justify-between space-y-5">
          <div className="space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-line-subtle">
              <h2 className="text-sm font-display font-semibold text-ink-100 flex items-center gap-2">
                <Activity className="w-4 h-4 text-signal-400" />
                <span>System Posture</span>
              </h2>
              <span className="text-[10px] font-mono font-semibold text-mint-300 bg-mint-500/10 border border-mint-500/30 px-2 py-0.5 rounded-full">
                LIVE
              </span>
            </div>

            <div className="space-y-2.5 font-mono text-xs">
              <div className="flex items-center justify-between p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                <span className="text-ink-400">JWT Auth</span>
                <span className="text-mint-300 font-semibold inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  ACTIVE
                </span>
              </div>

              <div className="flex items-center justify-between p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                <span className="text-ink-400">Database &amp; Schema</span>
                <span
                  className={`font-semibold inline-flex items-center gap-1.5 ${
                    healthStatus?.telemetry?.databaseStatus === 'UP'
                      ? 'text-mint-300'
                      : healthStatus?.status === 'OFFLINE'
                        ? 'text-crimson-300'
                        : 'text-ink-400'
                  }`}
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>
                    {healthStatus?.telemetry?.schemaVersion
                      ? `${healthStatus.telemetry.schemaVersion} (${healthStatus.telemetry.databaseStatus ?? 'UP'})`
                      : healthStatus?.status === 'OFFLINE'
                        ? 'OFFLINE'
                        : 'CHECKING'}
                  </span>
                </span>
              </div>

              <div className="flex items-center justify-between p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                <span className="text-ink-400">Case Access Guard</span>
                <span className="text-signal-300 font-semibold inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  ENABLED
                </span>
              </div>

              <div className="flex items-center justify-between p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                <span className="text-ink-400">Pending Review</span>
                <span className="text-flare-300 font-bold">
                  {summaryLoading ? '—' : summary?.pendingReviewInvestigations ?? 0}
                </span>
              </div>
            </div>
          </div>

          <Link to="/settings" className="tn-btn-secondary w-full justify-between">
            <span>Inspect Security &amp; Audit</span>
            <ArrowRight className="w-3.5 h-3.5 text-ink-400" />
          </Link>
        </div>
      </section>
    </div>
  );
};
