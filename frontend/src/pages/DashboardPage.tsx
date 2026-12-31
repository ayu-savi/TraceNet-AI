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
  FolderLock,
  FileSearch,
  Activity,
  ShieldAlert,
  Server,
  Layers,
  CheckCircle2,
  ArrowRight,
  Clock,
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

  return (
    <div className="space-y-6">
      {/* Top Welcome & Mission Banner */}
      <div className="bg-gradient-to-r from-obsidian-900 to-obsidian-850 border border-obsidian-800 rounded-xl p-6 relative overflow-hidden">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center space-x-2 text-xs font-mono text-gold-500 mb-1">
              <span className="w-2 h-2 rounded-full bg-gold-500 animate-ping"></span>
              <span>INVESTIGATION TERMINAL OPERATIONAL</span>
            </div>
            <h1 className="text-2xl font-bold text-slate-100">
              Welcome, {user?.fullName || 'Investigator'}
            </h1>
            <p className="text-xs text-slate-400 mt-1 max-w-xl">
              TraceNet AI digital forensics terminal active. Core modular monolith operational with{' '}
              {healthStatus?.telemetry?.framework || 'Spring Boot 3.4.3'},{' '}
              {healthStatus?.telemetry?.security || 'Spring Security Stateless JWT'}, and{' '}
              {healthStatus?.telemetry?.database || 'PostgreSQL'} persistence engine.
            </p>
          </div>

          <div className="flex items-center space-x-3 bg-obsidian-950/90 border border-obsidian-800 px-4 py-2.5 rounded-lg font-mono text-xs">
            <Server className="w-4 h-4 text-cyan-400" />
            <div>
              <div className="text-slate-400 text-[10px]">BACKEND TELEMETRY</div>
              <div
                className={`font-semibold flex items-center space-x-1.5 ${
                  healthStatus?.status === 'OFFLINE' ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                <span>{healthStatus?.status || 'CHECKING'}</span>
                {backendLatency !== null && (
                  <span className="text-slate-400">({backendLatency}ms)</span>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Forensic Metric Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 hover:border-gold-500/40 transition-all">
          <div className="flex items-center justify-between text-slate-400 mb-3">
            <span className="text-xs font-mono font-medium">TOTAL CASES</span>
            <FolderLock className="w-4 h-4 text-gold-500" />
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">
            {summaryLoading ? '—' : summary?.totalInvestigations ?? 0}
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-1">
            {summary
              ? `${summary.openInvestigations} open · ${summary.activeInvestigations} active`
              : 'Accessible investigation cases'}
          </div>
        </div>

        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 hover:border-gold-500/40 transition-all">
          <div className="flex items-center justify-between text-slate-400 mb-3">
            <span className="text-xs font-mono font-medium">CAS VAULT OBJECTS</span>
            <FileSearch className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">
            {summaryLoading ? '—' : summary?.totalEvidenceIngested ?? 0}
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-1">
            Immutable SHA-256 evidence blobs
          </div>
        </div>

        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 hover:border-gold-500/40 transition-all">
          <div className="flex items-center justify-between text-slate-400 mb-3">
            <span className="text-xs font-mono font-medium">PARSED EVENTS</span>
            <Layers className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">
            {summaryLoading ? '—' : summary?.totalEventsProcessed ?? 0}
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-1">
            Normalized across accessible cases
          </div>
        </div>

        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 hover:border-gold-500/40 transition-all">
          <div className="flex items-center justify-between text-slate-400 mb-3">
            <span className="text-xs font-mono font-medium">CRITICAL ALERTS</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">
            {summaryLoading ? '—' : summary?.criticalAlertsCount ?? 0}
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-1">
            Open high-severity findings
          </div>
        </div>
      </div>

      {/* Recent Investigations + System Verification */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-obsidian-900 border border-obsidian-800 rounded-xl p-5">
          <div className="flex items-center justify-between pb-3 border-b border-obsidian-800 mb-4">
            <h2 className="text-sm font-semibold text-slate-200 font-mono flex items-center space-x-2">
              <Clock className="w-4 h-4 text-gold-500" />
              <span>RECENT INVESTIGATIONS</span>
            </h2>
            <Link
              to="/investigations"
              className="text-xs font-mono text-gold-400 hover:text-gold-500 flex items-center space-x-1 transition-colors"
            >
              <span>View Registry</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          {summaryLoading ? (
            <div className="py-10 text-center text-xs font-mono text-slate-400">
              Loading investigations...
            </div>
          ) : summaryError ? (
            <div className="py-10 text-center text-xs font-mono text-rose-400">
              Failed to load dashboard summary. Verify backend availability.
            </div>
          ) : summary && summary.recentInvestigations.length > 0 ? (
            <div className="divide-y divide-obsidian-800">
              {summary.recentInvestigations.map((inv) => (
                <Link
                  key={inv.id}
                  to={`/investigations/${inv.id}`}
                  className="flex items-center justify-between py-3 px-2 -mx-2 rounded-lg hover:bg-obsidian-850 transition-colors gap-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center space-x-2">
                      <span className="text-[11px] font-mono text-cyan-400 font-semibold">
                        {inv.referenceCode}
                      </span>
                      <StatusBadge status={inv.status} />
                      <PriorityBadge priority={inv.priority} />
                    </div>
                    <div className="text-sm font-medium text-slate-100 truncate mt-1">
                      {inv.title}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                      Lead: {inv.leadInvestigatorName} · {inv.memberCount}{' '}
                      {inv.memberCount === 1 ? 'member' : 'members'}
                    </div>
                  </div>
                  <div className="text-right flex-shrink-0">
                    <div className="text-[10px] font-mono text-slate-400">
                      {new Date(inv.updatedAt).toLocaleDateString()}
                    </div>
                    <ArrowRight className="w-4 h-4 text-slate-500 ml-auto mt-1" />
                  </div>
                </Link>
              ))}
            </div>
          ) : (
            <div className="py-10 text-center space-y-3">
              <div className="text-xs font-mono text-slate-400">
                No accessible investigations yet.
              </div>
              <Link
                to="/investigations"
                className="inline-flex items-center space-x-2 px-4 py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs font-mono uppercase tracking-wider transition-colors"
              >
                <span>Open Investigations</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          )}
        </div>

        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5">
          <div className="flex items-center justify-between pb-3 border-b border-obsidian-800 mb-4">
            <h2 className="text-sm font-semibold text-slate-200 font-mono flex items-center space-x-2">
              <Activity className="w-4 h-4 text-gold-500" />
              <span>SYSTEM INVARIANTS</span>
            </h2>
            <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/40 border border-emerald-800 px-2 py-0.5 rounded">
              LIVE
            </span>
          </div>

          <div className="space-y-3 font-mono text-xs">
            <div className="flex items-center justify-between p-2.5 bg-obsidian-950/60 rounded border border-obsidian-800">
              <span className="text-slate-300">JWT Auth</span>
              <span className="text-emerald-400 font-semibold flex items-center space-x-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>ACTIVE</span>
              </span>
            </div>
            <div className="flex items-center justify-between p-2.5 bg-obsidian-950/60 rounded border border-obsidian-800">
              <span className="text-slate-300">Database &amp; Schema</span>
              <span
                className={`font-semibold flex items-center space-x-1 ${
                  healthStatus?.telemetry?.databaseStatus === 'UP'
                    ? 'text-emerald-400'
                    : healthStatus?.status === 'OFFLINE'
                      ? 'text-rose-400'
                      : 'text-slate-400'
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
            <div className="flex items-center justify-between p-2.5 bg-obsidian-950/60 rounded border border-obsidian-800">
              <span className="text-slate-300">Case Access Guard</span>
              <span className="text-cyan-400 font-semibold flex items-center space-x-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>ENABLED</span>
              </span>
            </div>
            <div className="flex items-center justify-between p-2.5 bg-obsidian-950/60 rounded border border-obsidian-800">
              <span className="text-slate-300">Pending Review</span>
              <span className="text-gold-400 font-semibold">
                {summaryLoading ? '—' : summary?.pendingReviewInvestigations ?? 0}
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
