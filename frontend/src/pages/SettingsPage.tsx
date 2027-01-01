import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { apiClient } from '../api/client';
import { useAuthStore } from '../stores/authStore';
import { AuditLogsTable } from '../components/audit/AuditLogsTable';
import { ArrowRight, Lock, LogOut, Shield, ShieldCheck, User as UserIcon } from 'lucide-react';

interface SecurityHealthPayload {
  profile?: string;
  telemetry?: {
    database?: string;
    databaseStatus?: string;
    schemaVersion?: string;
    security?: string;
  };
}

export const SettingsPage: React.FC = () => {
  const { user, logout } = useAuthStore();
  const [signingOut, setSigningOut] = useState(false);

  const canReadSystemAudit = user?.role === 'ROLE_ADMIN' || user?.role === 'ROLE_AUDITOR';

  const { data: health } = useQuery<SecurityHealthPayload>({
    queryKey: ['security-health'],
    queryFn: async () => {
      const res = await apiClient.get('/health');
      return (res.data?.data ?? {}) as SecurityHealthPayload;
    },
    staleTime: 30_000,
  });

  const handleSignOut = async () => {
    setSigningOut(true);
    try {
      await apiClient.post('/auth/logout');
    } catch {
      // Clear local session even if server is unreachable
    } finally {
      logout();
      setSigningOut(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Masthead */}
      <div className="tn-panel p-6 flex flex-col md:flex-row md:items-center justify-between gap-4 relative overflow-hidden">
        <div
          aria-hidden="true"
          className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-pulse-400/70 via-iris-400/40 to-transparent"
        />
        <div className="space-y-1">
          <div className="inline-flex items-center gap-2 text-[10px] font-mono font-semibold text-pulse-400 uppercase tracking-[0.16em]">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Security &amp; Audit Control</span>
          </div>
          <h1 className="font-display text-2xl font-bold text-ink-50">
            Settings &amp; Forensic Audit Logs
          </h1>
          <p className="text-xs text-ink-400">
            Active session posture, access role visibility, and immutable mutation history.
          </p>
        </div>

        <button
          type="button"
          onClick={handleSignOut}
          disabled={signingOut}
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl border border-crimson-500/40 bg-crimson-500/10 text-crimson-300 hover:bg-crimson-500/20 text-xs font-mono font-semibold transition-colors disabled:opacity-50"
        >
          <LogOut className="w-4 h-4" />
          <span>{signingOut ? 'Signing Out...' : 'Audit & Sign Out'}</span>
        </button>
      </div>

      {/* Session & Security Posture */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="tn-panel p-6 space-y-4 font-mono text-xs">
          <div className="flex items-center gap-2 text-ink-100 font-display font-semibold text-sm">
            <UserIcon className="w-4 h-4 text-pulse-400" />
            <span>Active Session</span>
          </div>
          <div className="space-y-2.5">
            <div className="flex justify-between gap-3 p-2.5 rounded-xl bg-carbon-925 border border-line-subtle">
              <span className="text-ink-400">Name</span>
              <span className="text-ink-100 truncate">{user?.fullName ?? 'Unknown'}</span>
            </div>
            <div className="flex justify-between gap-3 p-2.5 rounded-xl bg-carbon-925 border border-line-subtle">
              <span className="text-ink-400">Username</span>
              <span className="text-pulse-400">@{user?.username ?? '—'}</span>
            </div>
            <div className="flex justify-between items-center gap-3 p-2.5 rounded-xl bg-carbon-925 border border-line-subtle">
              <span className="text-ink-400">Global Role</span>
              <span className="px-2.5 py-0.5 rounded-full bg-pulse-400/10 border border-pulse-400/30 text-pulse-300 text-[10px] font-semibold">
                {user?.role ?? '—'}
              </span>
            </div>
            <div className="flex justify-between gap-3 p-2.5 rounded-xl bg-carbon-925 border border-line-subtle">
              <span className="text-ink-400">Session Mode</span>
              <span className="text-ink-200 text-right">Stateless JWT (client-cleared)</span>
            </div>
          </div>
        </div>

        <div className="tn-panel p-6 space-y-4 font-mono text-xs">
          <div className="flex items-center gap-2 text-ink-100 font-display font-semibold text-sm">
            <Shield className="w-4 h-4 text-signal-400" />
            <span>Security Controls</span>
          </div>
          <div className="space-y-2.5">
            <div className="flex justify-between gap-3 p-2.5 rounded-xl bg-carbon-925 border border-line-subtle">
              <span className="text-ink-400">Profile</span>
              <span className="text-ink-100">{health?.profile ?? 'checking...'}</span>
            </div>
            <div className="flex justify-between gap-3 p-2.5 rounded-xl bg-carbon-925 border border-line-subtle">
              <span className="text-ink-400">Database</span>
              <span className="text-mint-300">
                {health?.telemetry?.database ?? '—'} ({health?.telemetry?.databaseStatus ?? '—'})
              </span>
            </div>
            <div className="flex justify-between gap-3 p-2.5 rounded-xl bg-carbon-925 border border-line-subtle">
              <span className="text-ink-400">Schema</span>
              <span className="text-signal-300">{health?.telemetry?.schemaVersion ?? '—'}</span>
            </div>
            <div className="flex justify-between gap-3 p-2.5 rounded-xl bg-carbon-925 border border-line-subtle">
              <span className="text-ink-400">Security Engine</span>
              <span className="text-ink-200 text-right">
                {health?.telemetry?.security ?? 'Stateless JWT'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* System Audit Logs */}
      {canReadSystemAudit ? (
        <AuditLogsTable title="System-Wide Audit Logs" />
      ) : (
        <div className="tn-panel p-10 text-center space-y-4">
          <div className="w-12 h-12 rounded-2xl bg-pulse-400/10 border border-pulse-400/30 flex items-center justify-center mx-auto">
            <Lock className="w-5 h-5 text-pulse-400" />
          </div>
          <div className="font-display text-base font-bold text-ink-100">
            System-wide audit logs require ADMIN or AUDITOR role.
          </div>
          <p className="text-xs font-mono text-ink-400 max-w-lg mx-auto">
            You can inspect investigation-scoped audit trails directly inside any case workspace
            you have access to.
          </p>
          <Link to="/investigations" className="tn-btn-primary">
            <span>Open Investigations</span>
            <ArrowRight className="w-4 h-4" />
          </Link>
        </div>
      )}
    </div>
  );
};
