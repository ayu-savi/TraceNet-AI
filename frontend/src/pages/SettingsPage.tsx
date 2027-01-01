import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { apiClient } from '../api/client';
import { useAuthStore } from '../stores/authStore';
import { AuditLogsTable } from '../components/audit/AuditLogsTable';
import { Lock, LogOut, Shield, ShieldCheck, User as UserIcon } from 'lucide-react';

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
      {/* Header */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2 text-xs font-mono text-gold-500 mb-1">
            <ShieldCheck className="w-4 h-4" />
            <span>SECURITY &amp; AUDIT CONTROL</span>
          </div>
          <h1 className="text-xl font-bold text-slate-100">Settings &amp; Forensic Audit Logs</h1>
          <p className="text-xs text-slate-400 mt-1">
            Active session posture, access role visibility, and immutable mutation history.
          </p>
        </div>

        <button
          type="button"
          onClick={handleSignOut}
          disabled={signingOut}
          className="inline-flex items-center space-x-2 px-4 py-2 rounded-lg border border-rose-500/40 bg-rose-950/30 text-rose-300 hover:bg-rose-950/50 text-xs font-mono font-semibold transition-colors disabled:opacity-50"
        >
          <LogOut className="w-4 h-4" />
          <span>{signingOut ? 'Signing Out...' : 'Audit & Sign Out'}</span>
        </button>
      </div>

      {/* Session & Security Posture */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 space-y-3 font-mono text-xs">
          <div className="flex items-center space-x-2 text-slate-200 font-semibold uppercase tracking-wider">
            <UserIcon className="w-4 h-4 text-gold-500" />
            <span>Active Session</span>
          </div>
          <div className="space-y-2 text-slate-300">
            <div className="flex justify-between gap-3">
              <span className="text-slate-400">Name</span>
              <span className="text-slate-100 truncate">{user?.fullName ?? 'Unknown'}</span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-slate-400">Username</span>
              <span className="text-cyan-400">@{user?.username ?? '—'}</span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-slate-400">Global Role</span>
              <span className="px-2 py-0.5 rounded bg-gold-500/10 border border-gold-500/30 text-gold-400 text-[10px]">
                {user?.role ?? '—'}
              </span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-slate-400">Session Mode</span>
              <span className="text-slate-200">Stateless JWT (client-cleared on logout)</span>
            </div>
          </div>
        </div>

        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 space-y-3 font-mono text-xs">
          <div className="flex items-center space-x-2 text-slate-200 font-semibold uppercase tracking-wider">
            <Shield className="w-4 h-4 text-cyan-400" />
            <span>Security Controls</span>
          </div>
          <div className="space-y-2 text-slate-300">
            <div className="flex justify-between gap-3">
              <span className="text-slate-400">Profile</span>
              <span className="text-slate-100">{health?.profile ?? 'checking...'}</span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-slate-400">Database</span>
              <span className="text-emerald-400">
                {health?.telemetry?.database ?? '—'} ({health?.telemetry?.databaseStatus ?? '—'})
              </span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-slate-400">Schema</span>
              <span className="text-cyan-400">{health?.telemetry?.schemaVersion ?? '—'}</span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-slate-400">Security Engine</span>
              <span className="text-slate-200 text-right">{health?.telemetry?.security ?? 'Stateless JWT'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* System Audit Logs */}
      {canReadSystemAudit ? (
        <AuditLogsTable title="System-Wide Audit Logs" />
      ) : (
        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-8 text-center space-y-3 font-mono">
          <Lock className="w-6 h-6 text-gold-500 mx-auto" />
          <div className="text-sm text-slate-200 font-semibold">
            System-wide audit logs require ADMIN or AUDITOR role.
          </div>
          <div className="text-xs text-slate-400 max-w-lg mx-auto">
            You can inspect investigation-scoped audit trails directly inside any case workspace you have access to.
          </div>
          <Link
            to="/investigations"
            className="inline-block px-4 py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs uppercase tracking-wider transition-colors"
          >
            Open Investigations
          </Link>
        </div>
      )}
    </div>
  );
};
