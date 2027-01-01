import React from 'react';
import { useLocation } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { apiClient } from '../../api/client';
import { useAuthStore } from '../../stores/authStore';
import { LogOut, Menu, Shield } from 'lucide-react';

interface HeaderHealthPayload {
  status?: string;
  profile?: string;
  telemetry?: {
    database?: string;
  };
}

interface HeaderProps {
  onOpenMobileMenu: () => void;
}

const ROUTE_TITLES: Record<string, string> = {
  dashboard: 'Command Dashboard',
  investigations: 'Case Registry',
  evidence: 'Evidence Vault',
  graph: 'Attack Graph',
  timeline: 'Incident Timeline',
  threats: 'Threat Alerts',
  assistant: 'AI Copilot',
  reports: 'Forensic Reports',
  settings: 'Settings & Audit',
};

function getInitials(name?: string): string {
  if (!name) return 'TN';
  return name
    .split(/\s+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() ?? '')
    .join('');
}

export const Header: React.FC<HeaderProps> = ({ onOpenMobileMenu }) => {
  const { user, logout } = useAuthStore();
  const location = useLocation();

  const { data: health, isError } = useQuery<HeaderHealthPayload>({
    queryKey: ['header-health'],
    queryFn: async () => {
      const res = await apiClient.get('/health');
      return (res.data?.data ?? {}) as HeaderHealthPayload;
    },
    staleTime: 30_000,
    refetchInterval: 60_000,
  });

  const isUp = !isError && health?.status === 'UP';
  const segments = location.pathname.split('/').filter(Boolean);
  const rootSegment = segments[0] ?? 'dashboard';
  const breadcrumb =
    rootSegment === 'investigations' && segments.length > 1
      ? 'Case Workspace'
      : (ROUTE_TITLES[rootSegment] ?? 'Console');

  const handleLogout = async () => {
    try {
      await apiClient.post('/auth/logout');
    } catch {
      // Clear local session even if backend is unreachable
    } finally {
      logout();
    }
  };

  return (
    <header className="h-14 bg-carbon-925/85 backdrop-blur-md border-b border-line-subtle px-4 lg:px-6 flex items-center justify-between sticky top-0 z-10 flex-shrink-0">
      {/* Left: Mobile Trigger + Breadcrumb */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="tn-btn-icon lg:hidden"
        >
          <Menu className="w-4 h-4" />
        </button>

        <div className="flex items-center gap-2 min-w-0">
          <span className="hidden sm:inline text-[11px] font-mono text-ink-500 uppercase tracking-[0.14em]">
            tracenet
          </span>
          <span className="hidden sm:inline text-ink-600 font-mono text-xs">/</span>
          <span className="font-display font-semibold text-sm text-ink-100 truncate">
            {breadcrumb}
          </span>
        </div>
      </div>

      {/* Right: Live Health + User + Logout */}
      <div className="flex items-center gap-3">
        <div
          className={`flex items-center gap-2 rounded-full px-3 py-1 border text-[10px] font-mono font-semibold tracking-wider ${
            isUp
              ? 'bg-mint-500/10 border-mint-500/30 text-mint-300'
              : 'bg-crimson-500/10 border-crimson-500/35 text-crimson-300'
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full ${
              isUp ? 'bg-mint-400 animate-pulse-dot' : 'bg-crimson-400'
            }`}
          />
          <span className="hidden sm:inline">{isUp ? 'ONLINE' : 'OFFLINE'}</span>
        </div>

        {user && (
          <div className="flex items-center gap-2.5 bg-carbon-900 border border-line-subtle rounded-full pl-1.5 pr-3 py-1">
            <div className="w-7 h-7 rounded-full bg-gradient-to-br from-pulse-400/30 to-signal-400/25 border border-pulse-400/40 flex items-center justify-center text-[10px] font-display font-bold text-pulse-300">
              {getInitials(user.fullName)}
            </div>
            <div className="hidden md:block text-left leading-tight">
              <div className="text-[12px] font-medium text-ink-100 max-w-[140px] truncate">
                {user.fullName}
              </div>
              <div className="text-[9.5px] font-mono text-pulse-400 flex items-center gap-1">
                <Shield className="w-2.5 h-2.5" />
                <span>{user.role.replace('ROLE_', '')}</span>
              </div>
            </div>
          </div>
        )}

        <button
          type="button"
          onClick={handleLogout}
          title="Sign out"
          aria-label="Sign out"
          className="p-2 rounded-xl border border-line-subtle bg-carbon-900 text-ink-400 hover:text-crimson-300 hover:border-crimson-500/40 hover:bg-crimson-500/10 transition-colors"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
    </header>
  );
};
