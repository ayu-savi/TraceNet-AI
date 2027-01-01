import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiClient } from '../../api/client';
import { useAuthStore } from '../../stores/authStore';
import { Activity, LogOut, User as UserIcon, Shield } from 'lucide-react';

interface HeaderHealthPayload {
  status?: string;
  profile?: string;
  telemetry?: {
    database?: string;
  };
}

export const Header: React.FC = () => {
  const { user, logout } = useAuthStore();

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
  const dbLabel = health?.telemetry?.database || 'Checking DB';
  const profileLabel = health?.profile || 'unknown';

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
    <header className="h-16 bg-obsidian-900/90 backdrop-blur border-b border-obsidian-800 px-6 flex items-center justify-between sticky top-0 z-10">
      {/* Live Telemetry Status */}
      <div className="flex items-center space-x-4">
        <div className="flex items-center space-x-2 bg-obsidian-950 border border-obsidian-800 rounded-full px-3 py-1">
          <span
            className={`w-2 h-2 rounded-full ${
              isUp ? 'bg-emerald-500 animate-pulse' : 'bg-rose-500'
            }`}
          />
          <span
            className={`text-[11px] font-mono font-medium tracking-wide ${
              isUp ? 'text-emerald-400' : 'text-rose-400'
            }`}
          >
            {isUp ? 'BACKEND ONLINE' : 'BACKEND OFFLINE'}
          </span>
        </div>
        <div className="hidden md:flex items-center space-x-1.5 text-xs text-slate-400 font-mono">
          <Activity className="w-3.5 h-3.5 text-gold-500" />
          <span>
            {dbLabel} • {profileLabel}
          </span>
        </div>
      </div>

      {/* User Session & Actions */}
      <div className="flex items-center space-x-4">
        {user && (
          <div className="flex items-center space-x-3 bg-obsidian-950/80 border border-obsidian-800 rounded-lg px-3 py-1.5">
            <div className="w-7 h-7 rounded bg-gold-500/20 border border-gold-500/40 flex items-center justify-center">
              <UserIcon className="w-4 h-4 text-gold-400" />
            </div>
            <div className="text-left">
              <div className="text-xs font-semibold text-slate-200 leading-tight">
                {user.fullName}
              </div>
              <div className="text-[10px] font-mono text-gold-500/90 flex items-center space-x-1">
                <Shield className="w-2.5 h-2.5" />
                <span>{user.role.replace('ROLE_', '')}</span>
              </div>
            </div>
          </div>
        )}

        <button
          onClick={handleLogout}
          title="Sign out"
          className="p-2 text-slate-400 hover:text-rose-400 hover:bg-rose-950/20 rounded-md transition-colors border border-transparent hover:border-rose-900/30"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
    </header>
  );
};
