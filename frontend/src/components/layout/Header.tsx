import React from 'react';
import { useAuthStore } from '../../stores/authStore';
import { Activity, LogOut, User as UserIcon, Shield } from 'lucide-react';

export const Header: React.FC = () => {
  const { user, logout } = useAuthStore();

  return (
    <header className="h-16 bg-[#0a0f1d]/90 backdrop-blur border-b border-slate-800/80 px-6 flex items-center justify-between sticky top-0 z-10">
      {/* Telemetry Status */}
      <div className="flex items-center space-x-4">
        <div className="flex items-center space-x-2 bg-slate-900 border border-slate-800 rounded-full px-3 py-1">
          <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
          <span className="text-[11px] font-mono font-medium text-emerald-400 tracking-wide">
            BACKEND CONNECTED : 8080
          </span>
        </div>
        <div className="hidden md:flex items-center space-x-1.5 text-xs text-slate-400 font-mono">
          <Activity className="w-3.5 h-3.5 text-amber-500" />
          <span>PostgreSQL 18.7 • Live Dev</span>
        </div>
      </div>

      {/* User Session & Actions */}
      <div className="flex items-center space-x-4">
        {user && (
          <div className="flex items-center space-x-3 bg-slate-900/80 border border-slate-800 rounded-lg px-3 py-1.5">
            <div className="w-7 h-7 rounded bg-amber-500/20 border border-amber-500/40 flex items-center justify-center">
              <UserIcon className="w-4 h-4 text-amber-400" />
            </div>
            <div className="text-left">
              <div className="text-xs font-semibold text-slate-200 leading-tight">
                {user.fullName}
              </div>
              <div className="text-[10px] font-mono text-amber-500/90 flex items-center space-x-1">
                <Shield className="w-2.5 h-2.5" />
                <span>{user.role.replace('ROLE_', '')}</span>
              </div>
            </div>
          </div>
        )}

        <button
          onClick={logout}
          title="Sign out"
          className="p-2 text-slate-400 hover:text-rose-400 hover:bg-rose-950/20 rounded-md transition-colors border border-transparent hover:border-rose-900/30"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
    </header>
  );
};
