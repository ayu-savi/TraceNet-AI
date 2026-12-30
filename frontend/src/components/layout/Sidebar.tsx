import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  ShieldAlert,
  LayoutDashboard,
  FolderLock,
  FileSearch,
  Network,
  Clock,
  Cpu,
  FileText,
  Settings,
} from 'lucide-react';

export const Sidebar: React.FC = () => {
  const navItems = [
    { name: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
    { name: 'Investigations', path: '/investigations', icon: FolderLock },
    { name: 'Evidence Vault', path: '/evidence', icon: FileSearch },
    { name: 'Intelligence Graph', path: '/graph', icon: Network },
    { name: 'Incident Timeline', path: '/timeline', icon: Clock },
    { name: 'Threat Alerts', path: '/threats', icon: ShieldAlert },
    { name: 'AI Copilot', path: '/assistant', icon: Cpu },
    { name: 'Forensic Reports', path: '/reports', icon: FileText },
    { name: 'Settings & Audit', path: '/settings', icon: Settings },
  ];

  return (
    <aside className="w-64 bg-[#0a0f1d] border-r border-slate-800 flex flex-col z-20">
      {/* Brand Header */}
      <div className="h-16 flex items-center px-6 border-b border-slate-800/80 bg-[#070a13]">
        <div className="flex items-center space-x-3">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-amber-500 to-amber-700 p-0.5 flex items-center justify-center shadow-lg shadow-amber-500/20">
            <ShieldAlert className="w-5 h-5 text-slate-950 stroke-[2.5]" />
          </div>
          <div>
            <span className="font-bold tracking-wider text-slate-100 text-base">
              TRACENET<span className="text-amber-500 ml-1">AI</span>
            </span>
            <div className="text-[10px] text-slate-400 font-mono tracking-widest uppercase">
              Forensic OS 2.0
            </div>
          </div>
        </div>
      </div>

      {/* Navigation items */}
      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        <div className="px-3 pb-2 text-[11px] font-semibold text-slate-400 uppercase tracking-wider font-mono">
          Operations
        </div>
        {navItems.map((item) => (
          <NavLink
            key={item.name}
            to={item.path}
            className={({ isActive }) =>
              `flex items-center px-3 py-2.5 rounded-md text-xs font-medium transition-all group ${
                isActive
                  ? 'bg-amber-500/10 text-amber-400 border border-amber-500/30 shadow-inner'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`
            }
          >
            <item.icon className="w-4 h-4 mr-3 text-slate-400 group-hover:text-amber-400 transition-colors" />
            <span>{item.name}</span>
          </NavLink>
        ))}
      </nav>

      {/* Forensic Node Identity */}
      <div className="p-4 border-t border-slate-800/80 bg-[#070a13]/80">
        <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 mb-1">
          <span>CAS VAULT NODE</span>
          <span className="text-emerald-400">READY</span>
        </div>
        <div className="text-[10px] font-mono text-slate-400 truncate">
          SHA256: 42a78fbc...0d5b
        </div>
      </div>
    </aside>
  );
};
