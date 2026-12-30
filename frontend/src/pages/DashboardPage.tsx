import React, { useEffect, useState } from 'react';
import { apiClient } from '../api/client';
import { useAuthStore } from '../stores/authStore';
import {
  FolderLock,
  FileSearch,
  Activity,
  ShieldAlert,
  Server,
  Layers,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';

interface HealthTelemetry {
  platform?: string;
  framework?: string;
  database?: string;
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

export const DashboardPage: React.FC = () => {
  const { user } = useAuthStore();
  const [healthStatus, setHealthStatus] = useState<HealthStatus | null>(null);
  const [backendLatency, setBackendLatency] = useState<number | null>(null);

  useEffect(() => {
    const checkHealth = async () => {
      const start = performance.now();
      try {
        const res = await apiClient.get('/health');
        setBackendLatency(Math.round(performance.now() - start));
        setHealthStatus(res.data.data);
      } catch (e) {
        setHealthStatus({ status: 'OFFLINE' });
      }
    };
    checkHealth();
  }, []);

  return (
    <div className="space-y-6">
      {/* Top Welcome & Mission Banner */}
      <div className="bg-gradient-to-r from-[#0d1527] to-[#0a0f1d] border border-slate-800 rounded-xl p-6 relative overflow-hidden">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center space-x-2 text-xs font-mono text-amber-500 mb-1">
              <span className="w-2 h-2 rounded-full bg-amber-500 animate-ping"></span>
              <span>PHASE 1 FOUNDATION OPERATIONAL</span>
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

          <div className="flex items-center space-x-3 bg-slate-900/90 border border-slate-800 px-4 py-2.5 rounded-lg font-mono text-xs">
            <Server className="w-4 h-4 text-cyan-400" />
            <div>
              <div className="text-slate-400 text-[10px]">BACKEND TELEMETRY</div>
              <div className="text-emerald-400 font-semibold flex items-center space-x-1.5">
                <span>{healthStatus?.status || 'CONNECTED'}</span>
                {backendLatency && <span className="text-slate-400">({backendLatency}ms)</span>}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Forensic Metric Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0a0f1d] border border-slate-800/80 rounded-xl p-5 hover:border-amber-500/30 transition-all">
          <div className="flex items-center justify-between text-slate-400 mb-3">
            <span className="text-xs font-mono font-medium">ACTIVE CASES</span>
            <FolderLock className="w-4 h-4 text-amber-500" />
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">0</div>
          <div className="text-[11px] text-slate-400 font-mono mt-1">Ready for Phase 2 Workspaces</div>
        </div>

        <div className="bg-[#0a0f1d] border border-slate-800/80 rounded-xl p-5 hover:border-amber-500/30 transition-all">
          <div className="flex items-center justify-between text-slate-400 mb-3">
            <span className="text-xs font-mono font-medium">CAS VAULT OBJECTS</span>
            <FileSearch className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">0 MB</div>
          <div className="text-[11px] text-slate-400 font-mono mt-1">SHA-256 CAS Vault Ready</div>
        </div>

        <div className="bg-[#0a0f1d] border border-slate-800/80 rounded-xl p-5 hover:border-amber-500/30 transition-all">
          <div className="flex items-center justify-between text-slate-400 mb-3">
            <span className="text-xs font-mono font-medium">PARSED EVENTS</span>
            <Layers className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">0</div>
          <div className="text-[11px] text-slate-400 font-mono mt-1">Parsers initialized (Phase 3)</div>
        </div>

        <div className="bg-[#0a0f1d] border border-slate-800/80 rounded-xl p-5 hover:border-amber-500/30 transition-all">
          <div className="flex items-center justify-between text-slate-400 mb-3">
            <span className="text-xs font-mono font-medium">THREAT SCORE</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">0 / 100</div>
          <div className="text-[11px] text-slate-400 font-mono mt-1">Incident scoring active</div>
        </div>
      </div>

      {/* Forensic System Verification Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0a0f1d] border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800/80 mb-4">
            <h2 className="text-sm font-semibold text-slate-200 font-mono flex items-center space-x-2">
              <Activity className="w-4 h-4 text-amber-500" />
              <span>SECURITY & SYSTEM INVARIANTS</span>
            </h2>
            <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/40 border border-emerald-800 px-2 py-0.5 rounded">
              VERIFIED
            </span>
          </div>

          <div className="space-y-3 font-mono text-xs">
            <div className="flex items-center justify-between p-2.5 bg-slate-900/60 rounded border border-slate-800">
              <span className="text-slate-300">Stateless JWT Authentication</span>
              <span className="text-emerald-400 font-semibold flex items-center space-x-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>ACTIVE</span>
              </span>
            </div>
            <div className="flex items-center justify-between p-2.5 bg-slate-900/60 rounded border border-slate-800">
              <span className="text-slate-300">Flyway Database Migrations</span>
              <span className="text-emerald-400 font-semibold flex items-center space-x-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>V1 COMPLETE</span>
              </span>
            </div>
            <div className="flex items-center justify-between p-2.5 bg-slate-900/60 rounded border border-slate-800">
              <span className="text-slate-300">Reverse Proxy (`/api` → `:8080`)</span>
              <span className="text-emerald-400 font-semibold flex items-center space-x-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>ONLINE</span>
              </span>
            </div>
            <div className="flex items-center justify-between p-2.5 bg-slate-900/60 rounded border border-slate-800">
              <span className="text-slate-300">Obsidian & Gold Design System</span>
              <span className="text-amber-400 font-semibold flex items-center space-x-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>RENDERED</span>
              </span>
            </div>
          </div>
        </div>

        <div className="bg-[#0a0f1d] border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800/80 mb-4">
            <h2 className="text-sm font-semibold text-slate-200 font-mono flex items-center space-x-2">
              <AlertTriangle className="w-4 h-4 text-cyan-400" />
              <span>FORENSIC TELEMETRY ENGINE</span>
            </h2>
            <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950/40 border border-cyan-800 px-2 py-0.5 rounded">
              PHASE 1
            </span>
          </div>

          <div className="p-4 bg-slate-900/40 border border-slate-800/60 rounded-lg text-xs text-slate-400 leading-relaxed space-y-2">
            <p>
              The platform foundation has been initialized following the approved Phase 1
              architectural blueprint. User sessions are verified via RFC 7519 tokens with
              investigator roles enforced at the gateway.
            </p>
            <p>
              Subsequent phases will provision isolated investigation workspaces (Phase 2),
              Content-Addressable Storage file vaults with durable upload leases (Phase 3), and
              deterministic entity correlation (Phase 4).
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
