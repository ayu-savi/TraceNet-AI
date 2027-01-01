import React, { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiClient } from '../../api/client';
import { Sidebar } from './Sidebar';
import { Header } from './Header';

interface AppShellProps {
  children: React.ReactNode;
}

interface RibbonHealthPayload {
  profile?: string;
  telemetry?: {
    database?: string;
    schemaVersion?: string;
  };
}

export const AppShell: React.FC<AppShellProps> = ({ children }) => {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [utcNow, setUtcNow] = useState(() => new Date().toISOString().slice(11, 19));

  useEffect(() => {
    const timer = window.setInterval(() => {
      setUtcNow(new Date().toISOString().slice(11, 19));
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  const { data: health } = useQuery<RibbonHealthPayload>({
    queryKey: ['header-health'],
    queryFn: async () => {
      const res = await apiClient.get('/health');
      return (res.data?.data ?? {}) as RibbonHealthPayload;
    },
    staleTime: 30_000,
    refetchInterval: 60_000,
  });

  return (
    <div className="flex h-screen bg-carbon-950 text-ink-100 overflow-hidden">
      <Sidebar
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <Header onOpenMobileMenu={() => setMobileOpen(true)} />
        <main className="flex-1 overflow-y-auto tn-ambient-canvas p-4 sm:p-6 lg:p-8 relative">
          <div className="max-w-[1440px] mx-auto w-full animate-fade-up">{children}</div>
        </main>
        <footer className="hidden sm:flex h-7 px-6 bg-carbon-925 border-t border-line-subtle items-center justify-between text-[10px] font-mono text-ink-500 flex-shrink-0">
          <div className="flex items-center gap-4">
            <span>
              DB: <strong className="text-ink-300 font-medium">{health?.telemetry?.database ?? '—'}</strong>
            </span>
            <span>
              SCHEMA:{' '}
              <strong className="text-pulse-400 font-medium">
                {health?.telemetry?.schemaVersion ?? '—'}
              </strong>
            </span>
            <span>
              PROFILE: <strong className="text-ink-300 font-medium">{health?.profile ?? '—'}</strong>
            </span>
          </div>
          <div className="flex items-center gap-4">
            <span>CAS: SHA-256 READ-ONLY</span>
            <span className="text-ink-300">{utcNow} UTC</span>
          </div>
        </footer>
      </div>
    </div>
  );
};
