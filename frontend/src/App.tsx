import React, { useEffect } from 'react';
import { BrowserRouter, Routes, Route, Navigate, Link } from 'react-router-dom';
import { useAuthStore } from './stores/authStore';
import { apiClient } from './api/client';
import { User } from './types/auth';
import { AppShell } from './components/layout/AppShell';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { DashboardPage } from './pages/DashboardPage';
import { InvestigationsPage } from './pages/InvestigationsPage';
import { InvestigationWorkspacePage } from './pages/InvestigationWorkspacePage';
import { SettingsPage } from './pages/SettingsPage';
import { ErrorBoundary } from './components/common/ErrorBoundary';
import { BrandLogo } from './components/common/BrandLogo';
import {
  ArrowRight,
  Clock,
  Cpu,
  FileSearch,
  FileText,
  Network,
  ShieldAlert,
} from 'lucide-react';

const SessionBootstrap: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const token = useAuthStore((state) => state.token);
  const isBootstrapping = useAuthStore((state) => state.isBootstrapping);
  const setUser = useAuthStore((state) => state.setUser);
  const setBootstrapping = useAuthStore((state) => state.setBootstrapping);
  const logout = useAuthStore((state) => state.logout);

  useEffect(() => {
    if (!token) {
      setBootstrapping(false);
      return;
    }

    let cancelled = false;
    apiClient
      .get('/auth/me')
      .then((res) => {
        if (!cancelled && res.data?.data) {
          setUser(res.data.data as User);
        }
      })
      .catch(() => {
        if (!cancelled) {
          logout();
        }
      });

    return () => {
      cancelled = true;
    };
  }, [token, setUser, setBootstrapping, logout]);

  if (isBootstrapping) {
    return (
      <div className="min-h-screen tn-ambient-canvas flex flex-col items-center justify-center gap-5">
        <BrandLogo />
        <div className="flex items-center gap-2.5 text-xs font-mono text-ink-400">
          <span className="w-3.5 h-3.5 border-2 border-pulse-400 border-t-transparent rounded-full animate-spin" />
          <span>Verifying forensic session...</span>
        </div>
      </div>
    );
  }

  return <>{children}</>;
};

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const isAuthenticated = useAuthStore((state) => state.isAuthenticated);
  return isAuthenticated ? <>{children}</> : <Navigate to="/login" replace />;
};

const ScopedModuleCard: React.FC<{
  icon: React.FC<{ className?: string }>;
  title: string;
  description: string;
  tabLabel: string;
}> = ({ icon: Icon, title, description, tabLabel }) => (
  <div className="max-w-xl mx-auto mt-10 tn-panel p-8 sm:p-10 text-center space-y-5 animate-fade-up">
    <div className="w-14 h-14 rounded-2xl bg-pulse-400/10 border border-pulse-400/30 flex items-center justify-center mx-auto shadow-glow-pulse">
      <Icon className="w-6 h-6 text-pulse-400" />
    </div>
    <div className="space-y-2">
      <div className="tn-section-label text-pulse-400">Case-Scoped Module</div>
      <h1 className="font-display text-xl font-bold text-ink-50">{title}</h1>
      <p className="text-sm text-ink-400 leading-relaxed">{description}</p>
      <p className="text-xs font-mono text-ink-500">
        Open an investigation from the registry and select its{' '}
        <span className="text-pulse-300">{tabLabel}</span> tab.
      </p>
    </div>
    <Link to="/investigations" className="tn-btn-primary">
      <span>Go to Investigations</span>
      <ArrowRight className="w-4 h-4" />
    </Link>
  </div>
);

export const App: React.FC = () => {
  return (
    <BrowserRouter>
      <SessionBootstrap>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />

          <Route
            path="/*"
            element={
              <ProtectedRoute>
                <AppShell>
                  <ErrorBoundary>
                    <Routes>
                      <Route path="/" element={<Navigate to="/dashboard" replace />} />
                      <Route path="/dashboard" element={<DashboardPage />} />
                      <Route path="/investigations" element={<InvestigationsPage />} />
                      <Route path="/investigations/:id/*" element={<InvestigationWorkspacePage />} />
                      <Route
                        path="/evidence"
                        element={
                          <ScopedModuleCard
                            icon={FileSearch}
                            title="Evidence Vault"
                            description="Artifacts are strictly isolated per investigation with SHA-256 content addressing and immutable provenance."
                            tabLabel="Evidence"
                          />
                        }
                      />
                      <Route
                        path="/graph"
                        element={
                          <ScopedModuleCard
                            icon={Network}
                            title="Attack Graph"
                            description="Entity topologies and causal pivot chains are computed within each investigation boundary."
                            tabLabel="Graph"
                          />
                        }
                      />
                      <Route
                        path="/timeline"
                        element={
                          <ScopedModuleCard
                            icon={Clock}
                            title="Incident Timeline"
                            description="Chronological reconstruction, density histograms, and milestones are scoped to a specific case."
                            tabLabel="Timeline"
                          />
                        }
                      />
                      <Route
                        path="/threats"
                        element={
                          <ScopedModuleCard
                            icon={ShieldAlert}
                            title="Threat Assessment & Alerts"
                            description="Incident-scoped risk scores, MITRE ATT&CK mappings, and triage workflows operate inside each case."
                            tabLabel="Threats"
                          />
                        }
                      />
                      <Route
                        path="/assistant"
                        element={
                          <ScopedModuleCard
                            icon={Cpu}
                            title="AI Investigation Copilot"
                            description="Every copilot response validates cited UUIDs exclusively against the active investigation."
                            tabLabel="AI Assistant"
                          />
                        }
                      />
                      <Route
                        path="/reports"
                        element={
                          <ScopedModuleCard
                            icon={FileText}
                            title="Forensic PDF Reports"
                            description="Generate SHA-256 sealed executive and technical PDF exports per investigation."
                            tabLabel="Reports"
                          />
                        }
                      />
                      <Route path="/settings" element={<SettingsPage />} />
                    </Routes>
                  </ErrorBoundary>
                </AppShell>
              </ProtectedRoute>
            }
          />
        </Routes>
      </SessionBootstrap>
    </BrowserRouter>
  );
};

export default App;
