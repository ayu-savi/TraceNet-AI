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
import { ErrorBoundary } from './components/common/ErrorBoundary';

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
      <div className="min-h-screen bg-obsidian-950 flex items-center justify-center font-mono text-xs text-slate-400">
        Verifying forensic session...
      </div>
    );
  }

  return <>{children}</>;
};

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const isAuthenticated = useAuthStore((state) => state.isAuthenticated);
  return isAuthenticated ? <>{children}</> : <Navigate to="/login" replace />;
};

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
                      <div className="p-8 text-center text-slate-300 font-mono text-sm border border-obsidian-800 rounded-xl bg-obsidian-900 space-y-3">
                        <div>Evidence Vault is scoped per investigation.</div>
                        <div className="text-xs text-slate-400">
                          Open a case in the registry and switch to its Evidence tab to upload or inspect artifacts.
                        </div>
                        <Link
                          to="/investigations"
                          className="inline-block px-4 py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs uppercase tracking-wider transition-colors"
                        >
                          Go to Investigations
                        </Link>
                      </div>
                    }
                  />
                  <Route
                    path="/graph"
                    element={
                      <div className="p-8 text-center text-slate-300 font-mono text-sm border border-obsidian-800 rounded-xl bg-obsidian-900 space-y-3">
                        <div>Relationship Graph is scoped per investigation.</div>
                        <div className="text-xs text-slate-400">
                          Open a case in the registry and switch to its Graph tab to explore entity links.
                        </div>
                        <Link
                          to="/investigations"
                          className="inline-block px-4 py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs uppercase tracking-wider transition-colors"
                        >
                          Go to Investigations
                        </Link>
                      </div>
                    }
                  />
                  <Route
                    path="/timeline"
                    element={
                      <div className="p-8 text-center text-slate-300 font-mono text-sm border border-obsidian-800 rounded-xl bg-obsidian-900 space-y-3">
                        <div>Incident Timeline is scoped per investigation.</div>
                        <div className="text-xs text-slate-400">
                          Open a case in the registry and switch to its Timeline tab to inspect events chronologically.
                        </div>
                        <Link
                          to="/investigations"
                          className="inline-block px-4 py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs uppercase tracking-wider transition-colors"
                        >
                          Go to Investigations
                        </Link>
                      </div>
                    }
                  />
                  <Route
                    path="/threats"
                    element={
                      <div className="p-8 text-center text-slate-300 font-mono text-sm border border-obsidian-800 rounded-xl bg-obsidian-900 space-y-3">
                        <div>Threat Assessment &amp; Alerts are scoped per investigation.</div>
                        <div className="text-xs text-slate-400">
                          Open a case in the registry and switch to its Threats tab to score risk and triage alerts.
                        </div>
                        <Link
                          to="/investigations"
                          className="inline-block px-4 py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs uppercase tracking-wider transition-colors"
                        >
                          Go to Investigations
                        </Link>
                      </div>
                    }
                  />
                  <Route
                    path="/assistant"
                    element={
                      <div className="p-8 text-center text-slate-300 font-mono text-sm border border-obsidian-800 rounded-xl bg-obsidian-900 space-y-3">
                        <div>AI Investigation Copilot is scoped per investigation.</div>
                        <div className="text-xs text-slate-400">
                          Open a case in the registry and switch to its AI Assistant tab to query verified evidence.
                        </div>
                        <Link
                          to="/investigations"
                          className="inline-block px-4 py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs uppercase tracking-wider transition-colors"
                        >
                          Go to Investigations
                        </Link>
                      </div>
                    }
                  />
                  <Route
                    path="/reports"
                    element={
                      <div className="p-8 text-center text-slate-300 font-mono text-sm border border-obsidian-800 rounded-xl bg-obsidian-900 space-y-3">
                        <div>Forensic PDF Reports are scoped per investigation.</div>
                        <div className="text-xs text-slate-400">
                          Open a case in the registry and switch to its Reports tab to generate and download PDFs.
                        </div>
                        <Link
                          to="/investigations"
                          className="inline-block px-4 py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs uppercase tracking-wider transition-colors"
                        >
                          Go to Investigations
                        </Link>
                      </div>
                    }
                  />
                  <Route
                    path="/settings"
                    element={
                      <div className="p-8 text-center text-slate-400 font-mono text-sm border border-obsidian-800 rounded-xl bg-obsidian-900">
                        Settings &amp; Tamper-Evident Audit Logs view.
                      </div>
                    }
                  />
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
