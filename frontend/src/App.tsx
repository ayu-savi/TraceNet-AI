import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { useAuthStore } from './stores/authStore';
import { AppShell } from './components/layout/AppShell';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { DashboardPage } from './pages/DashboardPage';

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const isAuthenticated = useAuthStore((state) => state.isAuthenticated);
  return isAuthenticated ? <>{children}</> : <Navigate to="/login" replace />;
};

export const App: React.FC = () => {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />
        
        <Route
          path="/*"
          element={
            <ProtectedRoute>
              <AppShell>
                <Routes>
                  <Route path="/" element={<Navigate to="/dashboard" replace />} />
                  <Route path="/dashboard" element={<DashboardPage />} />
                  <Route
                    path="/investigations"
                    element={
                      <div className="p-8 text-center text-slate-400 font-mono text-sm border border-slate-800 rounded-xl bg-[#0a0f1d]">
                        Investigation Workspaces will be delivered in Phase 2.
                      </div>
                    }
                  />
                  <Route
                    path="/evidence"
                    element={
                      <div className="p-8 text-center text-slate-400 font-mono text-sm border border-slate-800 rounded-xl bg-[#0a0f1d]">
                        Atomic CAS Evidence Vault will be delivered in Phase 3.
                      </div>
                    }
                  />
                  <Route
                    path="/graph"
                    element={
                      <div className="p-8 text-center text-slate-400 font-mono text-sm border border-slate-800 rounded-xl bg-[#0a0f1d]">
                        Cytoscape.js Relationship Graph will be delivered in Phase 5.
                      </div>
                    }
                  />
                  <Route
                    path="/timeline"
                    element={
                      <div className="p-8 text-center text-slate-400 font-mono text-sm border border-slate-800 rounded-xl bg-[#0a0f1d]">
                        Chronological Incident Timeline will be delivered in Phase 5.
                      </div>
                    }
                  />
                  <Route
                    path="/threats"
                    element={
                      <div className="p-8 text-center text-slate-400 font-mono text-sm border border-slate-800 rounded-xl bg-[#0a0f1d]">
                        Threat Assessment & MITRE ATT&CK Matrix will be delivered in Phase 6.
                      </div>
                    }
                  />
                  <Route
                    path="/assistant"
                    element={
                      <div className="p-8 text-center text-slate-400 font-mono text-sm border border-slate-800 rounded-xl bg-[#0a0f1d]">
                        Investigation-Aware AI Copilot will be delivered in Phase 7.
                      </div>
                    }
                  />
                  <Route
                    path="/reports"
                    element={
                      <div className="p-8 text-center text-slate-400 font-mono text-sm border border-slate-800 rounded-xl bg-[#0a0f1d]">
                        Forensic Report PDF Generator will be delivered in Phase 7.
                      </div>
                    }
                  />
                  <Route
                    path="/settings"
                    element={
                      <div className="p-8 text-center text-slate-400 font-mono text-sm border border-slate-800 rounded-xl bg-[#0a0f1d]">
                        Settings & Tamper-Evident Audit Logs view.
                      </div>
                    }
                  />
                </Routes>
              </AppShell>
            </ProtectedRoute>
          }
        />
      </Routes>
    </BrowserRouter>
  );
};

export default App;
