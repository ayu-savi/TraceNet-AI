import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { apiClient, extractApiErrorMessage } from '../api/client';
import { useAuthStore } from '../stores/authStore';
import { ApiResponse, AuthResponseData } from '../types/auth';
import { ShieldAlert, Lock, User as UserIcon, ArrowRight, AlertCircle, CheckCircle2 } from 'lucide-react';

export const LoginPage: React.FC = () => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const setAuth = useAuthStore((state) => state.setAuth);
  const navigate = useNavigate();

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      const response = await apiClient.post<ApiResponse<AuthResponseData>>('/auth/login', {
        username,
        password,
      });

      if (response.data.success && response.data.data) {
        setAuth(response.data.data.user, response.data.data.token);
        navigate('/dashboard');
      } else {
        setError(response.data.error?.message || 'Authentication rejected by security provider');
      }
    } catch (err) {
      setError(
        extractApiErrorMessage(
          err,
          'Failed to connect to authentication server. Verify backend is running on :8080'
        )
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#070a13] flex flex-col justify-center items-center p-6 relative overflow-hidden">
      {/* Background Cyber Grid Accent */}
      <div className="absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-25"></div>

      {/* Cyber Auth Card */}
      <div className="w-full max-w-md bg-[#0a0f1d] border border-slate-800 rounded-xl p-8 relative z-10 shadow-2xl shadow-black/80">
        <div className="flex items-center space-x-3 mb-6">
          <div className="w-10 h-10 rounded-lg bg-gradient-to-br from-amber-500 to-amber-700 p-0.5 flex items-center justify-center shadow-lg shadow-amber-500/20">
            <ShieldAlert className="w-6 h-6 text-slate-950 stroke-[2.5]" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-wide text-slate-100">
              TRACENET<span className="text-amber-500 ml-1">AI</span>
            </h1>
            <p className="text-xs font-mono text-slate-400">Forensic Investigation Terminal</p>
          </div>
        </div>

        <div className="mb-6">
          <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider font-mono">
            Investigator Sign-in
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Enter authorized security credentials to access case telemetry.
          </p>
        </div>

        {error && (
          <div className="mb-4 p-3 bg-rose-950/40 border border-rose-800/80 rounded-lg flex items-start space-x-2.5 text-xs text-rose-300">
            <AlertCircle className="w-4 h-4 text-rose-400 flex-shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleLogin} className="space-y-4">
          <div>
            <label className="block text-xs font-mono font-medium text-slate-300 mb-1.5">
              Username
            </label>
            <div className="relative">
              <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                <UserIcon className="w-4 h-4 text-slate-400" />
              </div>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                className="w-full pl-9 pr-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-100 placeholder-slate-400 focus:outline-none focus:border-amber-500 focus:ring-1 focus:ring-amber-500 transition-colors font-mono"
                placeholder="investigator"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-mono font-medium text-slate-300 mb-1.5">
              Password
            </label>
            <div className="relative">
              <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                <Lock className="w-4 h-4 text-slate-400" />
              </div>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="w-full pl-9 pr-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-100 placeholder-slate-400 focus:outline-none focus:border-amber-500 focus:ring-1 focus:ring-amber-500 transition-colors font-mono"
                placeholder="••••••••••••"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full mt-2 py-2.5 px-4 bg-gradient-to-r from-amber-500 to-amber-600 hover:from-amber-400 hover:to-amber-500 text-slate-950 font-bold text-xs uppercase tracking-wider rounded-lg shadow-lg shadow-amber-500/20 flex items-center justify-center space-x-2 transition-all disabled:opacity-50"
          >
            <span>{loading ? 'Authenticating...' : 'Authenticate'}</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </form>

        {/* Dev Admin Provisioning Info */}
        <div className="mt-6 pt-5 border-t border-slate-800/80">
          <div className="text-[11px] font-mono text-slate-400 flex items-center space-x-1.5 mb-2">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            <span>Dev Admin Provisioning:</span>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded p-2.5 text-xs font-mono text-slate-300 space-y-1">
            <div className="flex justify-between">
              <span className="text-slate-400">User:</span>
              <span className="text-amber-400 font-semibold">admin</span>
            </div>
            <div className="text-[11px] text-slate-400 pt-0.5">
              Password is seeded only when <code className="text-slate-200">TRACENET_DEV_ADMIN_PASSWORD</code> (≥12 chars) is set on the backend.
            </div>
          </div>
        </div>

        <div className="mt-4 text-center">
          <Link
            to="/register"
            className="text-xs text-amber-500/80 hover:text-amber-400 font-mono transition-colors"
          >
            New investigator? Register credentials →
          </Link>
        </div>
      </div>
    </div>
  );
};
