import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { apiClient, extractApiErrorMessage } from '../api/client';
import { useAuthStore } from '../stores/authStore';
import { ApiResponse, AuthResponseData } from '../types/auth';
import { BrandLogo } from '../components/common/BrandLogo';
import {
  AlertCircle,
  ArrowRight,
  Cpu,
  Eye,
  EyeOff,
  Fingerprint,
  Lock,
  ShieldCheck,
  User as UserIcon,
} from 'lucide-react';

const PILLARS = [
  {
    icon: Lock,
    title: 'Immutable SHA-256 CAS Vault',
    desc: 'Content-addressed staging, atomic promotion, and on-disk integrity verification.',
  },
  {
    icon: Fingerprint,
    title: 'Deterministic Correlation',
    desc: 'Explainable rule-based entity graphs and MITRE ATT&CK risk scoring.',
  },
  {
    icon: Cpu,
    title: 'Citation-Verified Copilot',
    desc: 'Advisory RAG assistant stripping any unverified or cross-case UUIDs.',
  },
];

export const LoginPage: React.FC = () => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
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
    <div className="min-h-screen tn-ambient-canvas grid grid-cols-1 lg:grid-cols-12">
      {/* Left Showcase Panel */}
      <div className="hidden lg:flex lg:col-span-6 xl:col-span-7 flex-col justify-between p-12 border-r border-line-subtle relative overflow-hidden">
        <div className="relative z-10">
          <BrandLogo subtitle="Digital Forensics & Threat Intelligence" />
        </div>

        {/* Concentric Signal Radar Graphic */}
        <svg
          viewBox="0 0 560 560"
          aria-hidden="true"
          className="absolute -right-28 top-1/2 -translate-y-1/2 w-[560px] h-[560px] opacity-35 pointer-events-none"
        >
          <circle cx="280" cy="280" r="240" stroke="#202530" strokeWidth="1" fill="none" />
          <circle cx="280" cy="280" r="175" stroke="#2E3545" strokeWidth="1" strokeDasharray="4 6" fill="none" />
          <circle cx="280" cy="280" r="110" stroke="#2DD4BF" strokeOpacity="0.45" strokeWidth="1.2" fill="none" />
          <circle cx="280" cy="280" r="46" stroke="#60A5FA" strokeOpacity="0.45" strokeWidth="1" fill="none" />
          <line x1="40" y1="280" x2="520" y2="280" stroke="#202530" strokeWidth="1" />
          <line x1="280" y1="40" x2="280" y2="520" stroke="#202530" strokeWidth="1" />
          <circle cx="170" cy="200" r="4.5" fill="#2DD4BF" />
          <circle cx="345" cy="145" r="3.5" fill="#60A5FA" />
          <circle cx="388" cy="335" r="4" fill="#FB923C" />
          <circle cx="210" cy="378" r="3.5" fill="#34D399" />
          <path d="M170 200L280 280L345 145M280 280L388 335M280 280L210 378" stroke="#2DD4BF" strokeOpacity="0.3" strokeWidth="1.2" />
        </svg>

        <div className="relative z-10 max-w-lg space-y-8">
          <div className="space-y-4">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-pulse-400/10 border border-pulse-400/30 text-[10px] font-mono font-semibold text-pulse-300 uppercase tracking-[0.16em]">
              <span className="w-1.5 h-1.5 rounded-full bg-pulse-400 animate-pulse-dot" />
              Evidence-First Investigation Console
            </div>
            <h1 className="font-display text-4xl xl:text-[42px] font-bold text-ink-50 leading-[1.1] tracking-tight">
              Trace signals.<br />
              <span className="text-pulse-400">Prove every link.</span>
            </h1>
            <p className="text-sm text-ink-400 leading-relaxed">
              Transform raw auth streams, network captures, and syslog evidence into correlated
              attack paths, auditable risk scores, and citation-verified reports.
            </p>
          </div>

          <div className="space-y-3">
            {PILLARS.map((pillar) => (
              <div
                key={pillar.title}
                className="flex items-start gap-3.5 p-3.5 rounded-2xl bg-carbon-900/70 border border-line-subtle backdrop-blur-sm"
              >
                <div className="w-8 h-8 rounded-xl bg-pulse-400/10 border border-pulse-400/25 flex items-center justify-center flex-shrink-0">
                  <pillar.icon className="w-4 h-4 text-pulse-400" />
                </div>
                <div>
                  <div className="text-xs font-display font-semibold text-ink-100">
                    {pillar.title}
                  </div>
                  <div className="text-[11px] text-ink-400 mt-0.5 leading-snug">
                    {pillar.desc}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="relative z-10 text-[11px] font-mono text-ink-500">
          Stateless JWT • Case-Isolated RBAC • Tamper-Evident Audit Trail
        </div>
      </div>

      {/* Right Auth Form */}
      <div className="lg:col-span-6 xl:col-span-5 flex flex-col justify-center items-center p-6 sm:p-10">
        <div className="w-full max-w-[420px] tn-panel p-8 space-y-6 animate-fade-up relative overflow-hidden">
          <div
            aria-hidden="true"
            className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-pulse-400/70 to-transparent"
          />

          <div className="lg:hidden mb-2">
            <BrandLogo />
          </div>

          <div className="space-y-1.5">
            <h2 className="font-display text-2xl font-bold text-ink-50">Sign in to Console</h2>
            <p className="text-xs text-ink-400">
              Authenticate to access your isolated forensic workspaces.
            </p>
          </div>

          {error && (
            <div className="p-3.5 bg-crimson-500/10 border border-crimson-500/35 rounded-xl flex items-start gap-2.5 text-xs text-crimson-300">
              <AlertCircle className="w-4 h-4 text-crimson-400 flex-shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleLogin} className="space-y-4">
            <div className="space-y-1.5">
              <label
                htmlFor="login-username"
                className="block text-[11px] font-mono uppercase tracking-wider text-ink-400"
              >
                Username
              </label>
              <div className="relative">
                <UserIcon className="w-4 h-4 text-ink-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  id="login-username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                  autoComplete="username"
                  placeholder="Enter username"
                  className="tn-input pl-10"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="login-password"
                className="block text-[11px] font-mono uppercase tracking-wider text-ink-400"
              >
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-ink-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  autoComplete="current-password"
                  placeholder="Enter password"
                  className="tn-input pl-10 pr-10"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-ink-500 hover:text-ink-200 transition-colors"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button type="submit" disabled={loading} className="tn-btn-primary w-full py-3 mt-2">
              {loading ? (
                <span className="inline-block w-4 h-4 border-2 border-carbon-950 border-t-transparent rounded-full animate-spin" />
              ) : (
                <>
                  <span>Enter Workspace</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>

          <div className="p-3.5 rounded-xl bg-carbon-925 border border-line-subtle flex items-start gap-2.5 text-[11px] font-mono text-ink-400">
            <ShieldCheck className="w-4 h-4 text-pulse-400 flex-shrink-0 mt-0.5" />
            <span>
              Local dev admin account is seeded automatically when{' '}
              <code className="text-pulse-300">TRACENET_DEV_ADMIN_PASSWORD</code> is set.
            </span>
          </div>

          <div className="pt-4 border-t border-line-subtle flex items-center justify-between text-xs text-ink-400">
            <span>New investigator?</span>
            <Link
              to="/register"
              className="text-pulse-400 hover:text-pulse-300 font-medium transition-colors"
            >
              Create Account →
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
};
