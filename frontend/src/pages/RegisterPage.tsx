import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { apiClient, extractApiErrorMessage } from '../api/client';
import { useAuthStore } from '../stores/authStore';
import { ApiResponse, AuthResponseData } from '../types/auth';
import { BrandLogo } from '../components/common/BrandLogo';
import { AlertCircle, ArrowRight, Eye, EyeOff, ShieldCheck } from 'lucide-react';

export const RegisterPage: React.FC = () => {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const setAuth = useAuthStore((state) => state.setAuth);
  const navigate = useNavigate();

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      const response = await apiClient.post<ApiResponse<AuthResponseData>>('/auth/register', {
        username,
        email,
        fullName,
        password,
      });

      if (response.data.success && response.data.data) {
        setAuth(response.data.data.user, response.data.data.token);
        navigate('/dashboard');
      } else {
        setError(response.data.error?.message || 'Registration rejected');
      }
    } catch (err) {
      setError(extractApiErrorMessage(err, 'Registration failed'));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen tn-ambient-canvas grid grid-cols-1 lg:grid-cols-12">
      {/* Left Brand Story */}
      <div className="hidden lg:flex lg:col-span-5 flex-col justify-between p-12 border-r border-line-subtle relative overflow-hidden">
        <BrandLogo subtitle="Investigator Onboarding" />

        <div className="space-y-5 max-w-md">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-signal-400/10 border border-signal-400/30 text-[10px] font-mono font-semibold text-signal-300 uppercase tracking-[0.16em]">
            Least-Privilege Provisioning
          </div>
          <h1 className="font-display text-4xl font-bold text-ink-50 leading-tight">
            Isolated access from day one.
          </h1>
          <p className="text-sm text-ink-400 leading-relaxed">
            New accounts start as <code className="text-pulse-300 font-mono">ROLE_INVESTIGATOR</code>{' '}
            and can only view cases they lead or have been explicitly assigned to.
          </p>
        </div>

        <div className="text-[11px] font-mono text-ink-500">
          Every registration is recorded in the immutable audit trail.
        </div>
      </div>

      {/* Right Onboarding Form */}
      <div className="lg:col-span-7 flex flex-col justify-center items-center p-6 sm:p-10">
        <div className="w-full max-w-[460px] tn-panel p-8 space-y-6 animate-fade-up relative overflow-hidden">
          <div
            aria-hidden="true"
            className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-signal-400/70 to-transparent"
          />

          <div className="lg:hidden">
            <BrandLogo subtitle="Investigator Onboarding" />
          </div>

          <div className="space-y-1.5">
            <h2 className="font-display text-2xl font-bold text-ink-50">Create Investigator Account</h2>
            <p className="text-xs text-ink-400">
              Register your identity to begin creating or collaborating on forensic cases.
            </p>
          </div>

          {error && (
            <div className="p-3.5 bg-crimson-500/10 border border-crimson-500/35 rounded-xl flex items-start gap-2.5 text-xs text-crimson-300">
              <AlertCircle className="w-4 h-4 text-crimson-400 flex-shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleRegister} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label className="block text-[11px] font-mono uppercase tracking-wider text-ink-400">
                  Username
                </label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                  minLength={3}
                  placeholder="j.smith"
                  className="tn-input"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-[11px] font-mono uppercase tracking-wider text-ink-400">
                  Full Name
                </label>
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  required
                  placeholder="Jordan Smith"
                  className="tn-input"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label className="block text-[11px] font-mono uppercase tracking-wider text-ink-400">
                Email Address
              </label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                placeholder="investigator@organization.org"
                className="tn-input"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-[11px] font-mono uppercase tracking-wider text-ink-400">
                Password
              </label>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  minLength={8}
                  placeholder="Minimum 8 characters"
                  className="tn-input pr-10"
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

            <div className="p-3 rounded-xl bg-carbon-925 border border-line-subtle flex items-start gap-2 text-[11px] font-mono text-ink-400">
              <ShieldCheck className="w-4 h-4 text-mint-400 flex-shrink-0 mt-0.5" />
              <span>
                Assigned role: <strong className="text-ink-200">ROLE_INVESTIGATOR</strong>. Elevated
                privileges require administrator approval.
              </span>
            </div>

            <button type="submit" disabled={loading} className="tn-btn-primary w-full py-3">
              {loading ? (
                <span className="inline-block w-4 h-4 border-2 border-carbon-950 border-t-transparent rounded-full animate-spin" />
              ) : (
                <>
                  <span>Create Account</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>

          <div className="pt-4 border-t border-line-subtle flex items-center justify-between text-xs text-ink-400">
            <span>Already have credentials?</span>
            <Link
              to="/login"
              className="text-pulse-400 hover:text-pulse-300 font-medium transition-colors"
            >
              Sign In →
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
};
