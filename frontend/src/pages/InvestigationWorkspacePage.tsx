import React, { useState } from 'react';
import { Link, Route, Routes, NavLink, useNavigate, useParams, useSearchParams, Navigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { EvidenceVaultTab } from '../components/evidence/EvidenceVaultTab';
import { RawEventsViewer } from '../components/evidence/RawEventsViewer';
import { EntitiesTab } from '../components/entity/EntitiesTab';
import { GraphTab } from '../components/graph/GraphTab';
import { TimelineTab } from '../components/timeline/TimelineTab';
import { ThreatsTab } from '../components/threat/ThreatsTab';
import { ThreatScoreGauge } from '../components/threat/ThreatScoreGauge';
import { AiAssistantTab } from '../components/ai/AiAssistantTab';
import { ReportsTab } from '../components/report/ReportsTab';
import { getThreatSummary } from '../api/threats';
import { listDirectoryUsers } from '../api/users';
import { AuditLogsTable } from '../components/audit/AuditLogsTable';
import { useAuthStore } from '../stores/authStore';
import {
  addInvestigationMember,
  getInvestigation,
  removeInvestigationMember,
  updateInvestigation,
} from '../api/investigations';
import {
  Investigation,
  InvestigationMemberRole,
  InvestigationStatus,
} from '../types/investigation';
import {
  PriorityBadge,
  StatusBadge,
} from '../components/investigation/InvestigationBadges';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Calendar,
  Clock,
  Cpu,
  FileSearch,
  FileText,
  Fingerprint,
  Info,
  Layers,
  Network,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
} from 'lucide-react';

const STATUS_VALUES: InvestigationStatus[] = [
  'OPEN',
  'ACTIVE',
  'PENDING_REVIEW',
  'CLOSED',
  'ARCHIVED',
];

const ROLE_VALUES: InvestigationMemberRole[] = [
  'INVESTIGATOR',
  'ANALYST',
  'REVIEWER',
  'LEAD',
];

function initialsOf(name: string): string {
  return name
    .split(/\s+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() ?? '')
    .join('');
}

const OverviewTab: React.FC<{ investigation: Investigation; canManage: boolean }> = ({
  investigation,
  canManage,
}) => {
  const queryClient = useQueryClient();
  const [userId, setUserId] = useState('');
  const [userSearch, setUserSearch] = useState('');
  const [roleInCase, setRoleInCase] = useState<InvestigationMemberRole>('INVESTIGATOR');
  const [memberError, setMemberError] = useState<string | null>(null);

  const { data: threatSummary } = useQuery({
    queryKey: ['threat-summary', investigation.id],
    queryFn: () => getThreatSummary(investigation.id),
  });

  const { data: directoryUsers = [], isLoading: directoryLoading } = useQuery({
    queryKey: ['directory-users', userSearch],
    queryFn: () => listDirectoryUsers(userSearch),
    enabled: canManage,
  });

  const assignedUserIds = new Set((investigation.members ?? []).map((m) => m.userId));
  const assignableUsers = directoryUsers.filter((u) => !assignedUserIds.has(u.id));

  const addMemberMutation = useMutation({
    mutationFn: () =>
      addInvestigationMember(investigation.id, {
        userId: userId.trim(),
        roleInCase,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['investigation', investigation.id] });
      queryClient.invalidateQueries({ queryKey: ['investigations'] });
      setUserId('');
      setRoleInCase('INVESTIGATOR');
      setMemberError(null);
    },
    onError: (err: Error) => {
      setMemberError(err.message || 'Failed to add member');
    },
  });

  const removeMemberMutation = useMutation({
    mutationFn: (memberUserId: string) =>
      removeInvestigationMember(investigation.id, memberUserId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['investigation', investigation.id] });
      queryClient.invalidateQueries({ queryKey: ['investigations'] });
      setMemberError(null);
    },
    onError: (err: Error) => {
      setMemberError(err.message || 'Failed to remove member');
    },
  });

  const handleAddMember = (e: React.FormEvent) => {
    e.preventDefault();
    setMemberError(null);
    if (!userId.trim()) {
      setMemberError('Select an investigator to assign.');
      return;
    }
    addMemberMutation.mutate();
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      {/* Scope & Metadata */}
      <div className="lg:col-span-8 space-y-6">
        <div className="tn-panel p-6 space-y-3">
          <div className="tn-section-label">Investigation Scope &amp; Notes</div>
          <p className="text-sm text-ink-200 leading-relaxed whitespace-pre-wrap">
            {investigation.description || 'No description provided for this investigation yet.'}
          </p>
        </div>

        <div className="tn-panel p-5 flex flex-wrap items-center justify-between gap-4">
          <ThreatScoreGauge
            score={threatSummary?.riskScore ?? 0}
            severity={threatSummary?.overallSeverity ?? 'LOW'}
            compact
          />
          <div className="flex flex-wrap items-center gap-5 font-mono text-xs">
            <div>
              <div className="text-[10px] text-ink-500 uppercase">Open Alerts</div>
              <div className="text-lg font-bold text-crimson-400">
                {threatSummary?.openAlerts ?? 0}
              </div>
            </div>
            <div>
              <div className="text-[10px] text-ink-500 uppercase">Total Alerts</div>
              <div className="text-lg font-bold text-ink-100">
                {threatSummary?.totalAlerts ?? 0}
              </div>
            </div>
            <Link
              to={`/investigations/${investigation.id}/threats`}
              className="tn-btn-secondary border-pulse-400/35 text-pulse-300 hover:bg-pulse-400/10"
            >
              <span>Open Threats</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>

        <div className="tn-panel p-6 grid grid-cols-1 sm:grid-cols-2 gap-3.5 font-mono text-xs">
          <div className="p-3.5 bg-carbon-925 rounded-xl border border-line-subtle">
            <div className="text-ink-500 text-[10px] uppercase tracking-wider mb-1">
              Reference Code
            </div>
            <div className="text-pulse-400 font-semibold">{investigation.referenceCode}</div>
          </div>
          <div className="p-3.5 bg-carbon-925 rounded-xl border border-line-subtle">
            <div className="text-ink-500 text-[10px] uppercase tracking-wider mb-1">
              Lead Investigator
            </div>
            <div className="text-ink-100">{investigation.leadInvestigatorName}</div>
          </div>
          <div className="p-3.5 bg-carbon-925 rounded-xl border border-line-subtle">
            <div className="text-ink-500 text-[10px] uppercase tracking-wider mb-1 flex items-center gap-1.5">
              <Calendar className="w-3 h-3 text-signal-400" />
              <span>Incident Date</span>
            </div>
            <div className="text-ink-200">
              {investigation.incidentDate
                ? new Date(investigation.incidentDate).toLocaleString()
                : 'Unspecified'}
            </div>
          </div>
          <div className="p-3.5 bg-carbon-925 rounded-xl border border-line-subtle">
            <div className="text-ink-500 text-[10px] uppercase tracking-wider mb-1 flex items-center gap-1.5">
              <Clock className="w-3 h-3 text-mint-400" />
              <span>Created At</span>
            </div>
            <div className="text-ink-200">
              {new Date(investigation.createdAt).toLocaleString()}
            </div>
          </div>
        </div>
      </div>

      {/* Team Members Roster */}
      <div className="lg:col-span-4 tn-panel p-6 space-y-4">
        <div className="flex items-center justify-between pb-3 border-b border-line-subtle">
          <h2 className="text-xs font-mono font-semibold text-ink-200 uppercase tracking-wider flex items-center gap-2">
            <Users className="w-4 h-4 text-pulse-400" />
            <span>Team Roster ({investigation.members?.length ?? 0})</span>
          </h2>
        </div>

        <div className="space-y-2.5">
          {investigation.members && investigation.members.length > 0 ? (
            investigation.members.map((member) => {
              const isPrimaryLead = member.userId === investigation.leadInvestigatorId;
              return (
                <div
                  key={member.id}
                  className="p-3 bg-carbon-925 border border-line-subtle rounded-xl flex items-center justify-between gap-2.5"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className="w-8 h-8 rounded-full bg-carbon-800 border border-line-strong flex items-center justify-center text-[10px] font-display font-bold text-pulse-300 flex-shrink-0">
                      {initialsOf(member.fullName)}
                    </div>
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-ink-100 truncate">
                        {member.fullName}
                      </div>
                      <div className="flex items-center gap-1.5 mt-0.5">
                        <span className="text-[10.5px] font-mono text-ink-500 truncate">
                          @{member.username}
                        </span>
                        <span className="px-1.5 py-0.2 rounded bg-pulse-400/10 border border-pulse-400/30 text-[9px] font-mono font-semibold text-pulse-300">
                          {member.roleInCase}
                        </span>
                      </div>
                    </div>
                  </div>
                  {canManage && !isPrimaryLead && (
                    <button
                      type="button"
                      onClick={() => removeMemberMutation.mutate(member.userId)}
                      disabled={removeMemberMutation.isPending}
                      title="Remove member"
                      aria-label={`Remove ${member.fullName}`}
                      className="p-1.5 text-ink-500 hover:text-crimson-300 hover:bg-crimson-500/10 rounded-lg transition-colors disabled:opacity-40"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              );
            })
          ) : (
            <div className="text-xs font-mono text-ink-500 py-4 text-center">
              No members assigned yet.
            </div>
          )}
        </div>

        {canManage ? (
          <form onSubmit={handleAddMember} className="pt-4 border-t border-line-subtle space-y-2.5">
            <div className="text-[11px] font-mono text-ink-300 flex items-center gap-1.5">
              <UserPlus className="w-3.5 h-3.5 text-signal-400" />
              <span>Assign Investigator</span>
            </div>

            {memberError && (
              <div className="p-2.5 bg-crimson-500/10 border border-crimson-500/35 rounded-xl text-[11px] text-crimson-300 flex items-start gap-1.5">
                <AlertCircle className="w-3.5 h-3.5 flex-shrink-0 mt-0.5" />
                <span>{memberError}</span>
              </div>
            )}

            <input
              type="text"
              value={userSearch}
              onChange={(e) => setUserSearch(e.target.value)}
              placeholder="Filter users by name or handle..."
              className="tn-input py-2"
            />
            <select
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
              aria-label="Select user to assign"
              className="tn-select w-full py-2"
            >
              <option value="">
                {directoryLoading
                  ? 'Loading users...'
                  : assignableUsers.length === 0
                    ? 'No unassigned users found'
                    : 'Select investigator...'}
              </option>
              {assignableUsers.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.fullName} (@{u.username} · {u.role.replace('ROLE_', '')})
                </option>
              ))}
            </select>
            <select
              value={roleInCase}
              onChange={(e) => setRoleInCase(e.target.value as InvestigationMemberRole)}
              aria-label="Case member role"
              className="tn-select w-full py-2"
            >
              {ROLE_VALUES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <button
              type="submit"
              disabled={addMemberMutation.isPending || !userId}
              className="tn-btn-primary w-full py-2.5"
            >
              {addMemberMutation.isPending ? 'Adding...' : 'Add Member'}
            </button>
          </form>
        ) : (
          <div className="pt-4 border-t border-line-subtle text-[11px] font-mono text-ink-400">
            Member management requires case <span className="text-pulse-300">LEAD</span> or{' '}
            <span className="text-pulse-300">ADMIN</span> role.
          </div>
        )}
      </div>
    </div>
  );
};

export const InvestigationWorkspacePage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const currentUser = useAuthStore((state) => state.user);

  const {
    data: investigation,
    isLoading,
    isError,
  } = useQuery({
    queryKey: ['investigation', id],
    queryFn: () => getInvestigation(id as string),
    enabled: Boolean(id),
  });

  const statusMutation = useMutation({
    mutationFn: (status: InvestigationStatus) =>
      updateInvestigation(id as string, { status }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['investigation', id] });
      queryClient.invalidateQueries({ queryKey: ['investigations'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] });
    },
  });

  if (isLoading) {
    return (
      <div className="space-y-5">
        <div className="h-36 rounded-2xl tn-shimmer" />
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-8 h-72 rounded-2xl tn-shimmer" />
          <div className="lg:col-span-4 h-72 rounded-2xl tn-shimmer" />
        </div>
      </div>
    );
  }

  if (isError || !investigation) {
    return (
      <div className="p-12 text-center tn-panel space-y-4">
        <div className="font-mono text-sm text-crimson-300">
          Investigation not found or access denied.
        </div>
        <Link to="/investigations" className="tn-btn-secondary">
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Investigations</span>
        </Link>
      </div>
    );
  }

  const myMembership = (investigation.members ?? []).find(
    (m) => m.userId === currentUser?.id
  );
  const canManage =
    currentUser?.role === 'ROLE_ADMIN' ||
    investigation.leadInvestigatorId === currentUser?.id ||
    myMembership?.roleInCase === 'LEAD';
  const accessLabel =
    currentUser?.role === 'ROLE_ADMIN'
      ? 'ADMIN ACCESS'
      : canManage
        ? 'CASE LEAD'
        : myMembership?.roleInCase || 'MEMBER';

  const tabs = [
    { label: 'Overview', to: `/investigations/${investigation.id}/overview`, icon: Info },
    { label: 'Evidence', to: `/investigations/${investigation.id}/evidence`, icon: FileSearch },
    { label: 'Events', to: `/investigations/${investigation.id}/events`, icon: Layers },
    { label: 'Entities', to: `/investigations/${investigation.id}/entities`, icon: Fingerprint },
    { label: 'Graph', to: `/investigations/${investigation.id}/graph`, icon: Network },
    { label: 'Timeline', to: `/investigations/${investigation.id}/timeline`, icon: Clock },
    { label: 'Threats', to: `/investigations/${investigation.id}/threats`, icon: ShieldAlert },
    { label: 'AI Assistant', to: `/investigations/${investigation.id}/assistant`, icon: Cpu },
    { label: 'Reports', to: `/investigations/${investigation.id}/reports`, icon: FileText },
    { label: 'Audit Trail', to: `/investigations/${investigation.id}/audit`, icon: ScrollText },
  ];

  return (
    <div className="space-y-6">
      {/* Case Dossier Masthead */}
      <div className="tn-panel p-6 space-y-5 relative overflow-hidden">
        <div
          aria-hidden="true"
          className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-pulse-400/70 via-signal-400/40 to-transparent"
        />

        <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
          <div className="space-y-2.5 min-w-0">
            <Link
              to="/investigations"
              className="inline-flex items-center gap-1.5 text-[11px] font-mono text-ink-400 hover:text-pulse-300 transition-colors"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back to Registry</span>
            </Link>
            <div className="flex flex-wrap items-center gap-2">
              <span className="px-2.5 py-0.5 rounded-md bg-carbon-925 border border-line-subtle text-xs font-mono font-semibold text-pulse-400">
                {investigation.referenceCode}
              </span>
              <StatusBadge status={investigation.status} />
              <PriorityBadge priority={investigation.priority} />
              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-signal-400/10 border border-signal-400/30 text-[10px] font-mono font-semibold text-signal-300">
                <ShieldCheck className="w-3 h-3" />
                <span>{accessLabel}</span>
              </span>
            </div>
            <h1 className="font-display text-2xl font-bold text-ink-50 tracking-tight">
              {investigation.title}
            </h1>
          </div>

          <div className="flex items-center gap-2.5 flex-shrink-0 md:mt-5">
            <label
              htmlFor="case-status-select"
              className="text-[11px] font-mono uppercase tracking-wider text-ink-500"
            >
              Status
            </label>
            <select
              id="case-status-select"
              value={investigation.status}
              onChange={(e) =>
                statusMutation.mutate(e.target.value as InvestigationStatus)
              }
              disabled={!canManage || statusMutation.isPending}
              title={canManage ? 'Update case status' : 'Only case LEAD or ADMIN may change status'}
              className="tn-select py-2 disabled:opacity-50"
            >
              {STATUS_VALUES.map((s) => (
                <option key={s} value={s}>
                  {s.replace('_', ' ')}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Pill-Segmented Tab Ribbon */}
        <nav
          aria-label="Investigation sections"
          className="flex items-center gap-1.5 overflow-x-auto pt-4 border-t border-line-subtle"
        >
          {tabs.map((tab) => (
            <NavLink
              key={tab.label}
              to={tab.to}
              className={({ isActive }) =>
                `inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium whitespace-nowrap transition-all duration-150 ${
                  isActive
                    ? 'bg-pulse-400/15 text-pulse-300 border border-pulse-400/40'
                    : 'text-ink-400 hover:text-ink-100 hover:bg-carbon-850 border border-transparent'
                }`
              }
            >
              <tab.icon className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </NavLink>
          ))}
        </nav>
      </div>

      {/* Tab Content */}
      <Routes>
        <Route index element={<Navigate to="overview" replace />} />
        <Route
          path="overview"
          element={<OverviewTab investigation={investigation} canManage={canManage} />}
        />
        <Route
          path="evidence"
          element={
            <EvidenceVaultTab
              investigationId={investigation.id}
              onInspectEvents={(evidenceId) =>
                navigate(`/investigations/${investigation.id}/events?evidenceId=${evidenceId}`)
              }
            />
          }
        />
        <Route
          path="events"
          element={
            <RawEventsViewer
              investigationId={investigation.id}
              initialEvidenceId={searchParams.get('evidenceId') ?? ''}
            />
          }
        />
        <Route
          path="entities"
          element={<EntitiesTab investigationId={investigation.id} />}
        />
        <Route
          path="graph"
          element={<GraphTab investigationId={investigation.id} />}
        />
        <Route
          path="timeline"
          element={<TimelineTab investigationId={investigation.id} />}
        />
        <Route
          path="threats"
          element={<ThreatsTab investigationId={investigation.id} />}
        />
        <Route
          path="assistant"
          element={<AiAssistantTab investigationId={investigation.id} />}
        />
        <Route
          path="reports"
          element={<ReportsTab investigationId={investigation.id} />}
        />
        <Route
          path="audit"
          element={
            <AuditLogsTable
              investigationId={investigation.id}
              title="Case Audit Trail"
            />
          }
        />
      </Routes>
    </div>
  );
};
