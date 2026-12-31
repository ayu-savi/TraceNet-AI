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
import { getThreatSummary } from '../api/threats';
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
  ArrowLeft,
  Calendar,
  Clock,
  Cpu,
  FileSearch,
  FileText,
  Fingerprint,
  Info,
  Layers,
  Network,
  ShieldAlert,
  Trash2,
  UserPlus,
  Users,
  AlertCircle,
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

const OverviewTab: React.FC<{ investigation: Investigation }> = ({ investigation }) => {
  const queryClient = useQueryClient();
  const [userId, setUserId] = useState('');
  const [roleInCase, setRoleInCase] = useState<InvestigationMemberRole>('INVESTIGATOR');
  const [memberError, setMemberError] = useState<string | null>(null);

  const { data: threatSummary } = useQuery({
    queryKey: ['threat-summary', investigation.id],
    queryFn: () => getThreatSummary(investigation.id),
  });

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
      setMemberError('Enter the user UUID to assign.');
      return;
    }
    addMemberMutation.mutate();
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Scope & Metadata */}
      <div className="lg:col-span-2 space-y-6">
        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-6">
          <h2 className="text-xs font-mono font-semibold text-slate-300 uppercase tracking-wider mb-3">
            Investigation Scope & Notes
          </h2>
          <p className="text-sm text-slate-300 leading-relaxed whitespace-pre-wrap">
            {investigation.description || 'No description provided for this investigation yet.'}
          </p>
        </div>

        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
          <ThreatScoreGauge
            score={threatSummary?.riskScore ?? 0}
            severity={threatSummary?.overallSeverity ?? 'LOW'}
            compact
          />
          <div className="flex items-center space-x-4 font-mono text-xs">
            <div>
              <span className="text-slate-400">Open Alerts: </span>
              <span className="text-rose-400 font-semibold">{threatSummary?.openAlerts ?? 0}</span>
            </div>
            <div>
              <span className="text-slate-400">Total: </span>
              <span className="text-slate-200 font-semibold">{threatSummary?.totalAlerts ?? 0}</span>
            </div>
            <Link
              to={`/investigations/${investigation.id}/threats`}
              className="px-3 py-1.5 rounded-lg border border-gold-500/40 bg-gold-500/10 text-gold-400 hover:bg-gold-500/20 text-[11px] transition-colors"
            >
              Open Threats →
            </Link>
          </div>
        </div>

        <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-6 grid grid-cols-1 sm:grid-cols-2 gap-4 font-mono text-xs">
          <div className="p-3 bg-obsidian-950/60 rounded-lg border border-obsidian-800">
            <div className="text-slate-400 text-[10px] mb-1">REFERENCE CODE</div>
            <div className="text-cyan-400 font-semibold">{investigation.referenceCode}</div>
          </div>
          <div className="p-3 bg-obsidian-950/60 rounded-lg border border-obsidian-800">
            <div className="text-slate-400 text-[10px] mb-1">LEAD INVESTIGATOR</div>
            <div className="text-slate-100">{investigation.leadInvestigatorName}</div>
          </div>
          <div className="p-3 bg-obsidian-950/60 rounded-lg border border-obsidian-800">
            <div className="text-slate-400 text-[10px] mb-1 flex items-center space-x-1">
              <Calendar className="w-3 h-3" />
              <span>INCIDENT DATE</span>
            </div>
            <div className="text-slate-200">
              {investigation.incidentDate
                ? new Date(investigation.incidentDate).toLocaleString()
                : 'Unspecified'}
            </div>
          </div>
          <div className="p-3 bg-obsidian-950/60 rounded-lg border border-obsidian-800">
            <div className="text-slate-400 text-[10px] mb-1 flex items-center space-x-1">
              <Clock className="w-3 h-3" />
              <span>CREATED AT</span>
            </div>
            <div className="text-slate-200">
              {new Date(investigation.createdAt).toLocaleString()}
            </div>
          </div>
        </div>
      </div>

      {/* Team Members */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-mono font-semibold text-slate-300 uppercase tracking-wider flex items-center space-x-2">
            <Users className="w-4 h-4 text-gold-500" />
            <span>Team Members ({investigation.members?.length ?? 0})</span>
          </h2>
        </div>

        <div className="space-y-2.5">
          {investigation.members && investigation.members.length > 0 ? (
            investigation.members.map((member) => {
              const isPrimaryLead = member.userId === investigation.leadInvestigatorId;
              return (
                <div
                  key={member.id}
                  className="p-3 bg-obsidian-950/60 border border-obsidian-800 rounded-lg flex items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-slate-100 truncate">
                      {member.fullName}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 truncate">
                      @{member.username}
                    </div>
                    <div className="mt-1">
                      <span className="inline-block px-1.5 py-0.5 rounded bg-gold-500/10 border border-gold-500/30 text-[10px] font-mono text-gold-400">
                        {member.roleInCase}
                      </span>
                    </div>
                  </div>
                  {!isPrimaryLead && (
                    <button
                      onClick={() => removeMemberMutation.mutate(member.userId)}
                      disabled={removeMemberMutation.isPending}
                      title="Remove member"
                      className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-rose-950/30 rounded transition-colors disabled:opacity-40"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              );
            })
          ) : (
            <div className="text-xs font-mono text-slate-400 py-4 text-center">
              No members assigned yet.
            </div>
          )}
        </div>

        <form onSubmit={handleAddMember} className="pt-4 border-t border-obsidian-800 space-y-2.5">
          <div className="text-[11px] font-mono text-slate-400 flex items-center space-x-1.5">
            <UserPlus className="w-3.5 h-3.5 text-cyan-400" />
            <span>Assign Member</span>
          </div>

          {memberError && (
            <div className="p-2 bg-rose-950/40 border border-rose-800/80 rounded text-[11px] text-rose-300 flex items-start space-x-1.5">
              <AlertCircle className="w-3.5 h-3.5 flex-shrink-0 mt-0.5" />
              <span>{memberError}</span>
            </div>
          )}

          <input
            type="text"
            value={userId}
            onChange={(e) => setUserId(e.target.value)}
            placeholder="User UUID"
            className="w-full px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500"
          />
          <select
            value={roleInCase}
            onChange={(e) => setRoleInCase(e.target.value as InvestigationMemberRole)}
            className="w-full px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
          >
            {ROLE_VALUES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
          <button
            type="submit"
            disabled={addMemberMutation.isPending}
            className="w-full py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs font-mono uppercase tracking-wider disabled:opacity-50 transition-colors"
          >
            {addMemberMutation.isPending ? 'Adding...' : 'Add Member'}
          </button>
        </form>
      </div>
    </div>
  );
};

const PlaceholderTab: React.FC<{ title: string; phase: string }> = ({ title, phase }) => (
  <div className="p-10 text-center bg-obsidian-900 border border-obsidian-800 rounded-xl font-mono text-sm text-slate-400">
    <div className="text-slate-200 font-semibold mb-1">{title}</div>
    <div className="text-xs text-slate-400">Scheduled for {phase}.</div>
  </div>
);

export const InvestigationWorkspacePage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const queryClient = useQueryClient();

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
      <div className="p-12 text-center font-mono text-sm text-slate-400">
        Loading investigation workspace...
      </div>
    );
  }

  if (isError || !investigation) {
    return (
      <div className="p-12 text-center bg-obsidian-900 border border-obsidian-800 rounded-xl space-y-4">
        <div className="font-mono text-sm text-rose-400">
          Investigation not found or access denied.
        </div>
        <Link
          to="/investigations"
          className="inline-flex items-center space-x-2 text-xs font-mono text-gold-400 hover:text-gold-500"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Investigations</span>
        </Link>
      </div>
    );
  }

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
  ];

  return (
    <div className="space-y-6">
      {/* Workspace Header */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-6 space-y-4">
        <Link
          to="/investigations"
          className="inline-flex items-center space-x-1.5 text-xs font-mono text-slate-400 hover:text-gold-400 transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Registry</span>
        </Link>

        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 mb-1.5">
              <span className="text-xs font-mono font-semibold text-cyan-400">
                {investigation.referenceCode}
              </span>
              <StatusBadge status={investigation.status} />
              <PriorityBadge priority={investigation.priority} />
            </div>
            <h1 className="text-xl font-bold text-slate-100">{investigation.title}</h1>
          </div>

          <div className="flex items-center space-x-2 flex-shrink-0">
            <label className="text-[11px] font-mono text-slate-400">Status:</label>
            <select
              value={investigation.status}
              onChange={(e) =>
                statusMutation.mutate(e.target.value as InvestigationStatus)
              }
              disabled={statusMutation.isPending}
              className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500 disabled:opacity-50"
            >
              {STATUS_VALUES.map((s) => (
                <option key={s} value={s}>
                  {s.replace('_', ' ')}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Sub-navigation Tabs */}
        <nav className="flex items-center space-x-1 overflow-x-auto pt-3 border-t border-obsidian-800">
          {tabs.map((tab) => (
            <NavLink
              key={tab.label}
              to={tab.to}
              className={({ isActive }) =>
                `inline-flex items-center space-x-1.5 px-3 py-2 rounded-md text-xs font-mono whitespace-nowrap transition-colors ${
                  isActive
                    ? 'bg-gold-500/10 text-gold-400 border border-gold-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-obsidian-850 border border-transparent'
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
        <Route path="overview" element={<OverviewTab investigation={investigation} />} />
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
          element={<PlaceholderTab title="AI Investigation Copilot" phase="Phase 7" />}
        />
        <Route
          path="reports"
          element={<PlaceholderTab title="Forensic PDF Reports" phase="Phase 7" />}
        />
      </Routes>
    </div>
  );
};
