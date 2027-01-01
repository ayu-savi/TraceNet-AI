import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { createInvestigation, listInvestigations } from '../api/investigations';
import {
  InvestigationPriority,
  InvestigationStatus,
} from '../types/investigation';
import {
  PriorityBadge,
  StatusBadge,
} from '../components/investigation/InvestigationBadges';
import {
  AlertCircle,
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  FolderKanban,
  Plus,
  Search,
  X,
} from 'lucide-react';

const STATUS_OPTIONS: Array<{ value: '' | InvestigationStatus; label: string }> = [
  { value: '', label: 'All Statuses' },
  { value: 'OPEN', label: 'Open' },
  { value: 'ACTIVE', label: 'Active' },
  { value: 'PENDING_REVIEW', label: 'Pending Review' },
  { value: 'CLOSED', label: 'Closed' },
  { value: 'ARCHIVED', label: 'Archived' },
];

const PRIORITY_OPTIONS: Array<{ value: '' | InvestigationPriority; label: string }> = [
  { value: '', label: 'All Priorities' },
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH', label: 'High' },
  { value: 'MEDIUM', label: 'Medium' },
  { value: 'LOW', label: 'Low' },
];

const PRIORITY_STRIPE: Record<InvestigationPriority, string> = {
  CRITICAL: 'bg-crimson-500',
  HIGH: 'bg-flare-400',
  MEDIUM: 'bg-signal-400',
  LOW: 'bg-ink-600',
};

export const InvestigationsPage: React.FC = () => {
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'' | InvestigationStatus>('');
  const [priorityFilter, setPriorityFilter] = useState<'' | InvestigationPriority>('');
  const [page, setPage] = useState(0);
  const pageSize = 10;

  const [modalOpen, setModalOpen] = useState(false);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [priority, setPriority] = useState<InvestigationPriority>('MEDIUM');
  const [incidentDate, setIncidentDate] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    if (!modalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setModalOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [modalOpen]);

  const { data, isLoading, isError } = useQuery({
    queryKey: ['investigations', { search, statusFilter, priorityFilter, page, pageSize }],
    queryFn: () =>
      listInvestigations({
        search: search.trim() || undefined,
        status: statusFilter || undefined,
        priority: priorityFilter || undefined,
        page,
        size: pageSize,
      }),
  });

  const createMutation = useMutation({
    mutationFn: createInvestigation,
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['investigations'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] });
      setModalOpen(false);
      setTitle('');
      setDescription('');
      setPriority('MEDIUM');
      setIncidentDate('');
      setFormError(null);
      navigate(`/investigations/${created.id}`);
    },
    onError: (err: Error) => {
      setFormError(err.message || 'Failed to create investigation');
    },
  });

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!title.trim()) {
      setFormError('Investigation title is required.');
      return;
    }
    createMutation.mutate({
      title: title.trim(),
      description: description.trim() || undefined,
      priority,
      incidentDate: incidentDate ? new Date(incidentDate).toISOString() : undefined,
    });
  };

  return (
    <div className="space-y-6">
      {/* Page Masthead */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <div className="tn-section-label text-pulse-400">Workspace Directory</div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-ink-50 flex items-center gap-2.5">
            <FolderKanban className="w-6 h-6 text-pulse-400" />
            <span>Investigation Registry</span>
          </h1>
          <p className="text-xs text-ink-400">
            Isolated forensic cases scoped by lead assignment and explicit membership.
          </p>
        </div>

        <button type="button" onClick={() => setModalOpen(true)} className="tn-btn-primary">
          <Plus className="w-4 h-4" />
          <span>New Investigation</span>
        </button>
      </div>

      {/* Filter Bar */}
      <div className="tn-panel p-4 grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="md:col-span-2 relative">
          <Search className="w-4 h-4 text-ink-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
            placeholder="Search by reference code or title..."
            aria-label="Search investigations"
            className="tn-input pl-10"
          />
        </div>

        <select
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value as '' | InvestigationStatus);
            setPage(0);
          }}
          aria-label="Filter by status"
          className="tn-select w-full"
        >
          {STATUS_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          value={priorityFilter}
          onChange={(e) => {
            setPriorityFilter(e.target.value as '' | InvestigationPriority);
            setPage(0);
          }}
          aria-label="Filter by priority"
          className="tn-select w-full"
        >
          {PRIORITY_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {/* Registry Table */}
      <div className="tn-panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="tn-table-head">
                <th className="py-3.5 px-5">Case Ref</th>
                <th className="py-3.5 px-4">Title</th>
                <th className="py-3.5 px-4">Status</th>
                <th className="py-3.5 px-4">Priority</th>
                <th className="py-3.5 px-4">Lead</th>
                <th className="py-3.5 px-4 text-right">Members</th>
                <th className="py-3.5 px-5 text-right">Updated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle text-xs">
              {isLoading ? (
                Array.from({ length: 4 }).map((_, idx) => (
                  <tr key={idx}>
                    <td colSpan={7} className="px-5 py-3">
                      <div className="h-9 rounded-lg tn-shimmer" />
                    </td>
                  </tr>
                ))
              ) : isError ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center font-mono text-crimson-300">
                    Failed to load investigations.
                  </td>
                </tr>
              ) : data && data.items.length > 0 ? (
                data.items.map((inv) => (
                  <tr
                    key={inv.id}
                    onClick={() => navigate(`/investigations/${inv.id}`)}
                    className="hover:bg-carbon-850/80 cursor-pointer transition-colors group"
                  >
                    <td className="py-4 px-5 font-mono font-semibold text-pulse-400 whitespace-nowrap relative">
                      <span
                        aria-hidden="true"
                        className={`absolute left-0 top-2 bottom-2 w-[3px] rounded-r-full ${PRIORITY_STRIPE[inv.priority]}`}
                      />
                      {inv.referenceCode}
                    </td>
                    <td className="py-4 px-4 text-ink-100 font-medium max-w-sm truncate group-hover:text-pulse-300 transition-colors">
                      {inv.title}
                    </td>
                    <td className="py-4 px-4 whitespace-nowrap">
                      <StatusBadge status={inv.status} />
                    </td>
                    <td className="py-4 px-4 whitespace-nowrap">
                      <PriorityBadge priority={inv.priority} />
                    </td>
                    <td className="py-4 px-4 text-ink-300 whitespace-nowrap">
                      {inv.leadInvestigatorName}
                    </td>
                    <td className="py-4 px-4 font-mono text-ink-300 text-right">
                      {inv.memberCount}
                    </td>
                    <td className="py-4 px-5 font-mono text-ink-500 text-right whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5">
                        <span>{new Date(inv.updatedAt).toLocaleDateString()}</span>
                        <ArrowUpRight className="w-3.5 h-3.5 text-ink-600 group-hover:text-pulse-400 transition-colors" />
                      </span>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-12 text-center font-mono text-ink-400">
                    No investigations match your current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {data && data.totalPages > 0 && (
          <div className="px-5 py-3 border-t border-line-subtle bg-carbon-925/70 flex items-center justify-between text-xs font-mono text-ink-400">
            <span>
              Page {data.page + 1} of {data.totalPages} · {data.totalElements} total
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                disabled={data.first}
                className="tn-btn-icon"
                aria-label="Previous page"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => setPage((p) => p + 1)}
                disabled={data.last}
                className="tn-btn-icon"
                aria-label="Next page"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Create Modal */}
      {modalOpen && (
        <div
          className="tn-modal-overlay"
          onClick={() => setModalOpen(false)}
          role="dialog"
          aria-modal="true"
          aria-label="Create New Investigation"
        >
          <div className="tn-modal-card w-full max-w-lg" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-between px-6 py-4 border-b border-line-subtle bg-carbon-925/60">
              <div className="space-y-0.5">
                <div className="tn-section-label text-pulse-400">New Case Dossier</div>
                <h2 className="font-display text-base font-bold text-ink-50">
                  Create New Investigation
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                aria-label="Close modal"
                className="tn-btn-icon"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleCreate} className="p-6 space-y-4">
              {formError && (
                <div className="p-3 bg-crimson-500/10 border border-crimson-500/35 rounded-xl flex items-start gap-2 text-xs text-crimson-300">
                  <AlertCircle className="w-4 h-4 text-crimson-400 flex-shrink-0 mt-0.5" />
                  <span>{formError}</span>
                </div>
              )}

              <div className="space-y-1.5">
                <label className="block text-[11px] font-mono uppercase tracking-wider text-ink-400">
                  Title <span className="text-crimson-400">*</span>
                </label>
                <input
                  type="text"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  required
                  maxLength={255}
                  placeholder="e.g., Suspicious Lateral Movement — Bastion Host"
                  className="tn-input"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-[11px] font-mono uppercase tracking-wider text-ink-400">
                  Description &amp; Scope
                </label>
                <textarea
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  rows={4}
                  maxLength={5000}
                  placeholder="Outline the incident scope, suspected vectors, and affected hosts..."
                  className="tn-input resize-none"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="block text-[11px] font-mono uppercase tracking-wider text-ink-400">
                    Priority
                  </label>
                  <select
                    value={priority}
                    onChange={(e) => setPriority(e.target.value as InvestigationPriority)}
                    className="tn-select w-full"
                  >
                    <option value="LOW">LOW</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="HIGH">HIGH</option>
                    <option value="CRITICAL">CRITICAL</option>
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label className="block text-[11px] font-mono uppercase tracking-wider text-ink-400">
                    Incident Date (Optional)
                  </label>
                  <input
                    type="datetime-local"
                    value={incidentDate}
                    onChange={(e) => setIncidentDate(e.target.value)}
                    className="tn-input"
                  />
                </div>
              </div>

              <div className="flex justify-end gap-2.5 pt-3 border-t border-line-subtle">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="tn-btn-secondary"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={createMutation.isPending}
                  className="tn-btn-primary"
                >
                  {createMutation.isPending ? 'Creating...' : 'Create Case'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
