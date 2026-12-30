import React from 'react';
import { InvestigationPriority, InvestigationStatus } from '../../types/investigation';

const STATUS_STYLES: Record<InvestigationStatus, string> = {
  OPEN: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30',
  ACTIVE: 'bg-gold-500/10 text-gold-400 border-gold-500/30',
  PENDING_REVIEW: 'bg-violet-500/10 text-violet-300 border-violet-500/30',
  CLOSED: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  ARCHIVED: 'bg-slate-800 text-slate-400 border-slate-700',
};

const PRIORITY_STYLES: Record<InvestigationPriority, string> = {
  LOW: 'bg-slate-800 text-slate-300 border-slate-700',
  MEDIUM: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30',
  HIGH: 'bg-gold-500/10 text-gold-400 border-gold-500/30',
  CRITICAL: 'bg-rose-500/15 text-rose-400 border-rose-500/40',
};

export const StatusBadge: React.FC<{ status: InvestigationStatus }> = ({ status }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 rounded border text-[10px] font-mono font-semibold uppercase tracking-wide ${STATUS_STYLES[status]}`}
  >
    {status.replace('_', ' ')}
  </span>
);

export const PriorityBadge: React.FC<{ priority: InvestigationPriority }> = ({ priority }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 rounded border text-[10px] font-mono font-semibold uppercase tracking-wide ${PRIORITY_STYLES[priority]}`}
  >
    {priority}
  </span>
);
