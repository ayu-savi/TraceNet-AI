import React from 'react';
import { InvestigationPriority, InvestigationStatus } from '../../types/investigation';

const STATUS_STYLES: Record<InvestigationStatus, { wrap: string; dot: string }> = {
  OPEN: {
    wrap: 'bg-signal-400/10 text-signal-300 border-signal-400/30',
    dot: 'bg-signal-400',
  },
  ACTIVE: {
    wrap: 'bg-pulse-400/10 text-pulse-300 border-pulse-400/30',
    dot: 'bg-pulse-400 animate-pulse-dot',
  },
  PENDING_REVIEW: {
    wrap: 'bg-iris-400/10 text-iris-300 border-iris-400/30',
    dot: 'bg-iris-400',
  },
  CLOSED: {
    wrap: 'bg-mint-400/10 text-mint-300 border-mint-400/30',
    dot: 'bg-mint-400',
  },
  ARCHIVED: {
    wrap: 'bg-carbon-800 text-ink-400 border-line-strong',
    dot: 'bg-ink-500',
  },
};

const PRIORITY_STYLES: Record<InvestigationPriority, string> = {
  LOW: 'bg-carbon-800 text-ink-300 border-line-strong',
  MEDIUM: 'bg-signal-400/10 text-signal-300 border-signal-400/30',
  HIGH: 'bg-flare-400/10 text-flare-300 border-flare-400/35',
  CRITICAL: 'bg-crimson-500/15 text-crimson-300 border-crimson-500/40',
};

export const StatusBadge: React.FC<{ status: InvestigationStatus }> = ({ status }) => {
  const style = STATUS_STYLES[status];
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border text-[10px] font-mono font-semibold uppercase tracking-wider ${style.wrap}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${style.dot}`} />
      {status.replace('_', ' ')}
    </span>
  );
};

export const PriorityBadge: React.FC<{ priority: InvestigationPriority }> = ({ priority }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 rounded-md border text-[10px] font-mono font-semibold uppercase tracking-wider ${PRIORITY_STYLES[priority]}`}
  >
    {priority}
  </span>
);
