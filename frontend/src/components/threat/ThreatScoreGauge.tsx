import React from 'react';
import { AlertSeverity } from '../../types/threat';

interface ThreatScoreGaugeProps {
  score: number;
  severity: AlertSeverity;
  compact?: boolean;
}

const SEVERITY_COLOR: Record<AlertSeverity, { stroke: string; text: string; badge: string }> = {
  LOW: {
    stroke: '#06b6d4',
    text: 'text-cyan-400',
    badge: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30',
  },
  MEDIUM: {
    stroke: '#f59e0b',
    text: 'text-gold-400',
    badge: 'bg-gold-500/10 text-gold-400 border-gold-500/30',
  },
  HIGH: {
    stroke: '#fb923c',
    text: 'text-orange-400',
    badge: 'bg-orange-500/15 text-orange-400 border-orange-500/40',
  },
  CRITICAL: {
    stroke: '#f43f5e',
    text: 'text-rose-400',
    badge: 'bg-rose-500/15 text-rose-400 border-rose-500/40',
  },
};

export const ThreatScoreGauge: React.FC<ThreatScoreGaugeProps> = ({
  score,
  severity,
  compact = false,
}) => {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const radius = compact ? 30 : 48;
  const strokeWidth = compact ? 6 : 9;
  const size = (radius + strokeWidth) * 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;
  const palette = SEVERITY_COLOR[severity] || SEVERITY_COLOR.LOW;

  return (
    <div className="flex items-center space-x-4">
      <div className="relative flex-shrink-0" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="#1e293b"
            strokeWidth={strokeWidth}
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={palette.stroke}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-500"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center font-mono">
          <span className={`${compact ? 'text-sm' : 'text-2xl'} font-bold ${palette.text}`}>
            {clamped}
          </span>
          {!compact && <span className="text-[9px] text-slate-400">/ 100</span>}
        </div>
      </div>

      <div className="space-y-1 font-mono">
        <div className="text-[10px] text-slate-400 uppercase tracking-wider">
          {compact ? 'Case Risk' : 'Overall Threat Score'}
        </div>
        <span
          className={`inline-flex px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${palette.badge}`}
        >
          {severity}
        </span>
        {!compact && (
          <div className="text-[10px] text-slate-500 max-w-[180px] leading-snug">
            Heuristic incident-scoped score (not a confirmed breach verdict).
          </div>
        )}
      </div>
    </div>
  );
};
