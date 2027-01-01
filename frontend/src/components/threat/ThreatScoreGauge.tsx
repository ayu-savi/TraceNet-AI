import React from 'react';
import { AlertSeverity } from '../../types/threat';
import { VIZ_THEME } from '../../theme/vizTheme';

interface ThreatScoreGaugeProps {
  score: number;
  severity: AlertSeverity;
  compact?: boolean;
}

const SEVERITY_COLOR: Record<AlertSeverity, { stroke: string; text: string; badge: string }> = {
  LOW: {
    stroke: VIZ_THEME.signal,
    text: 'text-signal-300',
    badge: 'bg-signal-400/10 text-signal-300 border-signal-400/30',
  },
  MEDIUM: {
    stroke: VIZ_THEME.pulse,
    text: 'text-pulse-300',
    badge: 'bg-pulse-400/10 text-pulse-300 border-pulse-400/30',
  },
  HIGH: {
    stroke: VIZ_THEME.flare,
    text: 'text-flare-300',
    badge: 'bg-flare-400/15 text-flare-300 border-flare-400/35',
  },
  CRITICAL: {
    stroke: VIZ_THEME.crimson,
    text: 'text-crimson-300',
    badge: 'bg-crimson-500/15 text-crimson-300 border-crimson-500/40',
  },
};

export const ThreatScoreGauge: React.FC<ThreatScoreGaugeProps> = ({
  score,
  severity,
  compact = false,
}) => {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const radius = compact ? 30 : 48;
  const strokeWidth = compact ? 6 : 8;
  const size = (radius + strokeWidth) * 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;
  const palette = SEVERITY_COLOR[severity] || SEVERITY_COLOR.LOW;

  return (
    <div className="flex items-center gap-4">
      <div className="relative flex-shrink-0" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={VIZ_THEME.gaugeTrack}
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
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center font-mono">
          <span className={`${compact ? 'text-sm' : 'text-2xl'} font-bold ${palette.text}`}>
            {clamped}
          </span>
          {!compact && <span className="text-[9px] text-ink-500">/ 100</span>}
        </div>
      </div>

      <div className="space-y-1.5 font-mono">
        <div className="text-[10px] text-ink-500 uppercase tracking-[0.14em]">
          {compact ? 'Case Risk' : 'Overall Threat Score'}
        </div>
        <span
          className={`inline-flex px-2.5 py-0.5 rounded-full border text-[10px] font-semibold uppercase tracking-wider ${palette.badge}`}
        >
          {severity}
        </span>
        {!compact && (
          <div className="font-sans text-[11px] text-ink-400 max-w-[190px] leading-snug">
            Heuristic incident-scoped score (not a confirmed breach verdict).
          </div>
        )}
      </div>
    </div>
  );
};
