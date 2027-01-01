import React from 'react';

interface BrandLogoProps {
  compact?: boolean;
  subtitle?: string;
}

export const BrandLogo: React.FC<BrandLogoProps> = ({
  compact = false,
  subtitle = 'Forensic Intelligence',
}) => (
  <div className="flex items-center gap-3 select-none group">
    <div className="relative w-9 h-9 flex-shrink-0 flex items-center justify-center rounded-xl bg-carbon-925 border border-pulse-400/35 shadow-glow-pulse transition-transform duration-300 group-hover:scale-105">
      <svg
        viewBox="0 0 36 36"
        className="w-6 h-6"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
      >
        <path
          d="M18 3.5L30.5 10.75V25.25L18 32.5L5.5 25.25V10.75L18 3.5Z"
          stroke="#2DD4BF"
          strokeWidth="1.6"
          strokeOpacity="0.9"
        />
        <path
          d="M11 13L18 18L25 13M18 18V26.5M11 22.5L18 18L25 22.5"
          stroke="#60A5FA"
          strokeWidth="1.4"
          strokeLinecap="round"
          strokeLinejoin="round"
          strokeOpacity="0.85"
        />
        <circle cx="18" cy="18" r="2.75" fill="#2DD4BF" />
        <circle cx="11" cy="13" r="1.6" fill="#5EEAD4" />
        <circle cx="25" cy="13" r="1.6" fill="#5EEAD4" />
        <circle cx="18" cy="26.5" r="1.6" fill="#34D399" />
      </svg>
    </div>

    {!compact && (
      <div className="min-w-0 leading-tight">
        <div className="font-display font-bold text-[15px] tracking-[0.06em] text-ink-50 flex items-baseline gap-1">
          <span>TRACENET</span>
          <span className="text-pulse-400 font-mono text-[11px] font-semibold tracking-widest">
            //AI
          </span>
        </div>
        <div className="text-[9.5px] font-mono text-ink-500 uppercase tracking-[0.18em] mt-0.5 truncate">
          {subtitle}
        </div>
      </div>
    )}
  </div>
);
