export const VIZ_THEME = {
  canvasBg: '#090A0D',
  surface: '#101217',
  gridLine: '#202530',
  borderStrong: '#2E3545',
  labelText: '#E2E8F0',
  mutedText: '#94A3B8',
  axisText: '#64748B',
  pulse: '#2DD4BF',
  pulseSoft: '#5EEAD4',
  signal: '#60A5FA',
  flare: '#FB923C',
  crimson: '#FB7185',
  mint: '#34D399',
  iris: '#A78BFA',
  gaugeTrack: '#1E2430',
} as const;

export const ENTITY_NODE_COLORS: Record<string, string> = {
  IP_ADDRESS: VIZ_THEME.pulse,
  DOMAIN: VIZ_THEME.signal,
  USER_ACCOUNT: VIZ_THEME.mint,
  HOSTNAME: VIZ_THEME.iris,
  EMAIL_ADDRESS: VIZ_THEME.pulseSoft,
  FILE_HASH: VIZ_THEME.crimson,
  URL: VIZ_THEME.flare,
};

export const RULE_EDGE_COLORS: Record<string, string> = {
  'R-AUTH-001': VIZ_THEME.crimson,
  'R-AUTH-002': VIZ_THEME.flare,
  'R-NET-001': VIZ_THEME.pulse,
  'R-PIVOT-001': VIZ_THEME.iris,
};
