/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        display: ['"Space Grotesk"', 'Inter', 'system-ui', 'sans-serif'],
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      colors: {
        carbon: {
          950: '#090A0D',
          925: '#0C0E13',
          900: '#101217',
          850: '#141820',
          800: '#161A22',
          700: '#1E2430',
        },
        line: {
          subtle: '#202530',
          strong: '#2E3545',
        },
        ink: {
          50: '#F8FAFC',
          100: '#F1F5F9',
          200: '#E2E8F0',
          300: '#CBD5E1',
          400: '#94A3B8',
          500: '#64748B',
          600: '#475569',
        },
        pulse: {
          300: '#5EEAD4',
          400: '#2DD4BF',
          500: '#14B8A6',
          600: '#0D9488',
          950: '#042F2E',
        },
        signal: {
          300: '#93C5FD',
          400: '#60A5FA',
          500: '#3B82F6',
        },
        flare: {
          300: '#FDBA74',
          400: '#FB923C',
          500: '#F97316',
        },
        crimson: {
          300: '#FDA4AF',
          400: '#FB7185',
          500: '#F43F5E',
        },
        mint: {
          300: '#6EE7B7',
          400: '#34D399',
          500: '#10B981',
        },
        iris: {
          300: '#C4B5FD',
          400: '#A78BFA',
          500: '#8B5CF6',
        },
      },
      boxShadow: {
        panel: '0 1px 0 0 rgba(255,255,255,0.03) inset, 0 12px 32px -16px rgba(0,0,0,0.65)',
        'glow-pulse': '0 0 0 1px rgba(45,212,191,0.35), 0 8px 24px -8px rgba(45,212,191,0.28)',
        modal: '0 24px 64px -12px rgba(0,0,0,0.85), 0 0 0 1px rgba(46,53,69,0.9)',
      },
      keyframes: {
        'tn-fade-up': {
          '0%': { opacity: '0', transform: 'translateY(8px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
        'tn-fade-in': {
          '0%': { opacity: '0' },
          '100%': { opacity: '1' },
        },
        'tn-scan': {
          '0%': { transform: 'translateX(-100%)' },
          '100%': { transform: 'translateX(200%)' },
        },
        'tn-pulse-dot': {
          '0%, 100%': { opacity: '1', transform: 'scale(1)' },
          '50%': { opacity: '0.45', transform: 'scale(0.82)' },
        },
        'tn-orbit': {
          '0%': { transform: 'rotate(0deg)' },
          '100%': { transform: 'rotate(360deg)' },
        },
      },
      animation: {
        'fade-up': 'tn-fade-up 0.36s cubic-bezier(0.16, 1, 0.3, 1) both',
        'fade-in': 'tn-fade-in 0.22s ease-out both',
        scan: 'tn-scan 2.8s ease-in-out infinite',
        'pulse-dot': 'tn-pulse-dot 2s ease-in-out infinite',
        orbit: 'tn-orbit 28s linear infinite',
      },
    },
  },
  plugins: [],
};
