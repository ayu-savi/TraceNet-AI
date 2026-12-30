/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: {
          950: '#070a13',
          900: '#0f172a',
          850: '#111827',
          800: '#1e293b',
        },
        gold: {
          400: '#fbbf24',
          500: '#f59e0b',
          600: '#d97706',
        },
        cyan: {
          400: '#06b6d4',
          500: '#0891b2',
        },
      },
    },
  },
  plugins: [],
};
