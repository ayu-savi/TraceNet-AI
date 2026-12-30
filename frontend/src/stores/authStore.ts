import { create } from 'zustand';
import { User } from '../types/auth';

interface AuthState {
  user: User | null;
  token: string | null;
  isAuthenticated: boolean;
  setAuth: (user: User, token: string) => void;
  logout: () => void;
}

export const useAuthStore = create<AuthState>((set) => ({
  user: JSON.parse(localStorage.getItem('tracenet_user') || 'null'),
  token: localStorage.getItem('tracenet_token'),
  isAuthenticated: !!localStorage.getItem('tracenet_token'),

  setAuth: (user: User, token: string) => {
    localStorage.setItem('tracenet_token', token);
    localStorage.setItem('tracenet_user', JSON.stringify(user));
    set({ user, token, isAuthenticated: true });
  },

  logout: () => {
    localStorage.removeItem('tracenet_token');
    localStorage.removeItem('tracenet_user');
    set({ user: null, token: null, isAuthenticated: false });
  },
}));
