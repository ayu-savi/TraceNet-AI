import { create } from 'zustand';
import { User } from '../types/auth';

const TOKEN_STORAGE_KEY = 'tracenet_token';
const USER_STORAGE_KEY = 'tracenet_user';

export function readStoredUser(): User | null {
  try {
    const raw = localStorage.getItem(USER_STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed: unknown = JSON.parse(raw);
    if (
      parsed &&
      typeof parsed === 'object' &&
      'id' in parsed &&
      'username' in parsed &&
      'role' in parsed
    ) {
      return parsed as User;
    }
    localStorage.removeItem(USER_STORAGE_KEY);
    return null;
  } catch {
    localStorage.removeItem(USER_STORAGE_KEY);
    return null;
  }
}

interface AuthState {
  user: User | null;
  token: string | null;
  isAuthenticated: boolean;
  isBootstrapping: boolean;
  setAuth: (user: User, token: string) => void;
  setUser: (user: User) => void;
  setBootstrapping: (bootstrapping: boolean) => void;
  logout: () => void;
}

const initialToken = localStorage.getItem(TOKEN_STORAGE_KEY);

export const useAuthStore = create<AuthState>((set) => ({
  user: initialToken ? readStoredUser() : null,
  token: initialToken,
  isAuthenticated: Boolean(initialToken),
  isBootstrapping: Boolean(initialToken),

  setAuth: (user: User, token: string) => {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
    localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
    set({ user, token, isAuthenticated: true, isBootstrapping: false });
  },

  setUser: (user: User) => {
    localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
    set({ user, isAuthenticated: true, isBootstrapping: false });
  },

  setBootstrapping: (isBootstrapping: boolean) => {
    set({ isBootstrapping });
  },

  logout: () => {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    localStorage.removeItem(USER_STORAGE_KEY);
    set({ user: null, token: null, isAuthenticated: false, isBootstrapping: false });
  },
}));
