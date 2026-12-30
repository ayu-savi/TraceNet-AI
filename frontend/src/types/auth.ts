export type UserRole =
  | 'ROLE_ADMIN'
  | 'ROLE_LEAD_INVESTIGATOR'
  | 'ROLE_INVESTIGATOR'
  | 'ROLE_AUDITOR';

export interface User {
  id: string;
  username: string;
  email: string;
  fullName: string;
  role: UserRole;
  createdAt: string;
}

export interface AuthResponseData {
  token: string;
  tokenType: string;
  expiresInMs: number;
  user: User;
}

export interface ApiResponse<T> {
  success: boolean;
  data: T | null;
  error?: {
    code: string;
    message: string;
    details?: unknown;
  };
  timestamp: string;
  correlationId: string;
}
