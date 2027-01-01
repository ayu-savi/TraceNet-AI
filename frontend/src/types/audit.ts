export interface AuditLogEntry {
  id: string;
  userId: string | null;
  username: string | null;
  investigationId: string | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  ipAddress: string;
  userAgent: string | null;
  details: string;
  createdAt: string;
}

export interface ListAuditLogsParams {
  investigationId?: string;
  userId?: string;
  action?: string;
  resourceType?: string;
  search?: string;
  page?: number;
  size?: number;
}
