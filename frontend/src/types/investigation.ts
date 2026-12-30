export type InvestigationStatus =
  | 'OPEN'
  | 'ACTIVE'
  | 'PENDING_REVIEW'
  | 'CLOSED'
  | 'ARCHIVED';

export type InvestigationPriority = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type InvestigationMemberRole =
  | 'LEAD'
  | 'INVESTIGATOR'
  | 'ANALYST'
  | 'REVIEWER';

export interface InvestigationMember {
  id: string;
  investigationId: string;
  userId: string;
  username: string;
  fullName: string;
  email: string;
  roleInCase: InvestigationMemberRole;
  addedById: string | null;
  assignedAt: string;
}

export interface Investigation {
  id: string;
  referenceCode: string;
  title: string;
  description: string | null;
  status: InvestigationStatus;
  priority: InvestigationPriority;
  leadInvestigatorId: string;
  leadInvestigatorName: string;
  incidentDate: string | null;
  memberCount: number;
  members?: InvestigationMember[];
  createdAt: string;
  updatedAt: string;
}

export interface CreateInvestigationRequest {
  title: string;
  description?: string;
  priority?: InvestigationPriority;
  incidentDate?: string;
}

export interface UpdateInvestigationRequest {
  title?: string;
  description?: string;
  status?: InvestigationStatus;
  priority?: InvestigationPriority;
  incidentDate?: string;
}

export interface AddMemberRequest {
  userId: string;
  roleInCase?: InvestigationMemberRole;
}

export interface PagedResponse<T> {
  items: T[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
  first: boolean;
  last: boolean;
}

export interface DashboardSummary {
  totalInvestigations: number;
  openInvestigations: number;
  activeInvestigations: number;
  pendingReviewInvestigations: number;
  closedInvestigations: number;
  totalEvidenceIngested: number;
  criticalAlertsCount: number;
  totalEventsProcessed: number;
  recentInvestigations: Investigation[];
}

export interface ListInvestigationsParams {
  status?: InvestigationStatus;
  priority?: InvestigationPriority;
  search?: string;
  page?: number;
  size?: number;
}
