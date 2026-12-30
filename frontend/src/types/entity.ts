export type EntityType =
  | 'IP_ADDRESS'
  | 'DOMAIN'
  | 'USER_ACCOUNT'
  | 'HOSTNAME'
  | 'EMAIL_ADDRESS'
  | 'FILE_HASH'
  | 'URL';

export type RelationshipType =
  | 'COMMUNICATED_WITH'
  | 'AUTHENTICATED_AS'
  | 'QUERIED_DOMAIN'
  | 'EXECUTED_ON'
  | 'BRUTE_FORCE_TARGET'
  | 'LOGIN_AFTER_FAILURE'
  | 'PIVOTED_TO';

export interface RelationshipResponse {
  id: string;
  investigationId: string;
  sourceEntityId: string;
  sourceEntityLabel: string;
  targetEntityId: string;
  targetEntityLabel: string;
  relationshipType: RelationshipType;
  ruleCode: string | null;
  confidenceScore: number;
  weight: number;
  supportingEventCount: number;
  explanation: string;
  firstSeenUtc: string | null;
  lastSeenUtc: string | null;
}

export interface EntityResponse {
  id: string;
  investigationId: string;
  entityType: EntityType;
  normalizedValue: string;
  displayName: string;
  riskScore: number;
  confidenceScore: number;
  firstSeenUtc: string | null;
  lastSeenUtc: string | null;
  occurrenceCount: number;
  metadata: string;
  relationships?: RelationshipResponse[];
}

export interface AnalysisSummaryResponse {
  investigationId: string;
  eventsAnalyzed: number;
  entitiesUpserted: number;
  eventEntityLinksCreated: number;
  observationGroupsCreated: number;
  relationshipsCorrelated: number;
  completedAt: string;
}

export interface ListEntitiesParams {
  entityType?: EntityType;
  search?: string;
  page?: number;
  size?: number;
}

export interface ListRelationshipsParams {
  relationshipType?: RelationshipType;
  ruleCode?: string;
  page?: number;
  size?: number;
}
