import { EntityType, RelationshipType } from './entity';

export interface GraphNodeDto {
  id: string;
  entityType: EntityType;
  normalizedValue: string;
  displayName: string;
  riskScore: number;
  occurrenceCount: number;
  degree: number;
  isCentral: boolean;
  metadata: string;
}

export interface GraphEdgeDto {
  id: string;
  source: string;
  target: string;
  relationshipType: RelationshipType;
  ruleCode: string | null;
  confidenceScore: number;
  weight: number;
  supportingEventCount: number;
  explanation: string;
  firstSeenUtc: string | null;
  lastSeenUtc: string | null;
}

export interface GraphResponse {
  nodes: GraphNodeDto[];
  edges: GraphEdgeDto[];
  totalNodes: number;
  totalEdges: number;
  pruned: boolean;
  appliedFilters: Record<string, unknown>;
}

export interface GraphFilterParams {
  entityTypes?: EntityType[];
  relationshipTypes?: RelationshipType[];
  minConfidence?: number;
  ruleCodes?: string[];
}
