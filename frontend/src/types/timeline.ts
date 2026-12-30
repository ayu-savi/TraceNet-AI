import { EventCategory, EventSeverity, ForensicEventResponse } from './evidence';

export interface TimelineBucketDto {
  bucketStartUtc: string;
  bucketEndUtc: string;
  count: number;
  criticalCount: number;
  highCount: number;
}

export interface TimelineMilestoneDto {
  id: string;
  timestampUtc: string;
  title: string;
  description: string;
  eventId: string;
  severity: EventSeverity;
  category: EventCategory;
}

export interface TimelineResponse {
  events: ForensicEventResponse[];
  buckets: TimelineBucketDto[];
  milestones: TimelineMilestoneDto[];
  totalEvents: number;
  page: number;
  size: number;
}

export interface TimelineFilterParams {
  startUtc?: string;
  endUtc?: string;
  categories?: EventCategory[];
  severities?: EventSeverity[];
  search?: string;
  page?: number;
  size?: number;
}
