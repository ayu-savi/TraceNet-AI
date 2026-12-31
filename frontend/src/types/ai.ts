export type AiMessageRole = 'USER' | 'ASSISTANT' | 'SYSTEM';

export interface VerifiedCitation {
  type: 'event' | 'entity' | 'alert';
  id: string;
  label: string;
}

export interface AiConversationResponse {
  id: string;
  investigationId: string;
  userId: string;
  title: string;
  createdAt: string;
  updatedAt: string;
}

export interface AiMessageResponse {
  id: string;
  conversationId: string;
  role: AiMessageRole;
  content: string;
  citations: string;
  unverifiedCitationsStripped: number;
  modelIdentifier: string | null;
  createdAt: string;
}

export interface CreateConversationRequest {
  title?: string;
}

export interface SendMessageRequest {
  content: string;
}
