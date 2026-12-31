import { apiClient } from './client';
import { ApiResponse } from '../types/auth';
import {
  AiConversationResponse,
  AiMessageResponse,
  CreateConversationRequest,
  SendMessageRequest,
} from '../types/ai';

function unwrap<T>(envelope: ApiResponse<T>, fallbackMessage: string): T {
  if (!envelope.success || envelope.data === null) {
    throw new Error(envelope.error?.message || fallbackMessage);
  }
  return envelope.data;
}

export async function listConversations(
  investigationId: string
): Promise<AiConversationResponse[]> {
  const res = await apiClient.get<ApiResponse<AiConversationResponse[]>>(
    `/investigations/${investigationId}/assistant/conversations`
  );
  return unwrap(res.data, 'Failed to load AI conversations');
}

export async function createConversation(
  investigationId: string,
  payload: CreateConversationRequest = {}
): Promise<AiConversationResponse> {
  const res = await apiClient.post<ApiResponse<AiConversationResponse>>(
    `/investigations/${investigationId}/assistant/conversations`,
    payload
  );
  return unwrap(res.data, 'Failed to create conversation');
}

export async function listMessages(
  investigationId: string,
  conversationId: string
): Promise<AiMessageResponse[]> {
  const res = await apiClient.get<ApiResponse<AiMessageResponse[]>>(
    `/investigations/${investigationId}/assistant/conversations/${conversationId}/messages`
  );
  return unwrap(res.data, 'Failed to load conversation messages');
}

export async function sendMessage(
  investigationId: string,
  conversationId: string,
  payload: SendMessageRequest
): Promise<AiMessageResponse> {
  const res = await apiClient.post<ApiResponse<AiMessageResponse>>(
    `/investigations/${investigationId}/assistant/conversations/${conversationId}/messages`,
    payload
  );
  return unwrap(res.data, 'Failed to send message');
}
