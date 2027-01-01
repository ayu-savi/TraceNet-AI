import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  createConversation,
  listConversations,
  listMessages,
  sendMessage,
} from '../../api/ai';
import { getEvent } from '../../api/evidence';
import { VerifiedCitation } from '../../types/ai';
import {
  AlertTriangle,
  Cpu,
  MessageSquarePlus,
  Send,
  ShieldCheck,
  User as UserIcon,
  X,
} from 'lucide-react';

interface AiAssistantTabProps {
  investigationId: string;
}

function parseCitations(raw: string): VerifiedCitation[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is VerifiedCitation =>
        typeof item === 'object' &&
        item !== null &&
        'type' in item &&
        'id' in item &&
        'label' in item
    );
  } catch {
    return [];
  }
}

function formatJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

const CITATION_BADGE_STYLES: Record<VerifiedCitation['type'], string> = {
  event: 'bg-signal-400/10 text-signal-300 border-signal-400/30 hover:bg-signal-400/20',
  entity: 'bg-pulse-400/10 text-pulse-300 border-pulse-400/30 hover:bg-pulse-400/20',
  alert: 'bg-crimson-500/10 text-crimson-300 border-crimson-500/35 hover:bg-crimson-500/20',
};

export const AiAssistantTab: React.FC<AiAssistantTabProps> = ({ investigationId }) => {
  const queryClient = useQueryClient();
  const [activeConvId, setActiveConvId] = useState<string | null>(null);
  const [draft, setDraft] = useState('');
  const [inspectedEventId, setInspectedEventId] = useState<string | null>(null);

  const { data: conversations = [], isLoading: convsLoading } = useQuery({
    queryKey: ['ai-conversations', investigationId],
    queryFn: () => listConversations(investigationId),
  });

  const selectedConvId = activeConvId ?? conversations[0]?.id ?? null;

  const { data: messages = [], isLoading: msgsLoading } = useQuery({
    queryKey: ['ai-messages', investigationId, selectedConvId],
    queryFn: () => listMessages(investigationId, selectedConvId as string),
    enabled: Boolean(selectedConvId),
  });

  const { data: inspectedEvent, isLoading: eventLoading } = useQuery({
    queryKey: ['event-detail', investigationId, inspectedEventId],
    queryFn: () => getEvent(investigationId, inspectedEventId as string),
    enabled: Boolean(inspectedEventId),
  });

  const createConvMutation = useMutation({
    mutationFn: () =>
      createConversation(investigationId, {
        title: `Inquiry ${conversations.length + 1}`,
      }),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['ai-conversations', investigationId] });
      setActiveConvId(created.id);
    },
  });

  const sendMutation = useMutation({
    mutationFn: ({ conversationId, content }: { conversationId: string; content: string }) =>
      sendMessage(investigationId, conversationId, { content }),
    onSuccess: (_result, variables) => {
      setDraft('');
      queryClient.invalidateQueries({ queryKey: ['ai-messages', investigationId, variables.conversationId] });
      queryClient.invalidateQueries({ queryKey: ['ai-conversations', investigationId] });
    },
  });

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    const content = draft.trim();
    if (!content || sendMutation.isPending) return;

    if (!selectedConvId) {
      const created = await createConvMutation.mutateAsync();
      sendMutation.mutate({ conversationId: created.id, content });
      return;
    }
    sendMutation.mutate({ conversationId: selectedConvId, content });
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-4 gap-4 h-[620px]">
      {/* Conversation Sidebar */}
      <div className="tn-panel p-4 flex flex-col overflow-hidden">
        <button
          type="button"
          onClick={() => createConvMutation.mutate()}
          disabled={createConvMutation.isPending}
          className="tn-btn-primary w-full mb-3"
        >
          <MessageSquarePlus className="w-4 h-4" />
          <span>New Conversation</span>
        </button>

        <div className="flex-1 overflow-y-auto space-y-1.5">
          {convsLoading ? (
            <div className="py-6 text-center text-xs font-mono text-ink-400">Loading…</div>
          ) : conversations.length > 0 ? (
            conversations.map((conv) => {
              const active = conv.id === selectedConvId;
              return (
                <button
                  key={conv.id}
                  type="button"
                  onClick={() => setActiveConvId(conv.id)}
                  className={`w-full text-left p-3 rounded-xl border text-xs transition-colors ${
                    active
                      ? 'bg-pulse-400/12 border-pulse-400/35 text-pulse-300'
                      : 'bg-carbon-925 border-line-subtle text-ink-300 hover:bg-carbon-850'
                  }`}
                >
                  <div className="truncate font-medium">{conv.title}</div>
                  <div className="text-[10px] font-mono text-ink-500 mt-0.5">
                    {new Date(conv.updatedAt).toLocaleString()}
                  </div>
                </button>
              );
            })
          ) : (
            <div className="py-6 text-center text-xs font-mono text-ink-500">
              No conversations yet. Start asking about this investigation.
            </div>
          )}
        </div>
      </div>

      {/* Main Chat Panel */}
      <div className="lg:col-span-3 tn-panel flex flex-col overflow-hidden">
        <div className="px-5 py-3.5 border-b border-line-subtle bg-carbon-925/60 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 text-pulse-400" />
            <span className="font-display text-sm font-semibold text-ink-100">
              Evidence-Grounded AI Copilot
            </span>
          </div>
          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-mint-500/10 border border-mint-500/30 text-[10px] font-mono text-mint-300">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Citations Verified</span>
          </span>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {msgsLoading ? (
            <div className="py-12 text-center text-xs font-mono text-ink-400">
              Loading conversation history…
            </div>
          ) : messages.length === 0 ? (
            <div className="py-16 text-center space-y-2.5 text-xs text-ink-400">
              <div className="w-12 h-12 rounded-2xl bg-pulse-400/10 border border-pulse-400/25 flex items-center justify-center mx-auto">
                <Cpu className="w-6 h-6 text-pulse-400" />
              </div>
              <div className="font-display text-sm font-semibold text-ink-200">
                Ask about attack paths, brute-force sources, alerts, or entity links.
              </div>
              <div className="text-[11px] font-mono text-ink-500">
                Responses strictly reference verified database UUIDs for this investigation.
              </div>
            </div>
          ) : (
            messages.map((msg) => {
              const isUser = msg.role === 'USER';
              const citations = isUser ? [] : parseCitations(msg.citations);

              return (
                <div
                  key={msg.id}
                  className={`flex ${isUser ? 'justify-end' : 'justify-start'}`}
                >
                  <div
                    className={`max-w-[85%] rounded-2xl p-4 border space-y-2.5 ${
                      isUser
                        ? 'bg-pulse-400/10 border-pulse-400/30 text-ink-50'
                        : 'bg-carbon-925 border-line-subtle text-ink-200'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-3 text-[10px] font-mono text-ink-400">
                      <span className="inline-flex items-center gap-1.5 uppercase">
                        {isUser ? (
                          <UserIcon className="w-3 h-3 text-pulse-300" />
                        ) : (
                          <Cpu className="w-3 h-3 text-signal-300" />
                        )}
                        <span>{isUser ? 'Analyst' : 'TraceNet Copilot'}</span>
                      </span>
                      {msg.modelIdentifier && (
                        <span className="text-ink-500">{msg.modelIdentifier}</span>
                      )}
                    </div>

                    <div className="text-[13px] leading-relaxed whitespace-pre-wrap break-words">
                      {msg.content}
                    </div>

                    {msg.unverifiedCitationsStripped > 0 && (
                      <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-flare-400/40 bg-flare-400/10 text-[10px] font-mono text-flare-300">
                        <AlertTriangle className="w-3 h-3" />
                        <span>
                          {msg.unverifiedCitationsStripped} unverified citation
                          {msg.unverifiedCitationsStripped === 1 ? '' : 's'} stripped
                        </span>
                      </div>
                    )}

                    {citations.length > 0 && (
                      <div className="pt-2.5 border-t border-line-subtle flex flex-wrap gap-1.5">
                        {citations.map((cit) => (
                          <button
                            key={`${cit.type}:${cit.id}`}
                            type="button"
                            onClick={() => {
                              if (cit.type === 'event') {
                                setInspectedEventId(cit.id);
                              }
                            }}
                            title={
                              cit.type === 'event'
                                ? `Inspect raw event ${cit.id}`
                                : `${cit.type.toUpperCase()}: ${cit.id}`
                            }
                            className={`px-2 py-0.5 rounded-md border text-[10px] font-mono transition-colors ${CITATION_BADGE_STYLES[cit.type]}`}
                          >
                            {cit.type.toUpperCase()}: {cit.label} ({cit.id.slice(0, 6)}…)
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              );
            })
          )}
          {sendMutation.isPending && (
            <div className="text-xs font-mono text-pulse-300 animate-pulse">
              Analyzing investigation context &amp; validating citations…
            </div>
          )}
        </div>

        {/* Input Box */}
        <form
          onSubmit={handleSend}
          className="p-4 border-t border-line-subtle bg-carbon-925/60 flex items-center gap-2.5"
        >
          <input
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="Ask a question about this investigation…"
            className="tn-input flex-1"
          />
          <button
            type="submit"
            disabled={!draft.trim() || sendMutation.isPending}
            className="tn-btn-primary"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Send</span>
          </button>
        </form>
      </div>

      {/* Cited Event Inspector Modal */}
      {inspectedEventId && (
        <div onClick={() => setInspectedEventId(null)} className="tn-modal-overlay">
          <div
            onClick={(e) => e.stopPropagation()}
            className="tn-modal-card w-full max-w-2xl max-h-[85vh] flex flex-col"
          >
            <div className="px-6 py-4 border-b border-line-subtle bg-carbon-925/60 flex items-center justify-between">
              <span className="font-display text-sm font-semibold text-pulse-300">
                Cited Event Inspector
              </span>
              <button
                type="button"
                onClick={() => setInspectedEventId(null)}
                className="tn-btn-icon"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-6 overflow-y-auto space-y-4 font-mono text-xs">
              {eventLoading || !inspectedEvent ? (
                <div className="py-8 text-center text-ink-400">Loading raw event…</div>
              ) : (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                      <div className="text-[10px] text-ink-500 mb-1">EVENT TYPE</div>
                      <div className="text-ink-100">{inspectedEvent.eventType}</div>
                    </div>
                    <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle">
                      <div className="text-[10px] text-ink-500 mb-1">TIMESTAMP (UTC)</div>
                      <div className="text-ink-100">{inspectedEvent.timestampUtc}</div>
                    </div>
                    <div className="p-3 bg-carbon-925 rounded-xl border border-line-subtle sm:col-span-2">
                      <div className="text-[10px] text-ink-500 mb-1">FINGERPRINT</div>
                      <div className="text-pulse-300 break-all text-[11px]">
                        {inspectedEvent.eventFingerprint}
                      </div>
                    </div>
                  </div>
                  <div>
                    <div className="tn-section-label mb-1.5">Raw Log Payload</div>
                    <pre className="p-3.5 bg-carbon-950 border border-line-subtle rounded-xl text-[11px] text-ink-200 whitespace-pre-wrap break-all overflow-x-auto">
                      <code>{inspectedEvent.rawPayload}</code>
                    </pre>
                  </div>
                  <div>
                    <div className="tn-section-label mb-1.5">Parsed Attributes</div>
                    <pre className="p-3.5 bg-carbon-950 border border-line-subtle rounded-xl text-[11px] text-pulse-300 overflow-x-auto">
                      <code>{formatJson(inspectedEvent.parsedAttributes)}</code>
                    </pre>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
