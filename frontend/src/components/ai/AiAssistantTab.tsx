import React, { useEffect, useState } from 'react';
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
  event: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30 hover:bg-cyan-500/20',
  entity: 'bg-gold-500/10 text-gold-400 border-gold-500/30 hover:bg-gold-500/20',
  alert: 'bg-rose-500/10 text-rose-400 border-rose-500/30 hover:bg-rose-500/20',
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

  useEffect(() => {
    if (!activeConvId && conversations.length > 0) {
      setActiveConvId(conversations[0].id);
    }
  }, [activeConvId, conversations]);

  const { data: messages = [], isLoading: msgsLoading } = useQuery({
    queryKey: ['ai-messages', investigationId, activeConvId],
    queryFn: () => listMessages(investigationId, activeConvId as string),
    enabled: Boolean(activeConvId),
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
    onSuccess: () => {
      setDraft('');
      queryClient.invalidateQueries({ queryKey: ['ai-messages', investigationId, activeConvId] });
      queryClient.invalidateQueries({ queryKey: ['ai-conversations', investigationId] });
    },
  });

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    const content = draft.trim();
    if (!content || sendMutation.isPending) return;

    if (!activeConvId) {
      const created = await createConvMutation.mutateAsync();
      sendMutation.mutate({ conversationId: created.id, content });
      return;
    }
    sendMutation.mutate({ conversationId: activeConvId, content });
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-4 gap-4 h-[600px]">
      {/* Conversation Sidebar */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-4 flex flex-col overflow-hidden">
        <button
          type="button"
          onClick={() => createConvMutation.mutate()}
          disabled={createConvMutation.isPending}
          className="w-full py-2 px-3 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs font-mono uppercase tracking-wider flex items-center justify-center space-x-1.5 disabled:opacity-50 mb-3"
        >
          <MessageSquarePlus className="w-4 h-4" />
          <span>New Conversation</span>
        </button>

        <div className="flex-1 overflow-y-auto space-y-1.5">
          {convsLoading ? (
            <div className="py-6 text-center text-xs font-mono text-slate-400">Loading…</div>
          ) : conversations.length > 0 ? (
            conversations.map((conv) => {
              const active = conv.id === activeConvId;
              return (
                <button
                  key={conv.id}
                  type="button"
                  onClick={() => setActiveConvId(conv.id)}
                  className={`w-full text-left p-2.5 rounded-lg border font-mono text-xs transition-colors ${
                    active
                      ? 'bg-gold-500/10 border-gold-500/30 text-gold-400'
                      : 'bg-obsidian-950/60 border-obsidian-800 text-slate-300 hover:bg-obsidian-850'
                  }`}
                >
                  <div className="truncate font-semibold">{conv.title}</div>
                  <div className="text-[10px] text-slate-400 mt-0.5">
                    {new Date(conv.updatedAt).toLocaleString()}
                  </div>
                </button>
              );
            })
          ) : (
            <div className="py-6 text-center text-xs font-mono text-slate-400">
              No conversations yet. Start asking about this investigation.
            </div>
          )}
        </div>
      </div>

      {/* Main Chat Panel */}
      <div className="lg:col-span-3 bg-obsidian-900 border border-obsidian-800 rounded-xl flex flex-col overflow-hidden">
        <div className="px-5 py-3 border-b border-obsidian-800 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Cpu className="w-4 h-4 text-gold-500" />
            <span className="text-xs font-mono font-semibold text-slate-200 uppercase tracking-wider">
              Evidence-Grounded AI Copilot
            </span>
          </div>
          <span className="inline-flex items-center space-x-1 text-[10px] font-mono text-emerald-400">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Citations Verified</span>
          </span>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {msgsLoading ? (
            <div className="py-12 text-center text-xs font-mono text-slate-400">
              Loading conversation history…
            </div>
          ) : messages.length === 0 ? (
            <div className="py-12 text-center space-y-2 font-mono text-xs text-slate-400">
              <Cpu className="w-8 h-8 text-slate-600 mx-auto" />
              <div>Ask about attack paths, brute-force sources, alerts, or entity links.</div>
              <div className="text-[11px] text-slate-500">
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
                    className={`max-w-[85%] rounded-xl p-4 border space-y-2.5 ${
                      isUser
                        ? 'bg-obsidian-850 border-gold-500/30 text-slate-100'
                        : 'bg-obsidian-950/80 border-obsidian-800 text-slate-200'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-3 text-[10px] font-mono text-slate-400">
                      <span className="inline-flex items-center space-x-1 uppercase">
                        {isUser ? (
                          <UserIcon className="w-3 h-3 text-gold-400" />
                        ) : (
                          <Cpu className="w-3 h-3 text-cyan-400" />
                        )}
                        <span>{isUser ? 'Analyst' : 'TraceNet Copilot'}</span>
                      </span>
                      {msg.modelIdentifier && (
                        <span className="text-slate-500">{msg.modelIdentifier}</span>
                      )}
                    </div>

                    <div className="text-xs leading-relaxed whitespace-pre-wrap break-words">
                      {msg.content}
                    </div>

                    {msg.unverifiedCitationsStripped > 0 && (
                      <div className="inline-flex items-center space-x-1.5 px-2 py-1 rounded border border-gold-500/40 bg-gold-500/10 text-[10px] font-mono text-gold-400">
                        <AlertTriangle className="w-3 h-3" />
                        <span>
                          {msg.unverifiedCitationsStripped} unverified citation
                          {msg.unverifiedCitationsStripped === 1 ? '' : 's'} stripped
                        </span>
                      </div>
                    )}

                    {citations.length > 0 && (
                      <div className="pt-2 border-t border-obsidian-800/80 flex flex-wrap gap-1.5">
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
                            className={`px-2 py-0.5 rounded border text-[10px] font-mono transition-colors ${CITATION_BADGE_STYLES[cit.type]}`}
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
            <div className="text-xs font-mono text-cyan-400 animate-pulse">
              Analyzing investigation context &amp; validating citations…
            </div>
          )}
        </div>

        {/* Input Box */}
        <form
          onSubmit={handleSend}
          className="p-4 border-t border-obsidian-800 bg-obsidian-950/60 flex items-center gap-2"
        >
          <input
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="Ask a question about this investigation…"
            className="flex-1 px-3.5 py-2.5 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500"
          />
          <button
            type="submit"
            disabled={!draft.trim() || sendMutation.isPending}
            className="inline-flex items-center space-x-1.5 px-4 py-2.5 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs font-mono uppercase tracking-wider disabled:opacity-40 transition-colors"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Send</span>
          </button>
        </form>
      </div>

      {/* Cited Event Inspector Modal */}
      {inspectedEventId && (
        <div
          onClick={() => setInspectedEventId(null)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-obsidian-950/80 backdrop-blur-sm p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-2xl max-h-[85vh] flex flex-col bg-obsidian-900 border border-obsidian-800 rounded-xl shadow-2xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-obsidian-800 flex items-center justify-between">
              <span className="text-sm font-mono font-semibold text-cyan-400">
                Cited Event Inspector
              </span>
              <button
                type="button"
                onClick={() => setInspectedEventId(null)}
                className="p-1 text-slate-400 hover:text-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-6 overflow-y-auto space-y-4 font-mono text-xs">
              {eventLoading || !inspectedEvent ? (
                <div className="py-8 text-center text-slate-400">Loading raw event…</div>
              ) : (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <div className="p-3 bg-obsidian-950/70 rounded border border-obsidian-800">
                      <div className="text-[10px] text-slate-400 mb-1">EVENT TYPE</div>
                      <div className="text-slate-100">{inspectedEvent.eventType}</div>
                    </div>
                    <div className="p-3 bg-obsidian-950/70 rounded border border-obsidian-800">
                      <div className="text-[10px] text-slate-400 mb-1">TIMESTAMP (UTC)</div>
                      <div className="text-slate-100">{inspectedEvent.timestampUtc}</div>
                    </div>
                    <div className="p-3 bg-obsidian-950/70 rounded border border-obsidian-800 sm:col-span-2">
                      <div className="text-[10px] text-slate-400 mb-1">FINGERPRINT</div>
                      <div className="text-gold-400 break-all text-[11px]">
                        {inspectedEvent.eventFingerprint}
                      </div>
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-400 uppercase mb-1.5">Raw Log Payload</div>
                    <pre className="p-3 bg-obsidian-950 border border-obsidian-800 rounded-lg text-[11px] text-slate-200 whitespace-pre-wrap break-all overflow-x-auto">
                      <code>{inspectedEvent.rawPayload}</code>
                    </pre>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-400 uppercase mb-1.5">Parsed Attributes</div>
                    <pre className="p-3 bg-obsidian-950 border border-obsidian-800 rounded-lg text-[11px] text-cyan-300 overflow-x-auto">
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
