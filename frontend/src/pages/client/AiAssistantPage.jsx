import { useCallback, useEffect, useState } from 'react';
import { Bot, MessageSquarePlus, Send, Trash2 } from 'lucide-react';
import { AuthAlert } from '../../components/auth';
import {
  Button,
  Card,
  EmptyState,
  LoadingState,
  StatusBadge,
  TextareaField,
} from '../../components/ui';
import { useClientWorkspace } from '../../context/ClientWorkspaceContext';
import { intelligenceService } from '../../services/intelligenceService';

const STARTER_PROMPTS = [
  'What are my biggest security risks?',
  'Which issue should I fix first?',
  'Do I have any forgotten internet-facing assets?',
  'Why is my website at risk?',
  'How can I improve my email security?',
  'Explain my latest security scan.',
  'What happens if I ignore this issue?',
  'What should I fix within seven days?',
];

export default function AiAssistantPage() {
  const { businessId, businessProfile } = useClientWorkspace();
  const [conversations, setConversations] = useState([]);
  const [activeConvId, setActiveConvId] = useState(null);
  const [messages, setMessages] = useState([]);
  const [prompt, setPrompt] = useState('');
  const [providerMeta, setProviderMeta] = useState(null);
  const [allowFallback, setAllowFallback] = useState(true);
  const [feedback, setFeedback] = useState(null);
  const [isLoadingList, setIsLoadingList] = useState(true);
  const [isSending, setIsSending] = useState(false);

  const loadConversations = useCallback(async () => {
    if (!businessId) {
      setIsLoadingList(false);
      return;
    }
    setIsLoadingList(true);
    try {
      const list = await intelligenceService.listAiConversations(businessId);
      setConversations(Array.isArray(list) ? list : []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load AI conversation history.',
      });
    } finally {
      setIsLoadingList(false);
    }
  }, [businessId]);

  useEffect(() => {
    setActiveConvId(null);
    setMessages([]);
    setProviderMeta(null);
    setFeedback(null);
    loadConversations();
  }, [loadConversations]);

  const openConversation = async (convId) => {
    setFeedback(null);
    try {
      const detail = await intelligenceService.getAiConversation(convId);
      setActiveConvId(detail.id);
      setMessages(Array.isArray(detail.messages) ? detail.messages : []);
      setProviderMeta({
        provider: detail.provider,
        model: detail.model,
        fallback_used: Boolean(detail.fallback_used || detail.provider === 'offline_fallback'),
        fallback_reason: detail.fallback_reason || null,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to load selected conversation.',
      });
    }
  };

  const handleDeleteConversation = async (convId) => {
    try {
      await intelligenceService.deleteAiConversation(convId);
      if (activeConvId === convId) {
        setActiveConvId(null);
        setMessages([]);
        setProviderMeta(null);
      }
      await loadConversations();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to delete conversation.',
      });
    }
  };

  const handleSend = async (customText) => {
    const text = (customText ?? prompt).trim();
    if (!text || !businessId) return;
    setFeedback(null);
    setIsSending(true);
    try {
      const res = await intelligenceService.chatWithAssistant({
        business_id: businessId,
        message: text,
        conversation_id: activeConvId || undefined,
        allow_fallback: allowFallback,
      });
      const isFallback = Boolean(res.fallback_used || res.provider === 'offline_fallback');
      setActiveConvId(res.conversation_id);
      setProviderMeta({
        provider: res.provider,
        model: res.model,
        fallback_used: isFallback,
        fallback_reason: res.fallback_reason || null,
      });
      setMessages((prev) => [
        ...prev,
        { role: 'user', content: text, timestamp: res.created_at },
        {
          role: 'assistant',
          content: res.reply,
          timestamp: res.created_at,
          provider: res.provider,
          model: res.model,
          fallback_used: isFallback,
          cited_finding_ids: res.cited_finding_ids,
          cited_asset_names: res.cited_asset_names,
        },
      ]);
      if (!customText) setPrompt('');
      await loadConversations();
    } catch (err) {
      setFeedback({
        type: 'error',
        message:
          err.message ||
          'AI Security Assistant provider is unavailable or unconfigured.',
      });
    } finally {
      setIsSending(false);
    }
  };

  if (!businessId) {
    return (
      <EmptyState
        icon={Bot}
        title="Business profile required"
        description="Configure your Business Profile first so the AI Security Assistant can ground responses in your authorized records."
      />
    );
  }

  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-4">
      <Card
        title="Sessions"
        subtitle={businessProfile?.businessName || ''}
        action={
          <Button
            variant="outline"
            size="sm"
            leftIcon={MessageSquarePlus}
            onClick={() => {
              setActiveConvId(null);
              setMessages([]);
              setProviderMeta(null);
            }}
          >
            New
          </Button>
        }
      >
        {isLoadingList ? (
          <LoadingState title="Loading chats…" />
        ) : conversations.length === 0 ? (
          <p className="text-xs text-slate-400">
            No saved conversations yet. Start a grounded security question on
            the right.
          </p>
        ) : (
          <div className="space-y-2">
            {conversations.map((conv) => (
              <div
                key={conv.id}
                className={`flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs ${
                  activeConvId === conv.id
                    ? 'border-blue-500/60 bg-blue-500/10 text-slate-100'
                    : 'border-slate-800 bg-[#111827] text-slate-300'
                }`}
              >
                <button
                  type="button"
                  onClick={() => openConversation(conv.id)}
                  className="min-w-0 flex-1 cursor-pointer truncate text-left font-medium"
                >
                  {conv.title}
                </button>
                <button
                  type="button"
                  onClick={() => handleDeleteConversation(conv.id)}
                  aria-label={`Delete ${conv.title}`}
                  className="cursor-pointer text-slate-500 hover:text-red-400"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </Card>

      <div className="space-y-4 xl:col-span-3">
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <StatusBadge variant="accent" icon={Bot} dot>
                Evidence-Based AI Security Assistant
              </StatusBadge>
              {providerMeta?.provider && (
                <StatusBadge
                  variant={providerMeta.fallback_used || providerMeta.provider === 'offline_fallback' ? 'medium' : 'low'}
                  size="sm"
                >
                  {providerMeta.fallback_used || providerMeta.provider === 'offline_fallback'
                    ? `Offline Fallback (${providerMeta.model})`
                    : `Live LLM: ${providerMeta.provider} / ${providerMeta.model}`}
                </StatusBadge>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
              <label className="inline-flex cursor-pointer items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={allowFallback}
                  onChange={(e) => setAllowFallback(e.target.checked)}
                />
                Allow offline fallback when LLM is unavailable
              </label>
              <span>Supports open-ended security questions + live business DB evidence</span>
            </div>
          </div>
        </Card>

        {providerMeta?.fallback_used && providerMeta?.fallback_reason && (
          <AuthAlert
            type="info"
            title="Using Offline Evidence-Grounded Fallback Mode"
            message={`${providerMeta.fallback_reason} Verified database findings remain available below; configure or check GROQ_API_KEY / GEMINI_API_KEY for full live LLM responses.`}
          />
        )}

        {feedback && (
          <AuthAlert type={feedback.type} message={feedback.message} />
        )}

        <Card>
          <div className="space-y-4">
            {messages.length === 0 ? (
              <div className="space-y-3 py-4">
                <p className="text-sm text-slate-300">
                  Type any open-ended cybersecurity question below—about {businessProfile?.businessName}&apos;s assets, findings, and fixes or general security concepts—or pick a quick starter:
                </p>
                <div className="flex flex-wrap gap-2">
                  {STARTER_PROMPTS.map((sample) => (
                    <Button
                      key={sample}
                      variant="outline"
                      size="sm"
                      onClick={() => handleSend(sample)}
                      disabled={isSending}
                    >
                      {sample}
                    </Button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="max-h-[420px] space-y-3 overflow-y-auto pr-1">
                {messages.map((m, idx) => (
                  <div
                    key={`${m.role}-${idx}`}
                    className={`rounded-lg border p-3.5 text-sm leading-relaxed ${
                      m.role === 'user'
                        ? 'border-blue-500/40 bg-blue-500/10 text-slate-100'
                        : 'border-slate-800 bg-[#111827] text-slate-200'
                    }`}
                  >
                    <div className="mb-1 flex items-center justify-between gap-2 text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                      <span>{m.role === 'user' ? 'You' : 'SentinelScope AI'}</span>
                      {m.role === 'assistant' && m.provider && (
                        <StatusBadge
                          variant={m.fallback_used || m.provider === 'offline_fallback' ? 'medium' : 'low'}
                          size="sm"
                        >
                          {m.fallback_used || m.provider === 'offline_fallback'
                            ? 'Offline Fallback'
                            : `${m.provider} · ${m.model}`}
                        </StatusBadge>
                      )}
                    </div>
                    <div className="whitespace-pre-wrap">{m.content}</div>
                    {m.cited_asset_names?.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {m.cited_asset_names.map((assetName) => (
                          <StatusBadge
                            key={assetName}
                            variant="neutral"
                            size="sm"
                          >
                            {assetName}
                          </StatusBadge>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}

            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSend();
              }}
              className="space-y-3 border-t border-slate-800 pt-4"
            >
              <TextareaField
                id="ai-assistant-prompt"
                label="Ask a security question"
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                placeholder="Type any question (e.g. 'What is XSS?', 'Which finding on my domain is riskiest?', or follow-ups like 'How do I verify that fix?')..."
                rows={3}
              />
              <div className="flex justify-end">
                <Button
                  type="submit"
                  variant="primary"
                  leftIcon={Send}
                  isLoading={isSending}
                  disabled={!prompt.trim()}
                >
                  Send Question
                </Button>
              </div>
            </form>
          </div>
        </Card>
      </div>
    </div>
  );
}
