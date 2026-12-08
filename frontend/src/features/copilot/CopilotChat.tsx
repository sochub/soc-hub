import { useState, useRef, useEffect } from 'react';
import { Send, Bot, User as UserIcon, Loader2, Eraser, X, Sparkles, AlertTriangle, Square, Users, Lock } from 'lucide-react';
import { api } from '../../api/client';
import { apiErrorMessage } from '../../api/errors';
import { cn } from '../../lib/utils';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { motion } from 'framer-motion';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import CopilotActionCard, { CopilotSuggestionChip } from './CopilotActionCard';
import { sendChat, wasStopped } from './chatStream';
import type { CopilotAction, User } from '../../types';
import { Button, Skeleton, TONE_TEXT } from '../../components/ui';

/** Mirrors CopilotChatRequest.message (backend/app/schemas/copilot.py). */
const MAX_MESSAGE = 16_000;

/** Why a send failed. `unavailable` is the provider's state (a status line by the input), not part of the chat. */
function sendFailure(e: unknown): { kind: 'unavailable' | 'error'; text: string } {
    const status = (e as { response?: { status?: number } } | null)?.response?.status;
    if (status === 502 || status === 503) {
        return { kind: 'unavailable', text: apiErrorMessage(e, 'The AI provider is unavailable. Ask an admin to check the AI settings.') };
    }
    if (status === undefined || status === 504 || status === 408) {
        return { kind: 'error', text: "The copilot didn't answer in time. If a reply arrives it will show up here; otherwise try again." };
    }
    if (status === 413 || status === 422) {
        return { kind: 'error', text: `That message is too long (limit ${MAX_MESSAGE.toLocaleString()} characters). Shorten it and send again.` };
    }
    return { kind: 'error', text: apiErrorMessage(e, 'The message could not be sent. Try again.') };
}

interface Message {
    id: number;
    session_id: number;
    role: 'user' | 'assistant';
    content: string;
    user_id?: number | null;
    user_name?: string | null;
    action?: CopilotAction | null;
    suggestions?: CopilotAction[] | null;
    created_at: string;
}

interface Session {
    id: number;
    case_id: number | null;
    messages: Message[];
}

interface CopilotChatProps {
    /** When set (> 0), the copilot is scoped to that case; otherwise it runs in general mode. */
    caseId?: number | null;
    /** When provided, renders a close button in the header (used by the slide-over widget). */
    onClose?: () => void;
}

export default function CopilotChat({ caseId, onClose }: CopilotChatProps) {
    const isCase = !!caseId && caseId > 0;
    const [input, setInput] = useState('');
    // A case's chat is shared with everyone on the case unless the analyst switches to their private one.
    const [isPrivate, setIsPrivate] = useState(false);
    const shared = isCase && !isPrivate;
    // The reply so far while it streams; replaced by the stored message once the server has settled it.
    const [streamed, setStreamed] = useState('');
    const abortRef = useRef<AbortController | null>(null);
    const sendingRef = useRef(false);
    const messagesEndRef = useRef<HTMLDivElement>(null);
    const inputRef = useRef<HTMLTextAreaElement>(null);
    const queryClient = useQueryClient();

    const sessionKey = isCase ? ['copilot-session', caseId, shared ? 'shared' : 'private'] : ['copilot-session', 'general'];

    const { data: aiInfo } = useQuery({
        queryKey: ['ai-info'],
        queryFn: async () => (await api.get('/ai/info')).data as { provider: string | null; model: string | null },
        staleTime: 60_000,
    });
    const { data: session, isLoading: isLoadingSession, isError: sessionFailed, refetch: retrySession } = useQuery<Session>({
        queryKey: sessionKey,
        queryFn: async () => {
            const url = isCase ? `/copilot/sessions/${caseId}?private=${!shared}` : '/copilot/sessions/general';
            return (await api.get(url)).data;
        },
        // ponytail: colleagues' questions and answers arrive by polling; push them (SSE) if 5 s feels slow.
        // Not while this user's own turn is in flight: its provisional bubbles would show twice.
        refetchInterval: () => (shared && !sendingRef.current ? 5000 : false),
    });
    const { data: me } = useQuery({ queryKey: ['currentUser'], queryFn: async () => (await api.get('/users/me')).data as User, staleTime: 300_000, enabled: shared });
    // The shared chat is everyone's record of the investigation: only an admin clears it (the server enforces it).
    const canClear = !shared || me?.role === 'admin' || !!me?.is_super_admin;

    const messages = session?.messages || [];

    // Braces matter: newer browsers return a Promise from scrollIntoView, and an effect must not return one.
    const scrollToBottom = () => { messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' }); };
    useEffect(scrollToBottom, [messages, streamed]);

    const chatMutation = useMutation({
        mutationFn: async (message: string) => {
            abortRef.current = new AbortController();
            sendingRef.current = true;
            setStreamed('');
            return sendChat<Message>(
                { case_id: isCase ? caseId : null, session_id: session?.id, message },
                abortRef.current.signal,
                (text) => setStreamed((soFar) => soFar + text),
            );
        },
        // Give the text back so a failed or stopped send can be retried or edited (unless something new was typed meanwhile).
        onError: (_e, message) => setInput((current) => current || message),
        // On error too: a gateway timeout can still leave a saved reply on the server. Returned, so the
        // provisional bubble stays until the stored message is on screen.
        onSettled: () => { sendingRef.current = false; return queryClient.invalidateQueries({ queryKey: sessionKey }); },
    });
    // Stop is the user's choice, not a failure: the server drops the exchange and the text is back in the input.
    const failure = chatMutation.isError && !wasStopped(chatMutation.error) ? sendFailure(chatMutation.error) : null;

    const restartMutation = useMutation({
        mutationFn: async () => (await api.post(isCase ? `/copilot/sessions/${caseId}/restart?private=${!shared}` : '/copilot/sessions/general/restart')).data,
        onSuccess: () => { chatMutation.reset(); return queryClient.invalidateQueries({ queryKey: sessionKey }); },
    });

    // Grow with the text (pasted reports, logs) up to max-h, then scroll.
    useEffect(() => {
        const el = inputRef.current;
        if (!el) return;
        el.style.height = 'auto';
        el.style.height = `${el.scrollHeight}px`;
    }, [input]);

    const handleSubmit = (e?: React.FormEvent) => {
        e?.preventDefault();
        if (!input.trim() || chatMutation.isPending || !session) return;
        const message = input;
        setInput('');
        chatMutation.mutate(message);
    };

    return (
        <div className="flex flex-col h-full bg-surface">
            {/* Header */}
            <div className="px-4 py-3 border-b border-line bg-panel flex items-center justify-between gap-2 shrink-0">
                <div className="min-w-0">
                    <h2 className="text-sm font-semibold text-fg flex items-center gap-2">
                        <Sparkles size={14} className="text-accent" aria-hidden />
                        Copilot
                        <span className="text-xs font-normal text-fg-3">
                            {isCase ? <>· case <span className="num">#{caseId}</span></> : '· general'}
                        </span>
                    </h2>
                    {aiInfo?.provider && (
                        <p className="mt-0.5 text-xs text-fg-3 truncate" title="Where case data is sent">
                            AI: <span className="font-mono">{aiInfo.provider} · {aiInfo.model}</span>
                        </p>
                    )}
                </div>
                <div className="flex items-center gap-1 shrink-0">
                    {isCase && (
                        <Button
                            variant="ghost" size="sm"
                            aria-pressed={isPrivate}
                            onClick={() => { chatMutation.reset(); setIsPrivate((v) => !v); }}
                            disabled={chatMutation.isPending}
                            title={isPrivate ? 'Only you see this chat. Switch to the chat shared with everyone on the case.' : 'Everyone on the case sees this chat. Switch to a chat only you see.'}
                        >
                            {isPrivate ? <Lock size={13} aria-hidden /> : <Users size={13} aria-hidden />}
                            {isPrivate ? 'Private' : 'Shared'}
                        </Button>
                    )}
                    {canClear && (
                        <Button
                            variant="ghost" size="sm"
                            onClick={() => restartMutation.mutate()}
                            disabled={restartMutation.isPending || chatMutation.isPending || isLoadingSession}
                            title={shared ? 'Clear the conversation for everyone' : 'Clear conversation'}
                        >
                            {restartMutation.isPending ? <Loader2 size={13} className="animate-spin" aria-hidden /> : <Eraser size={13} aria-hidden />}
                            Clear
                        </Button>
                    )}
                    {onClose && (
                        <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close copilot" title="Close (⌘J)">
                            <X size={16} />
                        </Button>
                    )}
                </div>
            </div>

            {/* Messages */}
            <div className="flex-1 overflow-y-auto p-4 space-y-5" aria-live="polite">
                {isLoadingSession ? (
                    <Skeleton rows={3} />
                ) : sessionFailed && !session ? (
                    <div role="alert" className="text-xs text-severity-critical bg-severity-critical/5 border border-severity-critical/30 rounded-md p-3">
                        <p>This conversation could not be loaded.</p>
                        <div className="mt-2 flex items-center gap-2">
                            <Button size="sm" variant="secondary" onClick={() => retrySession()}>Retry</Button>
                            {canClear && (
                                <Button size="sm" variant="secondary" onClick={() => restartMutation.mutate()} disabled={restartMutation.isPending}>
                                    Clear conversation
                                </Button>
                            )}
                        </div>
                    </div>
                ) : (
                    messages.map((msg) => (
                        <motion.div
                            initial={{ opacity: 0, y: 10 }}
                            animate={{ opacity: 1, y: 0 }}
                            key={msg.id}
                            className={cn('flex gap-3', msg.role === 'user' ? 'flex-row-reverse' : '')}
                        >
                            <div className={cn(
                                'w-7 h-7 rounded-md flex items-center justify-center shrink-0 border',
                                msg.role === 'assistant'
                                    ? 'bg-accent/10 border-accent/30 text-accent'
                                    : 'bg-raised border-line text-fg-3'
                            )} aria-hidden>
                                {msg.role === 'assistant' ? <Bot size={16} /> : <UserIcon size={16} />}
                            </div>
                            <div className={cn(
                                'rounded-md p-3 text-sm max-w-[85%] has-[table]:max-w-full min-w-0 break-words [overflow-wrap:anywhere]',
                                msg.role === 'assistant'
                                    ? 'bg-panel text-fg border border-line'
                                    : 'bg-raised text-fg border border-line'
                            )}>
                                {msg.role === 'assistant' ? (
                                    <>
                                        <div className="copilot-markdown leading-relaxed [&_td]:whitespace-nowrap [&_th]:whitespace-nowrap">
                                            <ReactMarkdown remarkPlugins={[remarkGfm]}>{msg.content}</ReactMarkdown>
                                        </div>
                                        {msg.action && <CopilotActionCard action={msg.action} caseId={caseId} messageId={msg.id} />}
                                        {(msg.suggestions ?? []).map((s, i) => (
                                            <CopilotSuggestionChip key={`${msg.id}-sugg-${i}`} action={s} caseId={caseId} messageId={msg.id} suggestionIndex={i} />
                                        ))}
                                    </>
                                ) : (
                                    <>
                                        {shared && msg.user_name && (
                                            <p className="mb-1 text-xs font-medium text-fg-3">{msg.user_id === me?.id ? 'You' : msg.user_name}</p>
                                        )}
                                        <p className="leading-relaxed whitespace-pre-wrap">{msg.content}</p>
                                    </>
                                )}
                            </div>
                        </motion.div>
                    ))
                )}

                {chatMutation.isPending && (
                    <>
                        <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="flex gap-3 flex-row-reverse">
                            <div className="w-7 h-7 rounded-md bg-raised border border-line text-fg-3 flex items-center justify-center shrink-0" aria-hidden>
                                <UserIcon size={16} />
                            </div>
                            <div className="rounded-md p-3 text-sm max-w-[85%] has-[table]:max-w-full min-w-0 break-words [overflow-wrap:anywhere] bg-raised text-fg border border-line">
                                <p className="leading-relaxed whitespace-pre-wrap">{chatMutation.variables}</p>
                            </div>
                        </motion.div>
                        <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="flex gap-3">
                            <div className="w-7 h-7 rounded-md bg-accent/10 border border-accent/30 text-accent flex items-center justify-center shrink-0" aria-hidden>
                                <Bot size={16} />
                            </div>
                            {streamed ? (
                                <div aria-live="polite" className="rounded-md p-3 text-sm max-w-[85%] has-[table]:max-w-full min-w-0 break-words [overflow-wrap:anywhere] bg-panel text-fg border border-line">
                                    <div className="copilot-markdown leading-relaxed [&_td]:whitespace-nowrap [&_th]:whitespace-nowrap">
                                        <ReactMarkdown remarkPlugins={[remarkGfm]}>{streamed}</ReactMarkdown>
                                    </div>
                                    <Loader2 size={13} className="mt-1.5 animate-spin text-accent" aria-label="Still working" />
                                </div>
                            ) : (
                                <div role="status" className="bg-panel rounded-md p-3 text-sm text-fg-2 flex items-center gap-2 border border-line">
                                    <Loader2 size={14} className="animate-spin text-accent" aria-hidden />
                                    <span>Analyzing…</span>
                                </div>
                            )}
                        </motion.div>
                    </>
                )}
                {failure?.kind === 'error' && (
                    <p role="alert" className="text-xs text-severity-critical bg-severity-critical/5 border border-severity-critical/30 rounded-md p-3">
                        {failure.text}
                    </p>
                )}
                <div ref={messagesEndRef} />
            </div>

            {/* Input */}
            <div className="p-4 border-t border-line bg-panel shrink-0">
                {failure?.kind === 'unavailable' && (
                    <p role="status" className="mb-2 flex items-start gap-1.5 text-xs text-fg-2">
                        <AlertTriangle size={13} className={`${TONE_TEXT.medium} shrink-0 mt-0.5`} aria-hidden />
                        <span>{failure.text} Your message was not sent.</span>
                    </p>
                )}
                <form onSubmit={handleSubmit} className="relative">
                    <textarea
                        ref={inputRef}
                        rows={1}
                        value={input}
                        maxLength={MAX_MESSAGE}
                        onChange={(e) => setInput(e.target.value)}
                        onKeyDown={(e) => {
                            // Enter sends, Shift+Enter adds a line; never send mid-IME composition.
                            if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); handleSubmit(); }
                        }}
                        placeholder={shared ? 'Ask about this case (everyone on the case sees it)…' : isCase ? 'Ask about this case (only you see it)…' : 'Ask about the queue or SOC topics…'}
                        disabled={isLoadingSession || !session}
                        aria-label="Message the copilot"
                        className="block w-full max-h-48 resize-none overflow-y-auto bg-panel border border-line-strong rounded-md py-2.5 pl-3 pr-10 text-sm focus:outline-2 focus:-outline-offset-1 focus:outline-accent text-fg placeholder:text-muted disabled:opacity-50"
                    />
                    {chatMutation.isPending ? (
                        <button
                            type="button"
                            onClick={() => abortRef.current?.abort()}
                            aria-label="Stop generating"
                            title="Stop"
                            className="absolute right-1.5 top-1.5 p-1.5 text-fg-2 hover:text-on-accent hover:bg-accent rounded-md transition-colors"
                        >
                            <Square size={14} />
                        </button>
                    ) : (
                        <button
                            type="submit"
                            disabled={!input.trim() || !session}
                            aria-label="Send message"
                            className="absolute right-1.5 top-1.5 p-1.5 text-fg-2 hover:text-on-accent hover:bg-accent rounded-md disabled:opacity-50 disabled:hover:bg-transparent transition-colors"
                        >
                            <Send size={14} />
                        </button>
                    )}
                </form>
                {input.length > MAX_MESSAGE * 0.9 && (
                    <p className="mt-1 text-right text-xs text-fg-3 num" aria-live="polite">
                        {input.length.toLocaleString()} / {MAX_MESSAGE.toLocaleString()}
                    </p>
                )}
            </div>
        </div>
    );
}
