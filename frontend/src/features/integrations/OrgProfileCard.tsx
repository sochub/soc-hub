import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { Card } from '../../components/ui';

const PLACEHOLDER = `Critical systems and data, and who owns them:
Privileged and sensitive accounts:
Known benign activity (scanners, backup jobs, admin tools, test ranges):
Our domains, IP ranges and cloud accounts:
Working hours and countries where sign-ins are expected:
Other guidance (for example: escalate anything touching payments):`;

type Profile = { profile: string; max_length: number };

export default function OrgProfileCard({ tenantId }: { tenantId?: number | null }) {
    const qc = useQueryClient();
    const key = ['ai-profile', tenantId];
    const { data } = useQuery({ queryKey: key, queryFn: async () => (await api.get('/ai/profile')).data as Profile });
    const [draft, setDraft] = useState<string | null>(null);
    const text = draft ?? data?.profile ?? '';
    const max = data?.max_length ?? 4000;
    const save = useMutation({
        mutationFn: async () => (await api.put('/ai/profile', { profile: text })).data as Profile,
        onSuccess: (res) => { setDraft(null); qc.setQueryData(key, res); },
    });
    const [suggestions, setSuggestions] = useState<string[] | null>(null);
    const suggest = useMutation({
        mutationFn: async () => (await api.post('/ai/profile/suggestions')).data as { suggestions: string[]; cases: number },
        onSuccess: (res) => setSuggestions(res.suggestions),
    });
    const drop = (s: string) => setSuggestions((list) => (list ?? []).filter((x) => x !== s));
    const add = (s: string) => { save.reset(); setDraft((text.trimEnd() ? text.trimEnd() + '\n' : '') + s); drop(s); };
    return (
        <Card className="p-4">
            <h3 className="text-sm font-semibold text-fg">Organization profile</h3>
            <p className="text-xs text-fg-3 mt-1 mb-3">
                What is normal here. The copilot and AI triage read this with every case, so a known scanner is not rated as an attack and a critical system is not rated as routine. Do not put passwords or keys here: the text is sent to the AI provider.
            </p>
            <label htmlFor="org-profile" className="sr-only">Organization profile</label>
            <textarea id="org-profile" rows={10} maxLength={max} className="w-full border border-line-strong px-2 py-1.5 text-sm" value={text}
                placeholder={PLACEHOLDER} onChange={(e) => { save.reset(); setDraft(e.target.value); }} />
            <div className="mt-2 flex items-center gap-3">
                <button onClick={() => save.mutate()} disabled={save.isPending || draft === null}
                    className="h-8 px-3 bg-accent text-on-accent text-sm disabled:opacity-50">{save.isSuccess ? 'Saved' : 'Save'}</button>
                <span className="text-xs text-fg-3">{text.length} / {max}</span>
                {save.isError && <span role="alert" className="text-xs text-severity-critical">Save failed</span>}
                <button onClick={() => suggest.mutate()} disabled={suggest.isPending}
                    className="ml-auto h-8 px-3 border border-line-strong text-sm text-fg disabled:opacity-50">
                    {suggest.isPending ? 'Reading closed cases…' : 'Suggest from closed false positives'}
                </button>
            </div>
            {suggest.isError && <p role="alert" className="mt-2 text-xs text-severity-critical">The AI could not be reached. Try again.</p>}
            {suggestions && suggestions.length === 0 && suggest.isSuccess && (
                <p className="mt-2 text-xs text-fg-3">
                    {suggest.data.cases === 0 ? 'No cases closed as false positive or legitimate with a closing note yet.' : 'Nothing new to suggest.'}
                </p>
            )}
            {suggestions && suggestions.length > 0 && (
                <ul className="mt-3 space-y-2" aria-label="Suggested additions">
                    {suggestions.map((s) => (
                        <li key={s} className="flex items-start gap-2 border border-line p-2 text-sm text-fg">
                            <span className="flex-1">{s}</span>
                            <button onClick={() => add(s)} disabled={text.length + s.length + 1 > max}
                                className="h-7 px-2 bg-accent text-on-accent text-xs disabled:opacity-50">Add</button>
                            <button onClick={() => drop(s)} className="h-7 px-2 border border-line-strong text-xs text-fg">Dismiss</button>
                        </li>
                    ))}
                    <li className="text-xs text-fg-3">Suggested by the AI from closing notes. Check each one; added lines are saved only when you press Save.</li>
                </ul>
            )}
        </Card>
    );
}
