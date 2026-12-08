import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { btnPrimary } from '../../components/layout/Modal';

interface System {
    key: string; label: string; help: string; enabled: boolean;
    fields: { key: string; label: string; kind: string; help: string; value: string | number }[];
    secrets: { key: string; label: string; stored: boolean }[];
    tools: { name: string; description: string; asks_first: boolean }[];
}
/** What is being edited: per system, the fields (and secrets, only when typed) that will be sent. */
type Draft = Record<string, Record<string, string | number | boolean>>;
const input = 'mt-1 w-full h-8 px-2 text-sm border border-line-strong bg-panel focus:outline-hidden focus:border-accent';

/** The outside systems the copilot can query. Connecting one makes its tools available in every case chat. */
export default function CopilotToolsSection() {
    const qc = useQueryClient();
    const { data } = useQuery({ queryKey: ['copilot-tools'], queryFn: async () => (await api.get('/copilot/tools')).data as System[] });
    const [draft, setDraft] = useState<Draft>({});
    const save = useMutation({
        // Every system is sent whole (fields as shown, edits over them); a secret that was not typed is left out and kept.
        mutationFn: async () => (await api.put('/copilot/tools', Object.fromEntries((data ?? []).map((s) => [s.key, {
            enabled: s.enabled, ...Object.fromEntries(s.fields.map((f) => [f.key, f.value])), ...draft[s.key],
        }])))).data as System[],
        onSuccess: (d) => { qc.setQueryData(['copilot-tools'], d); setDraft({}); },
    });
    const detail = (save.error as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail;
    if (!data) return null;
    const set = (system: string, key: string, value: string | number | boolean) =>
        setDraft((d) => ({ ...d, [system]: { ...d[system], [key]: value } }));
    const dirty = Object.keys(draft).length > 0;
    return (
        <section className="rounded-md border border-line bg-surface p-5">
            <h2 className="text-base font-semibold text-fg">Copilot tools</h2>
            <p className="mt-1 text-sm text-fg-2">
                Connect a system and the copilot can use its tools in a case chat: “what are the last 10 days of sign-ins for this user?”.
                A tool with plain inputs (a user, a number of days) runs by itself. A tool that takes a query the copilot wrote shows the
                query on a card first, and runs when an analyst confirms it. Use read-only credentials.
            </p>
            <div className="mt-4 space-y-4">
                {data.map((s) => {
                    const d = draft[s.key] ?? {};
                    const on = (d.enabled ?? s.enabled) as boolean;
                    return (
                        <fieldset key={s.key} className="rounded-md border border-line p-4">
                            <legend className="px-1 text-sm font-medium text-fg">{s.label}</legend>
                            <label className="flex items-center gap-2 text-sm text-fg">
                                <input type="checkbox" checked={on} onChange={(e) => set(s.key, 'enabled', e.target.checked)} />
                                Connected
                            </label>
                            <p className="mt-1 text-xs text-fg-3">{s.help}</p>
                            <div className="mt-3 grid gap-3 sm:grid-cols-2">
                                {s.fields.map((f) => (
                                    <label key={f.key} className={`text-xs text-fg-2 ${f.kind === 'text' || f.kind === 'pem' ? 'sm:col-span-2' : ''}`}>{f.label}
                                        {f.kind === 'pem' ? (
                                            <textarea rows={3} spellCheck={false} className={`${input} h-auto py-1.5 font-mono`} placeholder="-----BEGIN CERTIFICATE-----"
                                                value={String(d[f.key] ?? f.value ?? '')} onChange={(e) => set(s.key, f.key, e.target.value)} />
                                        ) : <input className={input} type={f.kind === 'port' ? 'number' : 'text'} spellCheck={false}
                                            value={String(d[f.key] ?? f.value ?? '')} onChange={(e) => set(s.key, f.key, e.target.value)} />}
                                        {f.help && <span className="mt-0.5 block text-fg-3">{f.help}</span>}
                                    </label>
                                ))}
                                {s.secrets.map((x) => (
                                    <label key={x.key} className="text-xs text-fg-2">{x.label}
                                        <input className={input} type="password" autoComplete="new-password"
                                            placeholder={x.stored ? 'Stored. Type to replace it' : ''}
                                            value={String(d[x.key] ?? '')} onChange={(e) => set(s.key, x.key, e.target.value)} />
                                    </label>
                                ))}
                            </div>
                            <ul className="mt-3 space-y-0.5 text-xs text-fg-2">
                                {s.tools.map((t) => (
                                    <li key={t.name}><span className="font-medium text-fg">{t.name}</span>: {t.description}{' '}
                                        <span className="text-fg-3">{t.asks_first ? '(asks before running)' : '(runs by itself)'}</span></li>
                                ))}
                            </ul>
                        </fieldset>
                    );
                })}
            </div>
            <div className="mt-3 flex items-center gap-3">
                <button onClick={() => save.mutate()} disabled={!dirty || save.isPending} className={btnPrimary}>{save.isPending ? 'Saving…' : 'Save'}</button>
                {save.isSuccess && !dirty && <span role="status" className="text-sm text-fg-2">Saved.</span>}
                {save.isError && <span role="alert" className="text-sm text-severity-critical">{typeof detail === 'string' ? detail : 'Could not save.'}</span>}
            </div>
        </section>
    );
}
