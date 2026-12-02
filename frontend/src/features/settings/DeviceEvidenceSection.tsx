import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { btnPrimary } from '../../components/layout/Modal';

type ToolKey = 'fleet' | 'crowdstrike' | 'defender' | 'sentinelone';
interface ToolCfg { enabled: boolean; host: string; azure_tenant_id?: string }
interface Settings extends Record<ToolKey, ToolCfg> {
    never_query: string[]; live_queries_per_hour: number; queries: string; custom_queries: boolean;
    tools: { key: ToolKey; name: string; host_help: string; scopes: string; secrets: { name: string; set: boolean }[] }[];
}
const input = 'mt-1 w-full h-8 px-2 text-sm border border-line-strong bg-panel focus:outline-hidden focus:border-accent';

/** Which endpoint tools the organization lets the product ask about a case's devices, read-only. */
export default function DeviceEvidenceSection() {
    const qc = useQueryClient();
    const { data } = useQuery({ queryKey: ['device-evidence-settings'], queryFn: async () => (await api.get('/device-evidence/settings')).data as Settings });
    const [draft, setDraft] = useState<Settings | null>(null);  // null = showing what is saved
    const s = draft ?? data;
    const save = useMutation({
        mutationFn: async (body: Settings) => (await api.put('/device-evidence/settings', {
            fleet: body.fleet, crowdstrike: body.crowdstrike, defender: body.defender, sentinelone: body.sentinelone,
            never_query: body.never_query, live_queries_per_hour: body.live_queries_per_hour, queries: body.queries,
        })).data as Settings,
        onSuccess: (d) => { qc.setQueryData(['device-evidence-settings'], d); setDraft(null); },
    });
    const detail = (save.error as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail;
    if (!s) return null;
    const tool = (key: ToolKey, patch: Partial<ToolCfg>) => setDraft({ ...s, [key]: { ...s[key], ...patch } });
    return (
        <section className="rounded-md border border-line bg-surface p-5">
            <h2 className="text-base font-semibold text-fg">Device evidence</h2>
            <p className="mt-1 text-sm text-fg-2">
                When a case names a host, the product can ask your endpoint tools what they know about it: read-only, limited to a time window
                around the case, stored on the case and written to the audit log. Each tool reads its credential from Integrations → Secrets.
            </p>
            <div className="mt-4 space-y-4">
                {s.tools.map((t) => (
                    <fieldset key={t.key} className="border-t border-line pt-3">
                        <legend className="sr-only">{t.name}</legend>
                        <label className="flex items-center gap-2 text-sm font-medium text-fg">
                            <input type="checkbox" checked={s[t.key].enabled} onChange={(e) => tool(t.key, { enabled: e.target.checked })} />
                            {t.name}
                        </label>
                        <p className="mt-1 text-xs text-fg-3">{t.scopes}</p>
                        <p className="mt-1 text-xs text-fg-3">
                            Secrets: {t.secrets.map((x) => `${x.name} (${x.set ? 'set' : 'not set'})`).join(', ')}
                        </p>
                        <div className="mt-2 grid gap-3 sm:grid-cols-2">
                            <label className="text-xs text-fg-2">Host
                                <input className={input} value={s[t.key].host} placeholder={t.host_help} onChange={(e) => tool(t.key, { host: e.target.value })} />
                            </label>
                            {t.key === 'defender' && (
                                <label className="text-xs text-fg-2">Entra tenant ID
                                    <input className={input} value={s.defender.azure_tenant_id ?? ''} placeholder="00000000-0000-0000-0000-000000000000"
                                        onChange={(e) => tool('defender', { azure_tenant_id: e.target.value })} />
                                </label>
                            )}
                        </div>
                    </fieldset>
                ))}
                <div className="border-t border-line pt-3 grid gap-3 sm:grid-cols-2">
                    <label className="text-xs text-fg-2">Hosts never to query (one per line; patterns like dc-* work)
                        <textarea rows={4} className={`${input} h-auto py-1.5 font-mono`} value={s.never_query.join('\n')}
                            onChange={(e) => setDraft({ ...s, never_query: e.target.value.split('\n') })} />
                    </label>
                    <label className="text-xs text-fg-2">Live queries per hour (they run on production devices)
                        <input type="number" min={0} max={600} className={input} value={s.live_queries_per_hour}
                            onChange={(e) => setDraft({ ...s, live_queries_per_hour: Number(e.target.value) })} />
                    </label>
                </div>
                <label className="block text-xs text-fg-2">
                    Fleet queries per operating system{s.custom_queries ? ' (your own set)' : ' (the built-in set)'}: <code>## Name | windows, macos, linux</code> then one SELECT.
                    A query never runs on an operating system it is not marked for.
                    <textarea rows={10} spellCheck={false} className={`${input} h-auto py-1.5 font-mono`} value={s.queries}
                        onChange={(e) => setDraft({ ...s, queries: e.target.value })} />
                </label>
            </div>
            <div className="mt-3 flex items-center gap-3">
                <button onClick={() => save.mutate(s)} disabled={!draft || save.isPending} className={btnPrimary}>{save.isPending ? 'Saving…' : 'Save'}</button>
                {save.isSuccess && !draft && <span role="status" className="text-sm text-fg-2">Saved.</span>}
                {save.isError && <span role="alert" className="text-sm text-severity-critical">{typeof detail === 'string' ? detail : 'Could not save.'}</span>}
            </div>
        </section>
    );
}
