import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { btnPrimary } from '../../components/layout/Modal';

interface Settings {
    never_query: string[]; live_queries_per_hour: number; queries: string; custom_queries: boolean;
    workflows: { id: number; name: string }[];
}
const input = 'mt-1 w-full h-8 px-2 text-sm border border-line-strong bg-panel focus:outline-hidden focus:border-accent';

/** The rules every device evidence workflow obeys. The pulls themselves are workflows (Workflows → Templates). */
export default function DeviceEvidenceSection() {
    const qc = useQueryClient();
    const { data } = useQuery({ queryKey: ['device-evidence-settings'], queryFn: async () => (await api.get('/device-evidence/settings')).data as Settings });
    const [draft, setDraft] = useState<Settings | null>(null);  // null = showing what is saved
    const s = draft ?? data;
    const save = useMutation({
        mutationFn: async (body: Settings) => (await api.put('/device-evidence/settings', {
            never_query: body.never_query.map((x) => x.trim()).filter(Boolean), live_queries_per_hour: body.live_queries_per_hour, queries: body.queries,
        })).data as Settings,
        onSuccess: (d) => { qc.setQueryData(['device-evidence-settings'], d); setDraft(null); },
    });
    const detail = (save.error as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail;
    if (!s) return null;
    return (
        <section className="rounded-md border border-line bg-surface p-5">
            <h2 className="text-base font-semibold text-fg">Device evidence</h2>
            <p className="mt-1 text-sm text-fg-2">
                When a case names a host, workflows can ask your endpoint tools what they know about it, read-only, and store the answer on
                the case. Install them from <Link to="/workflows" className="text-accent hover:underline">Workflows → Templates</Link> (Fleet,
                CrowdStrike, Defender, SentinelOne) and enable them there. The rules below apply to every such workflow.
            </p>
            <p className="mt-2 text-xs text-fg-3">
                {s.workflows.length
                    ? `Enabled: ${s.workflows.map((w) => w.name).join(', ')}.`
                    : 'No device evidence workflow is enabled yet.'}
            </p>
            <div className="mt-4 grid gap-3 sm:grid-cols-2">
                <label className="text-xs text-fg-2">Hosts never to query (one per line; patterns like dc-* work)
                    <textarea rows={4} className={`${input} h-auto py-1.5 font-mono`} value={s.never_query.join('\n')}
                        onChange={(e) => setDraft({ ...s, never_query: e.target.value.split('\n') })} />
                </label>
                <label className="text-xs text-fg-2">Live queries per hour (they run on production devices)
                    <input type="number" min={0} max={600} className={input} value={s.live_queries_per_hour}
                        onChange={(e) => setDraft({ ...s, live_queries_per_hour: Number(e.target.value) })} />
                </label>
            </div>
            <label className="mt-3 block text-xs text-fg-2">
                Queries per operating system{s.custom_queries ? ' (your own set)' : ' (the built-in set)'}: <code>## Name | windows, macos, linux</code> then one SELECT.
                A query never runs on an operating system it is not marked for.
                <textarea rows={10} spellCheck={false} className={`${input} h-auto py-1.5 font-mono`} value={s.queries}
                    onChange={(e) => setDraft({ ...s, queries: e.target.value })} />
            </label>
            <div className="mt-3 flex items-center gap-3">
                <button onClick={() => save.mutate(s)} disabled={!draft || save.isPending} className={btnPrimary}>{save.isPending ? 'Saving…' : 'Save'}</button>
                {save.isSuccess && !draft && <span role="status" className="text-sm text-fg-2">Saved.</span>}
                {save.isError && <span role="alert" className="text-sm text-severity-critical">{typeof detail === 'string' ? detail : 'Could not save.'}</span>}
            </div>
        </section>
    );
}
