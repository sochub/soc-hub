import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { btnPrimary, btnSecondary } from '../../components/layout/Modal';

interface Checklists { types: { key: string; name: string; questions: string[] }[]; text: string; custom: boolean }

/** The organization's investigation checklists: the questions AI triage answers first, and analysts can add to a case. */
export default function ChecklistsSection() {
    const qc = useQueryClient();
    const { data } = useQuery({ queryKey: ['checklists'], queryFn: async () => (await api.get('/cases/checklists')).data as Checklists });
    const [text, setText] = useState<string | null>(null);  // null = showing what is saved
    const value = text ?? data?.text ?? '';
    const save = useMutation({
        mutationFn: async (body: string) => (await api.put('/cases/checklists', { text: body })).data as Checklists,
        onSuccess: (d) => { qc.setQueryData(['checklists'], d); setText(null); },
    });
    const detail = (save.error as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail;
    return (
        <section className="rounded-md border border-line bg-surface p-5">
            <h2 className="text-base font-semibold text-fg">Investigation checklists</h2>
            <p className="mt-1 text-sm text-fg-2">
                The questions to answer per incident type. AI triage answers each from the case or marks it unknown, and analysts can add a
                checklist to a case as tasks. Start a list with <code>## Name</code>, then <code>keywords: a, b</code> (what marks a case as this
                type) and one <code>- question</code> per line.
            </p>
            <label htmlFor="checklists-text" className="sr-only">Investigation checklists</label>
            <textarea id="checklists-text" rows={14} value={value} onChange={(e) => setText(e.target.value)} spellCheck={false}
                className="mt-3 w-full px-2 py-1.5 text-sm font-mono border border-line-strong bg-panel focus:outline-hidden focus:border-accent" />
            <div className="mt-3 flex flex-wrap items-center gap-3">
                <button onClick={() => save.mutate(value)} disabled={text === null || save.isPending} className={btnPrimary}>
                    {save.isPending ? 'Saving…' : 'Save'}
                </button>
                {data?.custom && (
                    <button onClick={() => save.mutate('')} disabled={save.isPending} className={btnSecondary}>Restore the built-in lists</button>
                )}
                <span className="text-xs text-fg-3">{data?.custom ? 'Using your own lists.' : 'Using the built-in lists.'}</span>
                {save.isSuccess && text === null && <span role="status" className="text-sm text-fg-2">Saved.</span>}
                {save.isError && <span role="alert" className="text-sm text-severity-critical">
                    {typeof detail === 'string' ? detail : 'Could not save the checklists.'}
                </span>}
            </div>
        </section>
    );
}
