import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { btnPrimary } from '../../components/layout/Modal';
import { useClosureOptions } from '../cases/closure';

/** The organization's root-cause list, offered when a case is resolved or closed (admins). */
export default function RootCausesSection() {
    const qc = useQueryClient();
    const { data } = useClosureOptions();
    const [text, setText] = useState<string | null>(null);  // null = showing the saved list
    const value = text ?? (data?.root_causes ?? []).join('\n');
    const save = useMutation({
        mutationFn: async () => (await api.put('/cases/closure-options', {
            root_causes: value.split('\n').map((s) => s.trim()).filter(Boolean),
        })).data,
        onSuccess: (d) => { qc.setQueryData(['closure-options'], d); setText(null); },
    });
    const detail = (save.error as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail;
    return (
        <section className="rounded-md border border-line bg-surface p-5">
            <h2 className="text-base font-semibold text-fg">Closure details</h2>
            <p className="mt-1 text-sm text-fg-2">The root causes offered when a case is resolved or closed, one per line. Cases keep the root cause they already have.</p>
            <label htmlFor="root-causes" className="sr-only">Root causes, one per line</label>
            <textarea id="root-causes" rows={8} value={value} onChange={(e) => setText(e.target.value)}
                className="mt-3 w-full max-w-md px-2 py-1.5 text-sm border border-line-strong bg-panel focus:outline-hidden focus:border-accent" />
            <div className="mt-3 flex items-center gap-3">
                <button onClick={() => save.mutate()} disabled={text === null || !value.trim() || save.isPending} className={btnPrimary}>
                    {save.isPending ? 'Saving…' : 'Save'}
                </button>
                {save.isSuccess && text === null && <span role="status" className="text-sm text-fg-2">Saved.</span>}
                {save.isError && <span role="alert" className="text-sm text-severity-critical">
                    {typeof detail === 'string' ? detail : 'Could not save. Use 1 to 30 entries of up to 64 characters.'}
                </span>}
            </div>
        </section>
    );
}
