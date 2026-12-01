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
            </div>
        </Card>
    );
}
