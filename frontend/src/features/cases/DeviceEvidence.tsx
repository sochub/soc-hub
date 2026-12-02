import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2, MonitorSmartphone } from 'lucide-react';
import { api } from '../../api/client';

interface Section { title: string; rows: Record<string, unknown>[]; truncated?: boolean; note?: string }
interface Evidence {
    id: number; asset_id: number; asset: string | null; tool: string; run_id: number | null;
    status: 'ok' | 'offline' | 'ambiguous' | 'not_found' | 'error' | 'skipped';
    device: Record<string, unknown> | null; sections: Section[]; queries: string[]; detail: string | null; created_at: string;
}
const STATUS: Record<Evidence['status'], string> = {
    ok: 'evidence pulled', offline: 'device offline', ambiguous: 'more than one device matches',
    not_found: 'not found in this tool', error: 'could not be read', skipped: 'not queried',
};

function useDeviceEvidence(caseId: number) {
    return useQuery({
        queryKey: ['device-evidence', caseId],
        queryFn: async () => (await api.get(`/device-evidence/cases/${caseId}`)).data as { workflows: string[]; running: number; evidence: Evidence[] },
        // the pulls are workflow runs: keep looking while any is still going
        refetchInterval: (q) => ((q.state.data?.running ?? 0) > 0 ? 3000 : false),
    });
}

/** What the organization's endpoint tools say about one asset: the latest pull per tool, and a button to pull again. */
export default function DeviceEvidence({ caseId, assetId, canPull }: { caseId: number; assetId: number; canPull: boolean }) {
    const qc = useQueryClient();
    const { data } = useDeviceEvidence(caseId);
    const pull = useMutation({
        mutationFn: async () => api.post(`/device-evidence/cases/${caseId}/assets/${assetId}/pull`),
        onSettled: () => {
            qc.invalidateQueries({ queryKey: ['device-evidence', caseId] });
            qc.invalidateQueries({ queryKey: ['audit-logs', 'case', String(caseId)] });
        },
    });
    const mine = (data?.evidence ?? []).filter((e) => e.asset_id === assetId);
    if (!data?.workflows.length && mine.length === 0) return null;  // no workflow enabled and nothing stored: say nothing
    const busy = pull.isPending || (data?.running ?? 0) > 0;
    const detail = (pull.error as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail;
    return (
        <div className="mt-2 border-t border-line pt-2 text-xs">
            <div className="flex items-center gap-2 text-fg-3">
                <MonitorSmartphone size={13} aria-hidden />
                <span>Device evidence{mine.length === 0 ? ': none pulled yet' : ''}</span>
                {canPull && data && data.workflows.length > 0 && (
                    <button type="button" onClick={() => pull.mutate()} disabled={busy}
                        className="ml-auto inline-flex items-center gap-1 text-accent hover:underline disabled:opacity-50 rounded-sm"
                        title={`Read-only. Starts: ${data.workflows.join(', ')}`}>
                        {busy && <Loader2 size={12} className="animate-spin" aria-hidden />}
                        {busy ? 'Workflows running…' : mine.length ? 'Pull again' : 'Pull device evidence'}
                    </button>
                )}
            </div>
            {pull.isError && <p role="alert" className="mt-1 text-severity-critical">{typeof detail === 'string' ? detail : 'Could not pull device evidence.'}</p>}
            {mine.map((e) => {
                const d = e.device ?? {};
                const facts = [d.os && `${d.os} ${d.os_version ?? ''}`.trim(), d.last_seen && `last seen ${d.last_seen}`,
                    d.user && `user ${d.user}`, d.healthy === false && 'agent not healthy'].filter(Boolean).join(' · ');
                return (
                    <details key={e.id} className="mt-1.5">
                        <summary className="cursor-pointer text-fg-2">
                            <span className="font-medium text-fg">{e.tool}</span>: {STATUS[e.status]}
                            {facts && <span className="text-fg-3"> · {facts}</span>}
                        </summary>
                        <div className="mt-1 pl-3 space-y-2">
                            {e.detail && <p className="text-fg-2">{e.detail}</p>}
                            <p className="text-fg-3">Pulled {new Date(e.created_at).toLocaleString()}{e.queries.length ? ` · asked: ${e.queries.join(', ')}` : ''}</p>
                            {e.sections.map((s) => (
                                <div key={s.title}>
                                    <p className="font-medium text-fg-2">{s.title} ({s.rows.length}{s.truncated ? '+, more in the tool' : ''})</p>
                                    {s.note && <p className="text-fg-3">{s.note}</p>}
                                    <ul className="mt-0.5 space-y-0.5 font-mono text-[11px] text-fg-2 max-h-48 overflow-auto">
                                        {s.rows.map((r, i) => (
                                            <li key={i} className="break-all">
                                                {Object.entries(r).filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && v.length === 0))
                                                    .map(([k, v]) => `${k}=${String(v)}`).join('  ')}
                                            </li>
                                        ))}
                                    </ul>
                                </div>
                            ))}
                        </div>
                    </details>
                );
            })}
        </div>
    );
}
