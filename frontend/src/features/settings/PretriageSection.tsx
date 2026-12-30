import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { btnPrimary } from '../../components/layout/Modal';

interface Settings {
    mode: 'off' | 'score' | 'act'; promote_at: number | null; dismiss_at: number | null;
    stats: { scored: number; promoted: number; dismissed: number; would_promote: number; would_dismiss: number; reopened: number; promoted_false_positive: number };
    guardrails: { min_dismissed: number; min_dismiss_days: number; history_days: number; model_alone_cap: number };
}
const input = 'block h-8 w-full px-2 text-sm border border-line-strong bg-panel focus:outline-hidden focus:border-accent';
const MODES: [Settings['mode'], string, string][] = [
    ['off', 'Off', 'Alerts wait for a person, as they arrive.'],
    ['score', 'Score only', 'Every alert gets a priority, a verdict and the reasons. Nothing is promoted or dismissed; each alert says what would have happened.'],
    ['act', 'Score and act', 'As above, and alerts at or above the confidences below are promoted or dismissed without waiting for a person.'],
];

/** Alert pre-triage: rate incoming alerts before a person looks, and let the clear ones be handled without one (admins). */
export default function PretriageSection() {
    const qc = useQueryClient();
    const { data } = useQuery({ queryKey: ['alert-pretriage-settings'], queryFn: async () => (await api.get('/alert-pretriage/settings')).data as Settings });
    const [draft, setDraft] = useState<Settings | null>(null);  // null = showing what is saved
    const s = draft ?? data;
    const save = useMutation({
        mutationFn: async (b: Settings) => (await api.put('/alert-pretriage/settings', { mode: b.mode, promote_at: b.promote_at, dismiss_at: b.dismiss_at })).data as Settings,
        onSuccess: (d) => { qc.setQueryData(['alert-pretriage-settings'], d); setDraft(null); },
    });
    const detail = (save.error as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail;
    if (!s) return null;
    const g = s.guardrails, st = s.stats;
    const level = (key: 'promote_at' | 'dismiss_at', min: number, label: string, help: React.ReactNode) => (
        <div className="grid grid-cols-[5rem_minmax(0,1fr)] gap-x-4 items-start">
            <input id={`pretriage-${key}`} type="number" min={min} max={100} placeholder="never" aria-describedby={`pretriage-${key}-help`}
                className={`${input} num row-span-2`} value={s[key] ?? ''}
                onChange={(e) => setDraft({ ...s, [key]: e.target.value === '' ? null : Number(e.target.value) })} />
            <label htmlFor={`pretriage-${key}`} className="text-sm font-medium text-fg">{label}</label>
            <p id={`pretriage-${key}-help`} className="mt-0.5 text-xs text-fg-2">{help}</p>
        </div>
    );
    return (
        <section className="rounded-md border border-line bg-surface p-5">
            <h2 className="text-base font-semibold text-fg">Alert pre-triage</h2>
            <p className="mt-1 max-w-[75ch] text-sm text-fg-2">
                Rates every incoming alert before a person looks at it, first from your own alert history and with the AI model only when
                that does not settle it. The <Link to="/alerts" className="text-accent hover:underline">Alerts</Link> list can then be
                sorted by priority. Addresses it should not count, such as a CDN, go under{' '}
                <Link to="/settings/ignored-indicators" className="text-accent hover:underline">Ignored indicators</Link>.
            </p>
            <div className="mt-5 grid gap-x-12 gap-y-6 lg:grid-cols-2">
                <fieldset>
                    <legend className="label-caps mb-2">Mode</legend>
                    <div className="space-y-3">
                        {MODES.map(([value, label, help]) => (
                            <label key={value} className="flex items-start gap-2.5 text-sm text-fg">
                                <input type="radio" name="pretriage-mode" className="mt-1" checked={s.mode === value} onChange={() => setDraft({ ...s, mode: value })} />
                                <span><span className="font-medium">{label}</span><span className="block text-xs text-fg-2">{help}</span></span>
                            </label>
                        ))}
                    </div>
                </fieldset>
                {s.mode !== 'off' && (
                    <fieldset>
                        <legend className="label-caps mb-2">Confidence thresholds</legend>
                        <div className="space-y-4">
                            {level('promote_at', 50, 'Promote to a case', <>
                                {50} to 100; empty means never. Alerts of one kind share one case for 24 hours, or join the open case they match.
                            </>)}
                            {level('dismiss_at', 80, 'Dismiss', <>
                                {80} to 100; empty means never. Only when people already dismissed at least {g.min_dismissed} alerts like it on{' '}
                                {g.min_dismiss_days} different days in {g.history_days} days and promoted none, and never a high or critical alert, an
                                IOC hit or an open-case match. These limits are fixed.
                            </>)}
                        </div>
                        <p className="mt-4 text-xs text-fg-3">
                            {s.mode === 'score'
                                ? 'In Score only, these decide what each alert says would have happened.'
                                : `The model alone never reaches more than ${g.model_alone_cap}: higher confidence needs your IOC list, an open case or what people decided before.`}
                            {' '}A dismissed alert can be reopened from the Alerts list.
                        </p>
                    </fieldset>
                )}
            </div>
            {s.mode !== 'off' && (
                <p className="mt-5 border-t border-line pt-3 text-xs text-fg-2 num">
                    Last {g.history_days} days: {st.scored.toLocaleString()} scored · {st.promoted} promoted ({st.promoted_false_positive} closed as false positive)
                    {' · '}{st.dismissed} dismissed ({st.reopened} reopened by a person)
                    {(st.would_promote > 0 || st.would_dismiss > 0) && ` · would have promoted ${st.would_promote}, dismissed ${st.would_dismiss}`}
                </p>
            )}
            <div className="mt-3 flex items-center gap-3">
                <button onClick={() => save.mutate(s)} disabled={!draft || save.isPending} className={btnPrimary}>{save.isPending ? 'Saving…' : 'Save'}</button>
                {save.isSuccess && !draft && <span role="status" className="text-sm text-fg-2">Saved.</span>}
                {save.isError && <span role="alert" className="text-sm text-severity-critical">{typeof detail === 'string' ? detail : 'Could not save. Promote takes 50 to 100, dismiss 80 to 100.'}</span>}
            </div>
        </section>
    );
}
