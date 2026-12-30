import { useId, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus, RotateCw, Trash2 } from 'lucide-react';
import { api } from '../../api/client';
import { cn } from '../../lib/utils';
import { Badge, Button, EmptyState, ErrorState, Input, Label, Select, Skeleton, useConfirm } from '../../components/ui';
import { apiError } from './ignored';

type Entry = { id: number; pattern: string; note: string; expires_at: string | null };
const RENEW_DAYS = 90;
const EXPIRY: [string, number | null][] = [['30 days', 30], ['90 days', RENEW_DAYS], ['1 year', 365], ['Never', null]];
const SHOW = 20;

const expired = (e: Entry) => !!e.expires_at && new Date(e.expires_at) < new Date();
/** Renewing sets RENEW_DAYS from today, so it is offered only where that is later (a year-long entry must not shrink). */
const renewable = (e: Entry) => !!e.expires_at && Date.parse(e.expires_at) < Date.now() + (RENEW_DAYS - 1) * 86_400_000;

interface Props {
    /** The collection: GET lists, POST adds, PUT and DELETE work on url/id. */
    url: string;
    queryKey: readonly unknown[];
    readOnly?: boolean;
    /** After an entry was added, renewed or deleted. */
    onChanged?: () => void;
}

/** The entries of one list of ignored indicators, with the form to add one: an organization's own, or a central list. */
export default function IgnoredEntries({ url, queryKey, readOnly = false, onChanged }: Props) {
    const id = useId();
    const qc = useQueryClient();
    const [pattern, setPattern] = useState('');
    const [note, setNote] = useState('');
    const [days, setDays] = useState<number | null>(RENEW_DAYS);
    const [all, setAll] = useState(false);
    const { confirm, dialog } = useConfirm();
    const { data: entries = [], isLoading, isError, refetch } = useQuery({ queryKey, queryFn: async () => (await api.get(url)).data as Entry[] });
    const refresh = () => { qc.invalidateQueries({ queryKey }); onChanged?.(); };
    const add = useMutation({
        mutationFn: async () => api.post(url, { pattern, note, days }),
        onSuccess: () => { setPattern(''); setNote(''); refresh(); },
    });
    const change = useMutation({ mutationFn: async (run: () => Promise<unknown>) => run(), onMutate: () => add.reset(), onSuccess: refresh });
    const renew = (entry: number) => change.mutate(() => api.put(`${url}/${entry}`, { days: RENEW_DAYS }));
    const remove = (entry: number) => change.mutate(() => api.delete(`${url}/${entry}`));
    const shown = all ? entries : entries.slice(0, SHOW);
    return (
        <>
            {!readOnly && <>
                <form className="mt-4 grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_8rem_auto] sm:items-end"
                    onSubmit={(e) => { e.preventDefault(); change.reset(); add.mutate(); }}>
                    <div>
                        <Label htmlFor={`${id}-pattern`}>Address, range or domain</Label>
                        <Input id={`${id}-pattern`} inputSize="sm" className="font-mono" value={pattern} maxLength={255} placeholder="203.0.113.0/24 or *.cdn.example"
                            aria-describedby={`${id}-help`} onChange={(e) => { setPattern(e.target.value); add.reset(); }} />
                    </div>
                    <div>
                        <Label htmlFor={`${id}-note`}>Why</Label>
                        <Input id={`${id}-note`} inputSize="sm" value={note} maxLength={200} placeholder="Shared CDN addresses"
                            onChange={(e) => { setNote(e.target.value); add.reset(); }} />
                    </div>
                    <div>
                        <Label htmlFor={`${id}-days`}>Expires</Label>
                        <Select id={`${id}-days`} inputSize="sm" value={days ?? ''} onChange={(e) => setDays(e.target.value ? Number(e.target.value) : null)}>
                            {EXPIRY.map(([label, d]) => <option key={label} value={d ?? ''}>{label}</option>)}
                        </Select>
                    </div>
                    <Button type="submit" size="sm" disabled={!pattern.trim() || !note.trim() || add.isPending}>
                        <Plus size={14} aria-hidden /> {add.isPending ? 'Adding…' : 'Add'}
                    </Button>
                </form>
                <p id={`${id}-help`} className="mt-2 text-xs text-fg-3">
                    <code>*.cdn.example</code> covers every subdomain, but not <code>cdn.example</code> itself. An expired entry has no effect until you renew it.
                </p>
                {(add.isError || change.isError) && (
                    <p role="alert" className="mt-2 text-sm text-severity-critical">
                        {apiError(add.error ?? change.error, 'Could not save the change.')}
                    </p>
                )}
            </>}
            <div className={readOnly ? undefined : 'mt-4 border-t border-line'}>
                {isError ? <ErrorState message="Could not load the ignored indicators." onRetry={() => refetch()} /> : isLoading ? <Skeleton rows={3} />
                    : !entries.length ? <EmptyState title="No ignored indicators" body={readOnly ? undefined : 'Add one when a shared address keeps raising alerts that have nothing to do with each other.'} /> : (
                        <ul className="divide-y divide-line">
                            {shown.map((e) => (
                                <li key={e.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                                    <span className={cn('min-w-0 break-all font-mono text-sm', expired(e) ? 'text-fg-3' : 'text-fg')}>{e.pattern}</span>
                                    {expired(e) && <Badge>Expired</Badge>}
                                    <span className="min-w-0 break-words text-xs text-fg-2">{e.note}</span>
                                    <span className="ml-auto flex items-center gap-1">
                                        <span className="mr-1 text-xs text-fg-3 num">{e.expires_at ? `${expired(e) ? 'expired' : 'expires'} ${new Date(e.expires_at).toLocaleDateString()}` : 'never expires'}</span>
                                        {!readOnly && renewable(e) && (
                                            <Button variant="ghost" size="sm" disabled={change.isPending} onClick={() => renew(e.id)}
                                                title={`Renew for ${RENEW_DAYS} days from today`} aria-label={`Renew ${e.pattern} for ${RENEW_DAYS} days`}>
                                                <RotateCw size={14} aria-hidden /> Renew
                                            </Button>
                                        )}
                                        {!readOnly && <Button variant="ghost" size="icon" className="hover:text-severity-critical" title="Delete" aria-label={`Delete ${e.pattern}`}
                                            onClick={async () => {
                                                if (await confirm({ title: 'Delete this entry?', danger: true, confirmLabel: 'Delete entry',
                                                    body: <>Pre-triage will count matches on “<span className="font-mono break-all">{e.pattern}</span>” again.</> })) remove(e.id);
                                            }}>
                                            <Trash2 size={14} aria-hidden />
                                        </Button>}
                                    </span>
                                </li>
                            ))}
                        </ul>
                    )}
                {entries.length > SHOW && (
                    <button type="button" onClick={() => setAll(!all)} className="mt-2 text-xs text-accent hover:underline num">
                        {all ? 'Show fewer' : `Show all ${entries.length}`}
                    </button>
                )}
            </div>
            {dialog}
        </>
    );
}
