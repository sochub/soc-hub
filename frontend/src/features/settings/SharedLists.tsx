import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ChevronDown, ChevronRight, Plus, Trash2 } from 'lucide-react';
import { api } from '../../api/client';
import { Badge, Button, EmptyState, ErrorState, Input, Label, useConfirm } from '../../components/ui';
import IgnoredEntries from './IgnoredEntries';
import { apiError, byline, type IgnoredList } from './ignored';

const LISTS = 'ignored-lists';
const orgs = (n: number) => `${n} ${n === 1 ? 'organization' : 'organizations'}`;

function CreateList({ onCreated }: { onCreated: (l: IgnoredList) => void }) {
    const [name, setName] = useState('');
    const [description, setDescription] = useState('');
    const [showAuthor, setShowAuthor] = useState(false);
    const create = useMutation({
        mutationFn: async () => (await api.post('/ignored-lists/', { name, description: description || null, show_author: showAuthor })).data as IgnoredList,
        onSuccess: (l) => { setName(''); setDescription(''); setShowAuthor(false); onCreated(l); },
    });
    return (
        <>
            <form className="mt-4 grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,2fr)_auto] sm:items-end"
                onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
                <div>
                    <Label htmlFor="list-name">New list</Label>
                    <Input id="list-name" inputSize="sm" value={name} maxLength={120} placeholder="Large CDNs" onChange={(e) => { setName(e.target.value); create.reset(); }} />
                </div>
                <div>
                    <Label htmlFor="list-description">Description (optional)</Label>
                    <Input id="list-description" inputSize="sm" value={description} maxLength={500} placeholder="What belongs on it"
                        onChange={(e) => { setDescription(e.target.value); create.reset(); }} />
                </div>
                <Button type="submit" size="sm" disabled={!name.trim() || create.isPending}><Plus size={14} aria-hidden /> {create.isPending ? 'Creating…' : 'Create list'}</Button>
                <label className="flex items-start gap-2 text-xs text-fg-2 sm:col-span-3">
                    <input type="checkbox" className="mt-0.5" checked={showAuthor} onChange={(e) => setShowAuthor(e.target.checked)} />
                    Show my name and the organization I have selected to every organization that sees the list
                </label>
            </form>
            {create.isError && <p role="alert" className="mt-2 text-sm text-severity-critical">{apiError(create.error, 'Could not create the list.')}</p>}
        </>
    );
}

/**
 * Lists kept centrally for every organization. Admins subscribe their organization; super admins (`manage`) also keep
 * the lists here. Hidden from admins while there is none, so a single team never sees it.
 */
export default function SharedLists({ manage }: { manage: boolean }) {
    const qc = useQueryClient();
    const [openId, setOpenId] = useState<number | null>(null);
    const { confirm, dialog } = useConfirm();
    const { data: lists = [], isLoading, isError, refetch } = useQuery({
        queryKey: [LISTS, manage ? 'manage' : 'shared'],
        queryFn: async () => (await api.get(manage ? '/ignored-lists/manage' : '/ignored-lists/')).data as IgnoredList[],
    });
    const refresh = () => qc.invalidateQueries({ queryKey: [LISTS] });
    const act = useMutation({
        mutationFn: async (run: () => Promise<unknown>) => run(),
        onSettled: refresh,  // also after a failure: the list may just have stopped being shared
    });
    const subscribe = (l: IgnoredList) => act.mutate(() => (l.subscribed ? api.delete(`/ignored-lists/${l.id}/subscription`) : api.put(`/ignored-lists/${l.id}/subscription`)));
    const share = async (l: IgnoredList) => {
        if (l.shared && l.subscribers && !await confirm({
            title: 'Stop sharing this list?', confirmLabel: 'Stop sharing',
            body: <>Its entries stop having an effect for {orgs(l.subscribers)}. The subscriptions stay and count again when you share it again.</>,
        })) return;
        act.mutate(() => api.put(`/ignored-lists/${l.id}`, { shared: !l.shared }));
    };
    const remove = async (l: IgnoredList) => {
        if (await confirm({ title: 'Delete this list?', danger: true, confirmLabel: 'Delete list',
            body: <>“{l.name}” and its entries will be deleted{l.subscribers ? <>, also for the {orgs(l.subscribers)} that subscribe{l.subscribers === 1 ? 's' : ''}</> : ''}. This can't be undone.</> })) {
            setOpenId(null);  // its entries must not be asked for again
            act.mutate(() => api.delete(`/ignored-lists/${l.id}`));
        }
    };

    if (isLoading || (!manage && !isError && !lists.length)) return null;
    return (
        <section className="rounded-md border border-line bg-surface p-5">
            <h3 className="text-base font-semibold text-fg">Shared lists</h3>
            <p className="mt-1 max-w-[75ch] text-sm text-fg-2">
                Kept centrally for every organization. While an organization subscribes, a list's entries count as if they were its own, including
                later changes. An active IOC of the organization still counts.
                {manage && ' Only super admins create, change and share lists.'}
            </p>
            {manage && <CreateList onCreated={(l) => { setOpenId(l.id); refresh(); }} />}
            {act.isError && <p role="alert" className="mt-2 text-sm text-severity-critical">{apiError(act.error, 'Could not save the change.')}</p>}
            <div className="mt-4 border-t border-line">
                {isError ? <ErrorState className="mt-4" message="Could not load the shared lists." onRetry={() => refetch()} />
                    : !lists.length ? <EmptyState title="No shared lists yet" body="Create one for addresses that every organization meets, then share it." /> : (
                        <ul className="divide-y divide-line">
                            {lists.map((l) => {
                                const readable = l.shared || manage;
                                const open = openId === l.id && readable;
                                return (
                                    <li key={l.id} className="py-3">
                                        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                                            {readable ? (
                                                <button type="button" onClick={() => setOpenId(open ? null : l.id)} aria-expanded={open}
                                                    className="flex min-w-0 items-center gap-1.5 text-left text-sm font-medium text-fg hover:text-accent">
                                                    {open ? <ChevronDown size={14} className="shrink-0" aria-hidden /> : <ChevronRight size={14} className="shrink-0" aria-hidden />}
                                                    <span className="min-w-0 break-words">{l.name}</span>
                                                </button>
                                            ) : <span className="min-w-0 break-words text-sm font-medium text-fg-3">{l.name}</span>}
                                            {!l.shared && <Badge>{manage ? 'Not shared' : 'No longer shared'}</Badge>}
                                            {l.subscribed && <Badge>Subscribed</Badge>}
                                            {readable && <span className="text-xs text-fg-3 num">
                                                {l.entries} {l.entries === 1 ? 'entry' : 'entries'}{l.expired > 0 && `, ${l.expired} expired`}
                                                {manage && ` · ${orgs(l.subscribers ?? 0)} subscribed`}
                                            </span>}
                                            <span className="ml-auto flex flex-wrap items-center justify-end gap-1">
                                                {(l.shared || l.subscribed) && (
                                                    <Button size="sm" variant={l.subscribed ? 'ghost' : 'secondary'} disabled={act.isPending}
                                                        onClick={() => subscribe(l)} aria-label={`${l.subscribed ? 'Unsubscribe from' : 'Subscribe to'} ${l.name}`}>
                                                        {l.subscribed ? 'Unsubscribe' : 'Subscribe'}
                                                    </Button>
                                                )}
                                                {manage && <>
                                                    <Button size="sm" variant={l.shared ? 'ghost' : 'secondary'} disabled={act.isPending} onClick={() => share(l)}
                                                        aria-label={`${l.shared ? 'Stop sharing' : 'Share'} ${l.name}`}>{l.shared ? 'Stop sharing' : 'Share'}</Button>
                                                    <Button variant="ghost" size="icon" className="hover:text-severity-critical" title="Delete list" disabled={act.isPending}
                                                        aria-label={`Delete list ${l.name}`} onClick={() => remove(l)}><Trash2 size={14} aria-hidden /></Button>
                                                </>}
                                            </span>
                                        </div>
                                        {l.description && <p className="mt-1 max-w-[75ch] break-words text-xs text-fg-2">{l.description}</p>}
                                        {byline(l) && <p className="mt-1 break-words text-xs text-fg-3">{byline(l)}{manage && !l.show_author && ' (hidden from organizations)'}</p>}
                                        {!l.shared && l.subscribed && <p className="mt-1 text-xs text-fg-2">Its entries have no effect while it is not shared.</p>}
                                        {open && (
                                            <div className="mt-2 border-t border-line sm:ml-5">
                                                {manage && byline(l) && (
                                                    <label className="mt-3 flex items-start gap-2 text-xs text-fg-2">
                                                        <input type="checkbox" className="mt-0.5" checked={l.show_author} disabled={act.isPending}
                                                            onChange={() => act.mutate(() => api.put(`/ignored-lists/${l.id}`, { show_author: !l.show_author }))} />
                                                        Show the author and their organization to every organization that sees the list
                                                    </label>
                                                )}
                                                <IgnoredEntries readOnly={!manage} url={`/ignored-lists/${l.id}/entries`} queryKey={[LISTS, l.id, 'entries']} onChanged={refresh} />
                                            </div>
                                        )}
                                    </li>
                                );
                            })}
                        </ul>
                    )}
            </div>
            {dialog}
        </section>
    );
}
