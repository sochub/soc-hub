import { Fragment, useId, useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { ChevronRight, ExternalLink } from 'lucide-react';

import { getPage } from '../../api/paging';
import { ErrorState, Pager, SeverityStamp, Skeleton, buttonClass } from '../../components/ui';
import { cn } from '../../lib/utils';
import { formatDateTime } from '../../utils/datetime';
import { payloadPaths } from '../alerts/conditions';
import { alertSourceLink, type SourceLink } from '../alerts/sourceLink';

interface CaseAlert {
    id: number; source: string; title: string; severity: string; payload: unknown; created_at: string;
}

const FEW = 5; // until "Show all", so the feed below stays in view
const PAGE_SIZE = 20; // every row carries its whole payload (up to 256 KB)
const FACTS = 10;
// What an analyst looks for first; other short values follow in payload order.
const KEY_FACT = /(host|device|computer|user|account|email|recipient|sender|src|dest|ip|process|command|cmd|file|sha|md5|hash|domain|url|query|rule|tactic|technique|description)/i;

/** The payload's short values, the telling ones first. */
function facts(payload: unknown, skip?: string): [string, string][] {
    const all = payloadPaths(payload).filter(([, v]) => v !== '' && v !== skip && v.length <= 200)
        .map(([path, v]) => [path.replace(/^payload\./, ''), v] as [string, string]);
    const telling = (k: string) => KEY_FACT.test(k.split('.').pop() ?? k);
    return [...all.filter(([k]) => telling(k)), ...all.filter(([k]) => !telling(k))].slice(0, FACTS);
}

const linkClass = 'text-accent underline underline-offset-2 hover:no-underline rounded-sm focus-visible:outline-2 focus-visible:outline-accent';

/** The raw payload; only the product's own link is clickable, other URLs in it may be the attacker's. */
function RawAlert({ payload, link }: { payload: unknown; link: SourceLink | null }) {
    const text = JSON.stringify(payload, null, 2);
    const parts = link ? text.split(JSON.stringify(link.raw)) : [text];
    return (
        <pre className="mt-2 max-h-80 overflow-auto rounded-sm bg-surface p-3 text-fg-2">
            {parts.map((part, i) => (
                <Fragment key={i}>
                    {i > 0 && link && <>&quot;<a href={link.href} target="_blank" rel="noopener noreferrer" className={linkClass}>{link.raw}</a>&quot;</>}
                    {part}
                </Fragment>
            ))}
        </pre>
    );
}

function AlertRow({ alert, tz }: { alert: CaseAlert; tz?: string | null }) {
    const [open, setOpen] = useState(false);
    const [raw, setRaw] = useState(false);
    const panelId = useId();
    const link = alertSourceLink(alert);
    return (
        <li className="border-t border-line first:border-t-0">
            <div className="flex flex-col gap-2 px-3 py-2 sm:flex-row sm:items-center sm:gap-3">
                <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-controls={panelId}
                    className="group flex w-full min-w-0 items-center gap-2.5 text-left sm:w-auto sm:flex-1 rounded-sm focus-visible:outline-2 focus-visible:outline-accent">
                    <ChevronRight size={14} aria-hidden className={cn('shrink-0 text-fg-3 transition-transform', open && 'rotate-90')} />
                    <SeverityStamp severity={alert.severity} className="shrink-0" />
                    <span className="min-w-0 flex-1">
                        <span className="block truncate text-sm text-fg group-hover:underline" title={alert.title}>{alert.title}</span>
                        <span className="block truncate text-xs text-fg-3">{alert.source} · <span className="num">{formatDateTime(alert.created_at, tz)}</span></span>
                    </span>
                </button>
                {link && (
                    <a href={link.href} target="_blank" rel="noopener noreferrer" title={`Opens ${link.host} in a new tab`}
                        className={cn(buttonClass('secondary', 'sm'), 'ml-6 shrink-0 self-start sm:ml-0 sm:self-auto')}>
                        Open in {link.product} <ExternalLink size={12} aria-hidden />
                    </a>
                )}
            </div>
            {open && (
                <div id={panelId} className="space-y-3 px-3 pb-3 pl-10">
                    <dl className="grid grid-cols-[minmax(0,auto)_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs">
                        {link && (
                            <div className="contents">
                                <dt className="text-fg-3">Alert URL</dt>
                                <dd className="min-w-0 break-all font-mono">
                                    <a href={link.href} target="_blank" rel="noopener noreferrer" className={linkClass}>{link.raw}</a>
                                </dd>
                            </div>
                        )}
                        {facts(alert.payload, link?.raw).map(([k, v]) => (
                            <div key={k} className="contents">
                                <dt className="truncate text-fg-3" title={k}>{k}</dt>
                                <dd className="break-words font-mono text-fg">{v}</dd>
                            </div>
                        ))}
                    </dl>
                    <details className="text-xs" onToggle={(e) => setRaw(e.currentTarget.open)}>
                        <summary className="cursor-pointer text-accent hover:underline">Raw alert</summary>
                        {raw && <RawAlert payload={alert.payload} link={link} />}
                    </details>
                </div>
            )}
        </li>
    );
}

/** The alerts this case is about, each with a way into the product that raised it. */
export default function CaseAlerts({ caseId, tz, canEdit }: { caseId: number; tz?: string | null; canEdit?: boolean }) {
    const [all, setAll] = useState(false);
    const [page, setPage] = useState(0);
    const limit = all ? PAGE_SIZE : FEW;
    const { data, isLoading, isError, refetch } = useQuery({
        queryKey: ['alerts', 'case', caseId, limit, page],
        queryFn: () => getPage<CaseAlert>('/alerts/', { case_id: caseId, skip: page * limit, limit }),
        placeholderData: keepPreviousData,
    });
    if (isLoading) return <Skeleton rows={2} />;
    if (isError) return <ErrorState message="Could not load this case's alerts." onRetry={() => refetch()} />;
    if (!data?.total) {
        return (
            <section aria-label="Alerts in this case">
                <h2 className="mb-1 text-sm font-semibold text-fg">Alerts <span className="num text-xs font-normal text-fg-3">0</span></h2>
                <p className="text-sm text-fg-3">
                    No alerts in this case.{canEdit && <> Promote one from <Link to="/alerts" className="text-accent hover:underline">Alerts</Link> to add it here.</>}
                </p>
            </section>
        );
    }
    return (
        <section aria-label="Alerts in this case">
            <h2 className="mb-2 text-sm font-semibold text-fg">Alerts <span className="num text-xs font-normal text-fg-3">{data.total}</span></h2>
            <ul className="rounded-md border border-line">
                {data.items.map((a) => <AlertRow key={a.id} alert={a} tz={tz} />)}
            </ul>
            {all && <div className="mt-2"><Pager page={page} pageSize={PAGE_SIZE} total={data.total} onPage={setPage} /></div>}
            {data.total > FEW && (
                <button type="button" onClick={() => { setAll(!all); setPage(0); }} className="mt-2 text-xs text-accent hover:underline">
                    {all ? `Show the latest ${FEW}` : `Show all ${data.total.toLocaleString()}`}
                </button>
            )}
        </section>
    );
}
