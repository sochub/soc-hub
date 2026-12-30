import { useState } from 'react';
import { useQuery, keepPreviousData } from '@tanstack/react-query';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useRememberedFilters } from '../../lib/rememberFilters';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { ArrowDownRight, ArrowUpRight, ChevronRight } from 'lucide-react';
import { api } from '../../api/client';
import { cn } from '../../lib/utils';
import { Card, CardHeader, CardTitle, CardContent, ErrorState, Select, SeverityStamp, Skeleton, SEVERITY_ORDER, TONE_VAR, severityTone } from '../../components/ui';
import TimeRangePicker from './TimeRangePicker';
import { RANGE_RE, rangeStart } from './timeRange';

const DASHBOARD_FILTER_KEYS = ['range', 'from', 'to', 'source', 'severity', 'refresh'] as const;

interface Row { count: number; high: number; pending: number }
interface DashboardData {
    from: string; to: string; bucket: 'hour' | 'day';
    counters: {
        total: number; previous_total: number; pending: number; pending_high: number; promoted: number; suppressed: number;
        dismissed_by_people: number; dismissed_by_pretriage: number; promoted_by_pretriage: number;
    };
    series: { t: string; total: number; high: number }[];
    top_detections: (Row & { kind: string; title: string; source: string })[];
    top_devices: (Row & { device: string })[];
    top_devices_high: (Row & { device: string })[];
    by_source: { source: string; count: number }[];
    by_severity: Record<string, number>;
    suppression_rules: { rule_id: number; name: string; count: number }[];
    pending_age: {
        total: number; under_1h: number; '1h_to_4h': number; '4h_to_24h': number; over_24h: number;
        oldest: { id: number; title: string; severity: string; source: string; created_at: string }[];
    };
    not_grouped_yet: number;
}

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const isoOf = (local: string) => { const t = Date.parse(local); return Number.isNaN(t) ? undefined : new Date(t).toISOString(); };
// Charts read the theme tokens, so they follow light/dark like the rest of the page.
const TOOLTIP_STYLE = {
    contentStyle: { background: 'var(--color-panel)', border: '1px solid var(--color-line-strong)', borderRadius: '6px', color: 'var(--color-fg)', fontSize: '12px' },
    labelStyle: { color: 'var(--color-fg-3)', fontSize: '12px' },
    itemStyle: { color: 'var(--color-fg)' },
};
const AXIS = { stroke: 'var(--color-line-strong)', tick: { fill: 'var(--color-fg-3)', fontSize: 12 } };

function Panel({ title, className, children, action }: { title: string; className?: string; children: React.ReactNode; action?: React.ReactNode }) {
    return (
        <Card className={cn('flex flex-col', className)}>
            <CardHeader className="shrink-0"><CardTitle>{title}</CardTitle>{action}</CardHeader>
            <CardContent className="flex-1 min-h-0">{children}</CardContent>
        </Card>
    );
}

function Tile({ label, value, sub, tone, to }: { label: string; value: React.ReactNode; sub?: React.ReactNode; tone?: string; to: string }) {
    return (
        <Link to={to} className="group block bg-panel px-4 py-3 transition-colors hover:bg-raised">
            <div className="flex items-center justify-between gap-2">
                <p className="text-xs font-medium text-fg-3">{label}</p>
                <ChevronRight size={14} aria-hidden className="text-fg-3 group-hover:text-accent transition-colors" />
            </div>
            <p className="num text-2xl font-semibold mt-1.5 leading-none text-fg" style={tone ? { color: tone } : undefined}>{value}</p>
            <div className="mt-2 text-xs text-fg-3 min-h-4">{sub}</div>
        </Link>
    );
}

/** A ranked list where each row is a link into the filtered Alerts list, with its share of the largest row as a bar. */
function Ranked({ rows, empty }: { rows: { key: string; label: React.ReactNode; hint?: string; count: number; high?: number; to: string }[]; empty: string }) {
    const max = Math.max(1, ...rows.map((r) => r.count));
    if (!rows.length) return <p className="text-sm text-fg-3 py-2">{empty}</p>;
    return (
        <ol className="space-y-1">
            {rows.map((r) => (
                <li key={r.key}>
                    <Link to={r.to} title={r.hint} className="relative block rounded-sm px-2 py-1.5 text-sm hover:bg-raised">
                        <span aria-hidden className="absolute inset-y-1 left-0 rounded-sm bg-accent/15" style={{ width: `${(r.count / max) * 100}%` }} />
                        <span className="relative flex items-center gap-3">
                            <span className="min-w-0 flex-1 truncate text-fg">{r.label}</span>
                            {!!r.high && <span className="num text-xs text-severity-high whitespace-nowrap">{r.high.toLocaleString()} high</span>}
                            <span className="num text-fg w-12 text-right">{r.count.toLocaleString()}</span>
                        </span>
                    </Link>
                </li>
            ))}
        </ol>
    );
}

/** Alerts received in a period: how many, what kind, from which devices, and what is still waiting. */
export default function AlertsDashboard() {
    const navigate = useNavigate();
    const [sp, setSp] = useSearchParams();
    useRememberedFilters('alerts-dashboard', DASHBOARD_FILTER_KEYS);
    const from = sp.get('from') ?? '', to = sp.get('to') ?? '';
    const range = RANGE_RE.test(sp.get('range') ?? '') ? sp.get('range')! : (from || to ? '' : '24h');
    const source = sp.get('source') ?? 'all', severity = sp.get('severity') ?? 'all';
    const refresh = [30, 60, 300].includes(Number(sp.get('refresh'))) ? Number(sp.get('refresh')) : 0;
    const [highDevices, setHighDevices] = useState(false);
    const set = (next: Record<string, string | number | null>) => setSp((prev) => {
        const p = new URLSearchParams(prev);
        for (const [k, v] of Object.entries(next)) { if (v === null || v === '' || v === 'all') p.delete(k); else p.set(k, String(v)); }
        return p;
    }, { replace: true });

    const scope = { ...(source !== 'all' && { source }), ...(severity !== 'all' && { severity }) };
    const { data, isLoading, isError, refetch, dataUpdatedAt, isFetching } = useQuery({
        queryKey: ['alerts', 'dashboard', range, from, to, scope],
        refetchInterval: refresh ? refresh * 1000 : false,
        placeholderData: keepPreviousData,
        queryFn: async () => (await api.get<DashboardData>('/alerts/dashboard', { params: {
            ...scope,
            ...(range ? { received_from: rangeStart(range) } : { ...(isoOf(from) && { received_from: isoOf(from) }), ...(isoOf(to) && { received_before: isoOf(to) }) }),
        } })).data,
    });
    const { data: sources = [] } = useQuery<string[]>({ queryKey: ['alerts', 'sources'], queryFn: async () => (await api.get('/alerts/sources')).data });

    // Every widget links into the Alerts list with the same period and filters, plus its own.
    const list = (extra: Record<string, string>) => {
        const p = new URLSearchParams({ status: 'all', ...(range ? { range } : { ...(from && { from }), ...(to && { to }) }), ...scope, ...extra });
        return `/alerts?${p}`;
    };

    if (isError) return <div className="p-4"><ErrorState message="Could not load the alerts dashboard." onRetry={() => refetch()} /></div>;
    if (isLoading || !data) return <div className="p-4"><Skeleton rows={8} /></div>;
    const c = data.counters;
    const change = c.previous_total ? Math.round(((c.total - c.previous_total) / c.previous_total) * 100) : null;
    const tick = (t: string) => data.bucket === 'hour'
        ? new Date(t).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
        : new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
    const openBucket = (t?: string) => {
        if (!t) return;
        const start = new Date(t), end = new Date(+start + (data.bucket === 'hour' ? 3_600_000 : 86_400_000));
        const local = (d: Date) => new Date(+d - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
        navigate(`/alerts?${new URLSearchParams({ status: 'all', from: local(start), to: local(end), ...scope })}`);
    };
    const devices = highDevices ? data.top_devices_high : data.top_devices;
    const age = data.pending_age;
    // Each age bucket opens the pending alerts received in that window (datetime-local values, as the list expects).
    const ago = (hours: number) => { const d = new Date(dataUpdatedAt - hours * 3_600_000); return new Date(+d - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16); };
    const aged = (from?: number, to?: number) => `/alerts?${new URLSearchParams({ status: 'pending', ...scope, ...(from != null && { from: ago(from) }), ...(to != null && { to: ago(to) }) })}`;
    const ages: [string, number, string][] = [['Under 1 hour', age.under_1h, aged(1)], ['1 to 4 hours', age['1h_to_4h'], aged(4, 1)],
        ['4 to 24 hours', age['4h_to_24h'], aged(24, 4)], ['Over 24 hours', age.over_24h, aged(undefined, 24)]];

    return (
        <div className="p-4 space-y-3">
            <div className="flex flex-wrap items-center gap-2">
                <p className="mr-auto text-sm text-fg-3" role="status">
                    Alerts received by sochub{isFetching ? ' · updating…' : dataUpdatedAt ? ` · updated ${new Date(dataUpdatedAt).toLocaleTimeString()}` : ''}
                </p>
                <Select inputSize="sm" className="w-auto" aria-label="Source" value={source} onChange={(e) => set({ source: e.target.value })}>
                    <option value="all">All sources</option>
                    {sources.map((s) => <option key={s} value={s}>{s}</option>)}
                </Select>
                <Select inputSize="sm" className="w-auto" aria-label="Severity" value={severity} onChange={(e) => set({ severity: e.target.value })}>
                    <option value="all">All severities</option>
                    {SEVERITIES.map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
                </Select>
                <TimeRangePicker value={{ range, from, to }} refresh={refresh}
                    onChange={(v) => set({ range: v.range || null, from: v.from || null, to: v.to || null })}
                    onRefresh={(n) => set({ refresh: n || null })} />
            </div>

            <div className="grid grid-cols-2 lg:grid-cols-6 gap-px bg-line border border-line rounded-md overflow-hidden">
                <Tile label="Received" value={c.total.toLocaleString()} to={list({})}
                    sub={change === null ? 'none in the period before' : (
                        <span className="inline-flex items-center gap-1 whitespace-nowrap" title={`${c.previous_total.toLocaleString()} in the period before`}>
                            {change >= 0 ? <ArrowUpRight size={12} aria-hidden /> : <ArrowDownRight size={12} aria-hidden />}
                            <span className="num">{Math.abs(change)}%</span> vs. {c.previous_total.toLocaleString()} before
                        </span>
                    )} />
                <Tile label="Pending" value={c.pending.toLocaleString()} to={list({ status: 'pending' })} sub="awaiting review" />
                <Tile label="High or critical, pending" value={c.pending_high.toLocaleString()} tone={c.pending_high ? TONE_VAR.high : undefined}
                    to={list({ status: 'pending', severity: 'high' })} sub="review these first" />
                <Tile label="Promoted" value={c.promoted.toLocaleString()} to={list({ status: 'promoted' })}
                    sub={c.promoted_by_pretriage ? `${c.promoted_by_pretriage.toLocaleString()} by pre-triage` : 'into a case'} />
                <Tile label="Dismissed by people" value={c.dismissed_by_people.toLocaleString()} to={list({ status: 'dismissed' })}
                    sub={c.dismissed_by_pretriage ? `${c.dismissed_by_pretriage.toLocaleString()} more by pre-triage` : 'by hand'} />
                <Tile label="Suppressed by rules" value={c.suppressed.toLocaleString()} to="/alerts/suppressions" sub="dismissed as known noise" />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
                <Panel title={`Alert volume, by ${data.bucket}`} className="lg:col-span-2 h-80">
                    <ResponsiveContainer width="100%" height="88%">
                        <LineChart data={data.series} margin={{ top: 6, right: 12, left: -18, bottom: 0 }} className="cursor-pointer"
                            onClick={(e) => openBucket((e as { activeLabel?: string } | null)?.activeLabel)}>
                            <CartesianGrid strokeDasharray="2 2" stroke="var(--color-line)" vertical={false} />
                            <XAxis dataKey="t" tickFormatter={tick} {...AXIS} tickLine={false} minTickGap={32} />
                            <YAxis allowDecimals={false} {...AXIS} tickLine={false} axisLine={false} />
                            <Tooltip {...TOOLTIP_STYLE} labelFormatter={(v) => new Date(String(v)).toLocaleString()} />
                            <Line type="linear" dataKey="total" stroke={TONE_VAR.accent} strokeWidth={2} dot={false} name="All alerts" isAnimationActive={false} />
                            <Line type="linear" dataKey="high" stroke={TONE_VAR.high} strokeWidth={2} dot={false} name="High or critical" isAnimationActive={false} />
                        </LineChart>
                    </ResponsiveContainer>
                    <ul className="flex gap-4 text-xs mt-1 text-fg-2">
                        <li className="inline-flex items-center gap-1.5"><span aria-hidden className="w-3 h-0.5" style={{ background: TONE_VAR.accent }} />All alerts</li>
                        <li className="inline-flex items-center gap-1.5"><span aria-hidden className="w-3 h-0.5" style={{ background: TONE_VAR.high }} />High or critical</li>
                        <li className="text-fg-3">Click a point to open that {data.bucket} in the list.</li>
                    </ul>
                </Panel>

                <Panel title="Pending alerts, by age" action={<Link to="/alerts" className="text-xs text-accent hover:underline">Open the queue</Link>}>
                    <p className="text-xs text-fg-3 mb-2">Every pending alert, whenever it arrived.</p>
                    <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm">
                        {ages.map(([label, n, to]) => (
                            <div key={label} className="flex justify-between"><dt className="text-fg-2">{label}</dt>
                                <dd><Link to={to} className={cn('num hover:underline', label === 'Over 24 hours' && n > 0 ? 'text-severity-high' : 'text-fg')}
                                    aria-label={`${n} pending, ${label.toLowerCase()}`}>{n.toLocaleString()}</Link></dd></div>
                        ))}
                    </dl>
                    {age.oldest.length > 0 && (
                        <>
                            <h3 className="label-caps mt-3 mb-1">Oldest</h3>
                            <ul className="space-y-1">
                                {age.oldest.map((a) => (
                                    <li key={a.id} className="flex items-center gap-2 text-xs">
                                        <SeverityStamp severity={a.severity} />
                                        <span className="min-w-0 flex-1 truncate text-fg" title={a.title}>{a.title}</span>
                                        <span className="num text-fg-3 whitespace-nowrap">{new Date(a.created_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}</span>
                                    </li>
                                ))}
                            </ul>
                        </>
                    )}
                </Panel>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                <Panel title="Most frequent detections">
                    <Ranked empty="No alerts in this period." rows={data.top_detections.map((d) => ({
                        key: d.kind, count: d.count, high: d.high, hint: `${d.source}: ${d.pending} pending`, to: list({ kind: d.kind }),
                        label: <>{d.title} <span className="text-xs text-fg-3">{d.source}</span></>,
                    }))} />
                    <p className="mt-2 text-xs text-fg-3">
                        Grouped by source and title, ignoring the numbers, addresses and host names that change between firings.
                        {data.not_grouped_yet > 0 && ` ${data.not_grouped_yet.toLocaleString()} recent alerts are still being grouped.`}
                    </p>
                </Panel>
                <Panel title="Top devices" action={
                    <label className="inline-flex items-center gap-1.5 text-xs text-fg-2">
                        <input type="checkbox" checked={highDevices} onChange={(e) => setHighDevices(e.target.checked)} />High or critical only
                    </label>}>
                    <Ranked empty={highDevices ? 'No device has high or critical alerts in this period.' : 'No alert in this period names a device.'}
                        rows={devices.map((d) => ({
                            key: d.device, label: <span className="font-mono text-[13px]">{d.device}</span>, hint: `${d.pending} pending`,
                            count: highDevices ? d.high : d.count, high: highDevices ? 0 : d.high,
                            to: list({ device: d.device, ...(highDevices && { severity: 'high' }) }),
                        }))} />
                    <p className="mt-2 text-xs text-fg-3">The host an alert names, by alerts received. This is not log volume.</p>
                </Panel>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
                <Panel title="By source">
                    <Ranked empty="No alerts in this period." rows={data.by_source.map((s) => ({ key: s.source, label: s.source, count: s.count, to: list({ source: s.source }) }))} />
                </Panel>
                <Panel title="By severity">
                    <Ranked empty="No alerts in this period." rows={SEVERITY_ORDER.filter((s) => data.by_severity[s]).map((s) => ({
                        key: s, count: data.by_severity[s], to: list({ severity: s }),
                        label: <span className="inline-flex items-center gap-2 capitalize"><span aria-hidden className="w-2 h-2 rounded-full" style={{ background: TONE_VAR[severityTone(s)] }} />{s}</span>,
                    }))} />
                </Panel>
                <Panel title="Suppression rules that matched" action={<Link to="/alerts/suppressions" className="text-xs text-accent hover:underline">Rules</Link>}>
                    <Ranked empty="No alert was suppressed in this period." rows={data.suppression_rules.map((r) => ({
                        key: String(r.rule_id), label: r.name, count: r.count, to: '/alerts/suppressions',
                    }))} />
                </Panel>
            </div>
        </div>
    );
}
