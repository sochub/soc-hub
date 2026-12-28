import { Link } from 'react-router-dom';
import { ArrowDownRight, ArrowUpRight } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { cn, fmtDuration } from '../../lib/utils';
import type { Format, Widget, WidgetData } from './types';

// Theme tokens (see index.css), so charts follow the app palette in both themes.
const tok = (n: string) => `var(--color-${n})`;
const SERIES = [tok('accent'), tok('lime'), tok('severity-medium'), tok('fg-3')];
const PIE = [tok('accent'), tok('lime'), tok('severity-medium'), tok('severity-high'), tok('lavender'), tok('fg-3'), tok('severity-critical'), tok('muted')];
const TOOLTIP = {
    contentStyle: { background: tok('raised'), border: `1px solid ${tok('line-strong')}`, borderRadius: '6px', color: tok('fg'), fontSize: '11px' },
    labelStyle: { color: tok('fg-3'), fontSize: '12px' }, cursor: { fill: 'rgb(164 168 255 / 0.06)' },
};
const AXIS = { stroke: tok('muted'), fontSize: 11, tickLine: false };

const show = (v: number | null | undefined, f: Format) =>
    v == null ? '—' : f === 'percent' ? `${Math.round(v * 100)}%` : f === 'duration' ? fmtDuration(v) : String(v);

const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d/;
const Empty = () => <p className="py-6 text-center text-sm text-muted">Nothing in this period.</p>;

/** What one widget shows. `onMetric` opens the cases behind a number. */
export default function WidgetView({ widget, data, onMetric }: {
    widget: Widget; data: WidgetData | undefined; onMetric: (metric: string, title: string) => void;
}) {
    if (widget.type === 'heading') return <h2 className="text-lg font-semibold text-fg">{String(widget.config.text ?? '')}</h2>;
    if (widget.type === 'text') return <p className="whitespace-pre-wrap text-sm text-fg-2 break-words">{String(widget.config.text ?? '') || <span className="text-muted">Empty text.</span>}</p>;
    if (widget.type === 'divider') return <hr className="border-line" />;
    if (!data) return <div className="h-20 animate-pulse rounded-sm bg-raised" aria-label="Loading" />;
    if (data.kind === 'error') return <p role="alert" className="text-sm text-severity-critical">{data.message}</p>;
    if (data.kind === 'static') return null;
    const note = 'note' in data && data.note ? <p className="mt-2 text-xs text-muted">{data.note}</p> : null;

    if (data.kind === 'number') {
        const diff = data.value != null && data.previous != null ? data.value - data.previous : null;
        const good = diff == null || diff === 0 || !data.better ? null : (diff > 0) === (data.better === 'up');
        const value = <span className="num text-2xl font-semibold leading-none text-fg">{show(data.value, data.format)}</span>;
        return (
            <div>
                {data.metric && data.value != null
                    ? <button type="button" className="hover:underline decoration-accent underline-offset-4" title="Show the cases behind this number"
                        onClick={() => onMetric(data.metric!, widget.title || '')}>{value}</button>
                    : value}
                {data.previous != null && (
                    <p className={cn('mt-2 flex items-center gap-0.5 text-xs', good === null ? 'text-fg-3' : good ? 'text-lime' : 'text-severity-critical')}>
                        {diff != null && diff > 0 ? <ArrowUpRight size={12} aria-hidden /> : diff != null && diff < 0 ? <ArrowDownRight size={12} aria-hidden /> : null}
                        before: {show(data.previous, data.format)}
                    </p>
                )}
                {note}
            </div>
        );
    }
    if (data.kind === 'bars') {
        if (!data.rows.length) return <Empty />;
        return (
            <div>
                <div style={{ height: data.style === 'pie' ? 220 : Math.max(120, data.rows.length * 30) }}>
                    <ResponsiveContainer width="100%" height="100%">
                        {data.style === 'pie' ? (
                            <PieChart>
                                <Pie data={data.rows} dataKey="value" nameKey="label" innerRadius={45} outerRadius={80} stroke={tok('panel')}>
                                    {data.rows.map((r, i) => <Cell key={r.label} fill={PIE[i % PIE.length]} />)}
                                </Pie>
                                <Tooltip {...TOOLTIP} /><Legend wrapperStyle={{ fontSize: 11 }} iconSize={8} />
                            </PieChart>
                        ) : (
                            <BarChart data={data.rows} layout="vertical" margin={{ left: 8, right: 16 }}>
                                <XAxis type="number" allowDecimals={false} {...AXIS} />
                                <YAxis type="category" dataKey="label" width={130} {...AXIS} />
                                <Tooltip {...TOOLTIP} />
                                <Bar dataKey="value" name="Count" fill={tok('accent')} radius={[0, 3, 3, 0]} barSize={14} />
                            </BarChart>
                        )}
                    </ResponsiveContainer>
                </div>
                {note}
            </div>
        );
    }
    if (data.kind === 'series') {
        if (!data.labels.length) return <Empty />;
        const points = data.labels.map((label, i) => Object.fromEntries([['label', label], ...data.series.map((s) => [s.name, s.values[i]])]));
        // A trend (one figure over several periods) leads with where it stands and which way it moved.
        const known = 'better' in data && data.series.length === 1 ? data.series[0].values.filter((v): v is number => v != null) : [];
        const last = known.at(-1), prev = known.at(-2);
        const diff = last != null && prev != null ? last - prev : null;
        const good = diff == null || diff === 0 || !data.better ? null : (diff > 0) === (data.better === 'up');
        return (
            <div>
                {last != null && (
                    <p className="mb-2 flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="num text-2xl font-semibold leading-none text-fg">{show(last, data.format)}</span>
                        {diff != null && (
                            <span className={cn('inline-flex items-center gap-0.5 text-sm', good === null ? 'text-fg-3' : good ? 'text-lime' : 'text-severity-critical')}>
                                {diff > 0 ? <ArrowUpRight size={18} aria-hidden /> : diff < 0 ? <ArrowDownRight size={18} aria-hidden /> : null}
                                {diff === 0 ? 'no change' : `${diff > 0 ? 'up' : 'down'} from ${show(prev, data.format)}`}
                            </span>
                        )}
                    </p>
                )}
                <div className="h-56">
                    <ResponsiveContainer width="100%" height="100%">
                        <LineChart data={points} margin={{ left: 0, right: 12, top: 6 }}>
                            <CartesianGrid strokeDasharray="2 2" stroke={tok('line')} />
                            <XAxis dataKey="label" {...AXIS} minTickGap={24} />
                            <YAxis {...AXIS} width={52} allowDecimals={data.format !== 'count'} tickFormatter={(v: number) => show(v, data.format)} />
                            <Tooltip {...TOOLTIP} formatter={(v) => show(typeof v === 'number' ? v : null, data.format)} />
                            {data.series.length > 1 && <Legend wrapperStyle={{ fontSize: 11 }} iconSize={8} />}
                            {data.series.map((s, i) => <Line key={s.name} type="monotone" dataKey={s.name} stroke={SERIES[i % SERIES.length]} strokeWidth={2} dot={data.labels.length <= 14} connectNulls />)}
                        </LineChart>
                    </ResponsiveContainer>
                </div>
                {note}
            </div>
        );
    }
    if (data.kind === 'matrix') {
        if (!data.columns.some((c) => c.cases || c.briefs)) return <><Empty />{note}</>;
        const top = Math.max(1, ...data.columns.map((c) => c.cases));
        // Heat: the share of the busiest tactic, as accent tint. Text stays the normal foreground at every step.
        const heat = (n: number) => (n ? { background: `color-mix(in oklab, ${tok('accent')} ${Math.round(10 + 32 * (n / top))}%, transparent)` } : undefined);
        const briefs = (n: number) => (n ? <span className="block text-[11px] text-fg-3">{n} matched brief{n === 1 ? '' : 's'}</span> : null);
        return (
            <div>
                <div className="overflow-x-auto pb-1" tabIndex={0} role="group" aria-label="ATT&CK tactics, in kill-chain order">
                    <div className="grid grid-flow-col auto-cols-[minmax(5.5rem,1fr)] gap-1">
                        {data.columns.map((col) => (
                            <div key={col.key} className="min-w-0 space-y-1.5">
                                <button type="button" disabled={!col.cases} onClick={() => onMetric(col.metric, col.name)} style={heat(col.cases)}
                                    title={col.cases ? `Show the ${col.cases} case${col.cases === 1 ? '' : 's'}` : undefined}
                                    className={cn('w-full rounded-sm border border-line p-2 text-left', col.cases ? 'hover:border-accent' : 'text-fg-3')}>
                                    <span className="block text-xs font-medium leading-tight">{col.name}</span>
                                    <span className="num mt-1 block text-xl font-semibold leading-none">{col.cases}</span>
                                    <span className="block text-[11px] text-fg-3">case{col.cases === 1 ? '' : 's'}</span>
                                    {briefs(col.briefs)}
                                </button>
                                {col.techniques.map((t) => (
                                    <button key={t.id} type="button" disabled={!t.cases} onClick={() => onMetric(t.metric, `${t.id} ${t.name}`)} style={heat(t.cases)}
                                        className={cn('w-full rounded-sm border p-1.5 text-left text-xs leading-tight', t.cases ? 'border-line hover:border-accent' : 'border-dashed border-line text-fg-3')}>
                                        <span className="flex justify-between gap-1"><span className="num text-[11px]">{t.id}</span>{t.cases > 0 && <span className="num font-semibold">{t.cases}</span>}</span>
                                        <span className="block hyphens-auto break-words text-[11px]" lang="en">{t.name}</span>
                                        {briefs(t.briefs)}
                                    </button>
                                ))}
                            </div>
                        ))}
                    </div>
                </div>
                {note}
            </div>
        );
    }
    if (!data.rows.length) return <><Empty />{note}</>;
    return (
        <div className="overflow-x-auto">
            <table className="w-full text-sm">
                <thead><tr className="text-left text-xs uppercase tracking-wide text-fg-3">{data.columns.map((c, i) => <th key={i} className="py-1.5 pr-3 font-medium">{c}</th>)}</tr></thead>
                <tbody className="divide-y divide-line">
                    {data.rows.map((row, r) => {
                        const caseId = data.case_ids?.[r], alertId = data.alert_ids?.[r], metric = data.metrics?.[r];
                        const counted = row.findIndex((x) => typeof x === 'number'); // the number the cases are behind
                        return (
                            <tr key={r}>
                                {row.map((cell, c) => (
                                    <td key={c} className={cn('py-1.5 pr-3 align-top break-words', typeof cell === 'number' ? 'num text-fg' : 'text-fg-2')}>
                                        {c === 0 && caseId ? <Link to={`/cases/${caseId}`} className="text-accent hover:underline">{cell}</Link>
                                            : c === 0 && alertId ? <Link to={`/alerts?alert=${alertId}`} className="text-accent hover:underline">{cell}</Link>
                                            : metric && c === counted && typeof cell === 'number' && cell > 0
                                                ? <button type="button" className="num text-accent hover:underline" title="Show these cases" onClick={() => onMetric(metric, String(row[0]))}>{cell}</button>
                                                : typeof cell === 'string' && ISO.test(cell) ? new Date(cell).toLocaleString() : cell ?? '—'}
                                    </td>
                                ))}
                            </tr>
                        );
                    })}
                </tbody>
            </table>
            {note}
        </div>
    );
}
