import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowDown, ArrowUp, Download, GripVertical, Pencil, Settings2, Trash2, X } from 'lucide-react';
import { api } from '../../api/client';
import { apiErrorMessage } from '../../api/errors';
import { cn } from '../../lib/utils';
import PageContainer from '../../components/layout/PageContainer';
import Modal from '../../components/layout/Modal';
import { Button, ErrorState, Input, Label, PageHeader, Select, SeverityStamp, Skeleton, Textarea, useConfirm } from '../../components/ui';
import type { User } from '../../types';
import WidgetView from './WidgetView';
import { PERIODS, periodRange, type Option, type Period, type Report, type Widget, type WidgetData, type WidgetSpec } from './types';

interface CaseRow { id: number; title: string; status: string; severity: string }
const MIME = 'application/x-sochub-widget';       // a widget type dragged from the palette
const MOVE = 'application/x-sochub-widget-move';  // the id of a widget being reordered
const newId = () => `w${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;

function CasesBehind({ metric, title, start, end, onClose }: { metric: string; title: string; start: string; end: string; onClose: () => void }) {
    const { data, isLoading, isError, error } = useQuery({
        queryKey: ['reports', 'cases', metric, start, end],
        queryFn: async () => (await api.get('/reports/cases', { params: { metric, start, end } })).data as { cases: CaseRow[] },
    });
    return (
        <Modal open onClose={onClose} size="lg" title={title || 'Cases'}>
            {isLoading ? <Skeleton rows={4} />
                : isError ? <p role="alert" className="text-sm text-severity-critical">{apiErrorMessage(error, 'Could not load the cases.')}</p>
                : !data?.cases.length ? <p className="text-sm text-fg-3">No cases.</p> : (
                    <ul className="divide-y divide-line">
                        {data.cases.map((c) => (
                            <li key={c.id} className="flex items-center gap-3 py-2 text-sm">
                                <Link to={`/cases/${c.id}`} className="num shrink-0 text-accent hover:underline">#{c.id}</Link>
                                <span className="truncate text-fg">{c.title}</span>
                                <span className="ml-auto shrink-0"><SeverityStamp severity={c.severity} /></span>
                            </li>
                        ))}
                    </ul>
                )}
        </Modal>
    );
}

/** The options of one widget, drawn from what the catalog says it takes. */
function WidgetSettings({ widget, spec, onChange }: { widget: Widget; spec: WidgetSpec; onChange: (w: Widget) => void }) {
    const set = (key: string, value: unknown) => onChange({ ...widget, config: { ...widget.config, [key]: value } });
    const id = (o: Option) => `${widget.id}-${o.key}`;
    return (
        <div className="mb-3 grid grid-cols-1 gap-3 rounded-sm border border-line bg-surface p-3 sm:grid-cols-2">
            {!['heading', 'text', 'divider'].includes(widget.type) && (
                <div className="sm:col-span-2">
                    <Label htmlFor={`${widget.id}-title`}>Title</Label>
                    <Input id={`${widget.id}-title`} inputSize="sm" value={widget.title ?? ''} placeholder={spec.title} maxLength={120}
                        onChange={(e) => onChange({ ...widget, title: e.target.value })} />
                </div>
            )}
            {spec.options.map((o) => {
                const value = widget.config[o.key] ?? o.default;
                return (
                    <div key={o.key} className={cn((o.type === 'textarea' || o.type === 'multiselect') && 'sm:col-span-2')}>
                        <Label htmlFor={id(o)}>{o.label}</Label>
                        {o.type === 'select' ? (
                            <Select id={id(o)} inputSize="sm" value={String(value ?? '')} onChange={(e) => set(o.key, e.target.value)}>
                                {o.choices.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                            </Select>
                        ) : o.type === 'textarea' ? (
                            <Textarea id={id(o)} rows={4} value={String(value ?? '')} maxLength={5000} onChange={(e) => set(o.key, e.target.value)} />
                        ) : o.type === 'multiselect' ? (
                            <div id={id(o)} role="group" aria-label={o.label} className="flex flex-wrap gap-x-4 gap-y-1.5">
                                {o.choices.map(([v, l]) => {
                                    const list = Array.isArray(value) ? value as string[] : [];
                                    return (
                                        <label key={v} className="inline-flex items-center gap-1.5 text-xs text-fg-2">
                                            <input type="checkbox" checked={list.includes(v)}
                                                onChange={(e) => set(o.key, e.target.checked ? [...list, v] : list.filter((x) => x !== v))} />{l}
                                        </label>
                                    );
                                })}
                            </div>
                        ) : (
                            <Input id={id(o)} inputSize="sm" type={o.type === 'number' ? 'number' : 'text'} value={String(value ?? '')}
                                onChange={(e) => set(o.key, e.target.value)} />
                        )}
                    </div>
                );
            })}
            {spec.options.length === 0 && widget.type === 'divider' && <p className="text-xs text-fg-3">A divider has no options.</p>}
        </div>
    );
}

export default function ReportPage() {
    const { id } = useParams();
    const { data: report, isLoading, isError, error } = useQuery({
        queryKey: ['reports', id], queryFn: async () => (await api.get(`/reports/${id}`)).data as Report,
    });
    if (isLoading) return <PageContainer width="wide"><Skeleton rows={6} /></PageContainer>;
    if (isError || !report) return <PageContainer><ErrorState message={apiErrorMessage(error, 'Could not load this report.')} /></PageContainer>;
    return <Builder key={report.id} id={String(report.id)} report={report} />;
}

/** `report` is what is saved; the working copy on screen starts from it. */
function Builder({ id, report }: { id: string; report: Report }) {
    const navigate = useNavigate();
    const qc = useQueryClient();
    const [sp, setSp] = useSearchParams();
    const { confirm, dialog } = useConfirm();
    const { data: me } = useQuery({ queryKey: ['currentUser'], queryFn: async () => (await api.get('/users/me')).data as User, staleTime: 300_000 });
    const admin = me?.role === 'admin' || me?.role === 'super_admin';
    const editing = admin && sp.get('edit') === '1';
    const setEditing = (on: boolean) => setSp((p) => { if (on) p.set('edit', '1'); else p.delete('edit'); return p; }, { replace: true });

    const { data: catalog } = useQuery({
        queryKey: ['reports', 'widgets'], queryFn: async () => (await api.get('/reports/widgets')).data as { widgets: WidgetSpec[] }, staleTime: 600_000,
    });
    const specs = useMemo(() => new Map((catalog?.widgets ?? []).map((w) => [w.type, w])), [catalog]);
    const categories = useMemo(() => [...new Set((catalog?.widgets ?? []).map((w) => w.category))], [catalog]);

    const [draft, setDraft] = useState<Report>(report);
    const dirty = JSON.stringify([draft.name, draft.description, draft.widgets, draft.period])
        !== JSON.stringify([report.name, report.description, report.widgets, report.period]);
    const [custom, setCustom] = useState<[string, string]>(() => periodRange('last_month'));
    const [open, setOpen] = useState<string | null>(null);          // widget whose settings are open
    const [dragging, setDragging] = useState<string | null>(null);  // widget id being moved
    const [over, setOver] = useState<string | null>(null);          // drop target: a widget id, or 'end'
    const [drill, setDrill] = useState<{ metric: string; title: string } | null>(null);
    const [notice, setNotice] = useState<string | null>(null);
    const [exporting, setExporting] = useState(false);

    const period: Period = draft.period;
    const [start, end] = period === 'custom' ? custom : periodRange(period);
    const valid = !!start && !!end && start <= end;
    const widgets = draft.widgets;
    // Only what changes the numbers goes into the key: a new title or width asks the server for nothing.
    const dataKey = JSON.stringify(widgets.map((w) => [w.id, w.type, w.config]));
    const { data: result, isFetching } = useQuery({
        queryKey: ['reports', 'data', dataKey, start, end], enabled: valid && widgets.length > 0, placeholderData: keepPreviousData,
        queryFn: async () => (await api.post('/reports/data', { widgets, start, end })).data as
            { data: Record<string, WidgetData>; previous_start: string; previous_end: string },
    });

    const save = useMutation({
        mutationFn: async () => (await api.put(`/reports/${id}`, { name: draft!.name.trim() || 'Untitled report', description: draft!.description, widgets: draft!.widgets, period: draft!.period })).data as Report,
        onMutate: () => setNotice(null),
        onSuccess: (r) => { setDraft(r); qc.setQueryData(['reports', id], r); qc.invalidateQueries({ queryKey: ['reports'], exact: true }); setNotice('Saved.'); },
        onError: (e) => setNotice(apiErrorMessage(e, 'Could not save the report.')),
    });
    const remove = useMutation({
        mutationFn: async () => api.delete(`/reports/${id}`),
        onSuccess: () => { qc.invalidateQueries({ queryKey: ['reports'], exact: true }); navigate('/reports'); },
        onError: (e) => setNotice(apiErrorMessage(e, 'Could not delete the report.')),
    });

    const update = (next: Widget[]) => setDraft((d) => ({ ...d, widgets: next }));
    const add = (type: string, before: string | null = null) => {
        const spec = specs.get(type);
        if (!spec || widgets.length >= 40) return;
        const w: Widget = { id: newId(), type, width: spec.width, config: Object.fromEntries(spec.options.map((o) => [o.key, o.default])) };
        const at = before ? widgets.findIndex((x) => x.id === before) : -1;
        update(at < 0 ? [...widgets, w] : [...widgets.slice(0, at), w, ...widgets.slice(at)]);
        if (spec.options.length) setOpen(w.id);
    };
    const move = (wid: string, before: string | null) => {
        if (wid === before) return;
        const w = widgets.find((x) => x.id === wid);
        if (!w) return;
        const rest = widgets.filter((x) => x.id !== wid);
        const at = before ? rest.findIndex((x) => x.id === before) : -1;
        update(at < 0 ? [...rest, w] : [...rest.slice(0, at), w, ...rest.slice(at)]);
    };
    const step = (wid: string, by: -1 | 1) => {
        const i = widgets.findIndex((x) => x.id === wid), j = i + by;
        if (i < 0 || j < 0 || j >= widgets.length) return;
        const next = [...widgets];
        [next[i], next[j]] = [next[j], next[i]];
        update(next);
    };
    // One drop handler for both sources: a widget type dragged from the palette, or a widget being moved.
    const drop = (e: React.DragEvent, before: string | null) => {
        e.preventDefault();
        const type = e.dataTransfer.getData(MIME);
        const moved = e.dataTransfer.getData(MOVE);  // read from the drag itself, not from state that may lag behind it
        if (type) add(type, before); else if (moved) move(moved, before);
        setDragging(null); setOver(null);
    };
    const allow = (e: React.DragEvent, target: string) => { e.preventDefault(); if (over !== target) setOver(target); };

    const exportPdf = async () => {
        setExporting(true); setNotice(null);
        try {
            const resp = await api.get(`/reports/${id}/pdf`, { params: { start, end }, responseType: 'blob' });
            const url = URL.createObjectURL(resp.data as Blob);
            const link = document.createElement('a');
            link.href = url; link.download = `${report.name.replace(/[^\w-]+/g, '-').toLowerCase()}-${start}-to-${end}.pdf`;
            document.body.appendChild(link); link.click(); link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch { setNotice('Could not export the PDF.'); } finally { setExporting(false); }
    };

    const canvas = (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2" onDragOver={editing ? (e) => allow(e, 'end') : undefined} onDrop={editing ? (e) => drop(e, null) : undefined}>
            {widgets.map((w, i) => {
                const spec = specs.get(w.type);
                const plain = ['heading', 'text', 'divider'].includes(w.type);
                const title = w.title || spec?.title || w.type;
                return (
                    <section key={w.id} aria-label={title}
                        draggable={editing} onDragStart={editing ? (e) => { setDragging(w.id); e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData(MOVE, w.id); } : undefined}
                        onDragEnd={() => { setDragging(null); setOver(null); }}
                        onDragOver={editing ? (e) => { e.stopPropagation(); allow(e, w.id); } : undefined}
                        onDrop={editing ? (e) => { e.stopPropagation(); drop(e, w.id); } : undefined}
                        className={cn('min-w-0 rounded-md', w.width === 'full' && 'lg:col-span-2',
                            plain && !editing ? 'px-1' : 'border border-line bg-panel p-4',
                            editing && over === w.id && 'outline-2 outline-accent -outline-offset-1', dragging === w.id && 'opacity-40')}>
                        {(editing || !plain) && (
                            <div className={cn('flex items-center gap-1', !plain || editing ? 'mb-2' : '')}>
                                {editing && <GripVertical size={14} className="shrink-0 cursor-grab text-muted" aria-hidden />}
                                <h3 className="label-mono min-w-0 flex-1 truncate" title={spec?.about}>{title}</h3>
                                {editing && (
                                    <div className="flex shrink-0 items-center">
                                        <button type="button" className="p-1 text-fg-3 hover:text-fg disabled:opacity-30" disabled={i === 0} onClick={() => step(w.id, -1)} aria-label={`Move ${title} up`}><ArrowUp size={14} /></button>
                                        <button type="button" className="p-1 text-fg-3 hover:text-fg disabled:opacity-30" disabled={i === widgets.length - 1} onClick={() => step(w.id, 1)} aria-label={`Move ${title} down`}><ArrowDown size={14} /></button>
                                        <button type="button" className="px-1.5 py-1 text-xs text-fg-3 hover:text-fg" onClick={() => update(widgets.map((x) => (x.id === w.id ? { ...x, width: x.width === 'full' ? 'half' : 'full' } : x)))}
                                            aria-label={`Make ${title} ${w.width === 'full' ? 'half' : 'full'} width`}>{w.width === 'full' ? 'Full' : 'Half'}</button>
                                        <button type="button" className={cn('p-1 hover:text-fg', open === w.id ? 'text-accent' : 'text-fg-3')} onClick={() => setOpen(open === w.id ? null : w.id)} aria-expanded={open === w.id} aria-label={`Settings of ${title}`}><Settings2 size={14} /></button>
                                        <button type="button" className="p-1 text-fg-3 hover:text-severity-critical" onClick={() => update(widgets.filter((x) => x.id !== w.id))} aria-label={`Remove ${title}`}><Trash2 size={14} /></button>
                                    </div>
                                )}
                            </div>
                        )}
                        {editing && open === w.id && spec && <WidgetSettings widget={w} spec={spec} onChange={(nw) => update(widgets.map((x) => (x.id === w.id ? nw : x)))} />}
                        <WidgetView widget={{ ...w, title }} data={result?.data[w.id]} onMetric={(metric, t) => setDrill({ metric, title: t })} />
                    </section>
                );
            })}
            {widgets.length === 0 && (
                <div className={cn('lg:col-span-2 rounded-md border border-dashed border-line-strong px-4 py-14 text-center text-sm text-fg-3', over === 'end' && 'border-accent')}>
                    {editing ? 'Drag a widget here, or click one in the list to add it.' : admin ? 'This report is empty. Choose Edit to add widgets.' : 'This report is empty.'}
                </div>
            )}
        </div>
    );

    return (
        <PageContainer width="wide">
            <PageHeader
                title={editing
                    ? <Input aria-label="Report name" value={draft.name} maxLength={200} className="h-10 text-xl font-semibold" onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
                    : draft.name}
                description={editing ? undefined : draft.description}
                actions={<>
                    {editing ? (<>
                        <Button variant="ghost" onClick={async () => { if (!dirty || await confirm({ title: 'Discard your changes?', body: 'The report goes back to how it was last saved.', confirmLabel: 'Discard' })) { setDraft(report); setEditing(false); setOpen(null); } }}><X size={14} aria-hidden />Done</Button>
                        <Button onClick={() => save.mutate()} disabled={!dirty || save.isPending}>{save.isPending ? 'Saving…' : 'Save'}</Button>
                    </>) : (<>
                        {admin && <Button variant="secondary" onClick={() => setEditing(true)}><Pencil size={14} aria-hidden />Edit</Button>}
                        <Button variant="secondary" onClick={exportPdf} disabled={!valid || exporting || widgets.length === 0}><Download size={14} aria-hidden />{exporting ? 'Exporting…' : 'Export PDF'}</Button>
                    </>)}
                </>}
            />
            {editing && (
                <div className="mb-4">
                    <Label htmlFor="report-description">Description</Label>
                    <Input id="report-description" value={draft.description ?? ''} maxLength={2000} placeholder="What this report is for"
                        onChange={(e) => setDraft({ ...draft, description: e.target.value })} />
                </div>
            )}
            <div className="mb-4 flex flex-wrap items-end gap-3">
                <div>
                    <Label htmlFor="report-period">Period</Label>
                    <Select id="report-period" className="w-auto" value={period}
                        onChange={(e) => { const p = e.target.value as Period; if (p === 'custom') setCustom([start, end]); setDraft({ ...draft, period: p }); }}>
                        {PERIODS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                    </Select>
                </div>
                {period === 'custom' && (<>
                    <div><Label htmlFor="report-from">From</Label><Input id="report-from" type="date" className="w-auto" value={custom[0]} max={custom[1]} onChange={(e) => setCustom([e.target.value, custom[1]])} /></div>
                    <div><Label htmlFor="report-to">To</Label><Input id="report-to" type="date" className="w-auto" value={custom[1]} min={custom[0]} onChange={(e) => setCustom([custom[0], e.target.value])} /></div>
                </>)}
                <p className="pb-2 text-xs text-fg-3 num">
                    {valid ? <>{start} to {end}{result && <>, compared with {result.previous_start} to {result.previous_end}</>} (UTC){isFetching && ' · updating…'}</> : 'Choose a start date on or before the end date.'}
                </p>
                {notice && <p role="status" className="pb-2 text-xs text-fg-2">{notice}</p>}
                {!editing && dirty && admin && <p className="pb-2 text-xs text-fg-3">The period is not saved. <button type="button" className="text-accent hover:underline" onClick={() => save.mutate()}>Save it as this report's period</button></p>}
            </div>

            {editing ? (
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-[15rem_minmax(0,1fr)]">
                    <aside aria-label="Widgets" className="self-start rounded-md border border-line bg-panel p-3 lg:sticky lg:top-4 lg:max-h-[calc(100vh-6rem)] lg:overflow-y-auto">
                        <p className="mb-2 text-xs text-fg-3">Drag onto the report, or click to add at the end.</p>
                        {categories.map((cat) => (
                            <div key={cat} className="mb-3">
                                <h2 className="label-caps mb-1">{cat}</h2>
                                <ul>
                                    {(catalog?.widgets ?? []).filter((s) => s.category === cat).map((s) => (
                                        <li key={s.type}>
                                            <button type="button" draggable title={s.about}
                                                onDragStart={(e) => { e.dataTransfer.setData(MIME, s.type); e.dataTransfer.effectAllowed = 'copy'; }}
                                                onDragEnd={() => setOver(null)} onClick={() => add(s.type)}
                                                className="flex w-full cursor-grab items-center gap-1.5 rounded-sm px-1.5 py-1 text-left text-sm text-fg-2 hover:bg-raised hover:text-fg">
                                                <GripVertical size={12} className="shrink-0 text-muted" aria-hidden />{s.title}
                                            </button>
                                        </li>
                                    ))}
                                </ul>
                            </div>
                        ))}
                        <Button size="sm" variant="ghost" className="mt-2 text-severity-critical" disabled={remove.isPending}
                            onClick={async () => { if (await confirm({ title: `Delete "${report.name}"?`, danger: true })) remove.mutate(); }}><Trash2 size={12} aria-hidden />Delete report</Button>
                    </aside>
                    {canvas}
                </div>
            ) : canvas}
            {drill && <CasesBehind {...drill} start={start} end={end} onClose={() => setDrill(null)} />}
            {dialog}
        </PageContainer>
    );
}
