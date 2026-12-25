import { Fragment, useEffect, useState } from 'react';
import { useQuery, useMutation, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { api } from '../../api/client';
import { cn } from '../../lib/utils';
import { ChevronDown, ChevronLeft, ChevronRight, ChevronUp, X, CheckCircle, BellOff, ListFilter, RotateCcw } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { useRememberedFilters } from '../../lib/rememberFilters';
import PromoteAlertModal from './PromoteAlertModal';
import { AlertRuns } from '../automations/CaseAutomation';
import { Button, Input, Label, Select, SeverityStamp, Stamp, Skeleton, ErrorState, EmptyState, buttonClass, type Tone } from '../../components/ui';
import { BASE_FIELDS, FIELD_RE, OPS, describe, opLabel, payloadPaths, type Condition } from './conditions';
import FieldPicker from './FieldPicker';
import ValuePicker from './ValuePicker';
import TimeRangePicker from './TimeRangePicker';
import { RANGE_RE, absoluteLabel, rangeLabel, rangeStart } from './timeRange';
import { FIXED_COLUMN_COUNT, useAlertColumns } from './alertColumns';
import ColumnsMenu from './ColumnsMenu';
import Modal from '../../components/layout/Modal';
import { useCanRun } from '../enrichment/useCanRun';
import { apiErrorMessage } from '../../api/errors';

const ALERT_FILTER_KEYS = ['status', 'severity', 'source', 'kind', 'device', 'pretriage', 'where', 'from', 'to', 'range', 'size', 'refresh'] as const;

interface Alert {
    id: number;
    source: string;
    external_id: string;
    title: string;
    payload: unknown;
    status: string;
    severity: string;
    owner_id: number | null;
    case_id: number | null;
    suppression_rule_id?: number | null;
    dismiss_reason?: string | null;
    priority?: number | null;
    pretriage?: Pretriage | null;
    created_at: string;
}
/** What alert pre-triage made of the alert (Settings → Copilot → Alert pre-triage). */
interface Pretriage {
    verdict: 'malicious' | 'suspicious' | 'benign' | null;
    confidence: number;
    reasons?: string[];  // absent on an alert that was reopened before it was ever scored: the record is only { reopened }
    proposed: 'promote' | 'dismiss' | null;
    action: 'promoted' | 'dismissed' | null;
    model_status?: string;
    reopened?: boolean;
}
const verdictTone = (v: string | null | undefined): Tone => (v === 'malicious' ? 'critical' : v === 'suspicious' ? 'medium' : v === 'benign' ? 'ok' : 'neutral');

/** Why pre-triage rated the alert as it did, and what it did or would have done. */
function PretriageDetails({ a }: { a: Alert }) {
    const p = a.pretriage;
    if (!p || a.priority == null) return null;
    const did = p.action === 'promoted' ? 'Promoted by pre-triage.' : p.action === 'dismissed' ? 'Dismissed by pre-triage.'
        : p.reopened ? 'Reopened by a person: pre-triage will not act on it again.'
        : p.proposed ? `Would ${p.proposed} it (pre-triage is not acting on this alert).` : null;
    return (
        <div className="mb-3">
            <h3 className="label-caps mb-1">Pre-triage</h3>
            <p className="flex flex-wrap items-center gap-2 text-xs text-fg-2">
                <Stamp tone={verdictTone(p.verdict)}>{p.verdict ?? 'not rated'}</Stamp>
                {p.verdict && <span className="num">confidence {p.confidence}</span>}
                <span className="num">priority {a.priority}</span>
                {p.model_status === 'unavailable' && <span className="text-fg-3">the model was not available</span>}
                {did && <span className="text-fg">{did}</span>}
            </p>
            {!!p.reasons?.length && <ul className="mt-1.5 list-disc pl-5 text-xs text-fg-2 space-y-0.5">{p.reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
        </div>
    );
}

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const MAX_CONDITIONS = 10;

/** Field conditions live in the URL as a JSON list of [field, op, value]; anything malformed is ignored. */
function parseWhere(raw: string | null): Condition[] {
    try {
        const v = JSON.parse(raw ?? '[]');
        return Array.isArray(v) ? v.filter((c) => Array.isArray(c) && c.length === 3 && FIELD_RE.test(String(c[0])))
            .map(([field, op, value]) => ({ field: String(field), op: String(op), value: String(value) })).slice(0, MAX_CONDITIONS) : [];
    } catch { return []; }
}
const isoOf = (local: string) => { const t = Date.parse(local); return Number.isNaN(t) ? undefined : new Date(t).toISOString(); };
const shortField = (f: string) => f.replace(/^payload\./, '');

/** Add a condition: field (base or any payload path, with suggestions from recent payloads), operator, value. */
function ConditionAdder({ fields, onAdd, scope, scopeKey }: { fields: string[]; onAdd: (c: Condition) => void; scope: () => Record<string, string>; scopeKey: string }) {
    const [c, setC] = useState<Condition>({ field: '', op: 'equals', value: '' });
    const valid = FIELD_RE.test(c.field) && !!c.value.trim();
    const add = () => { if (valid) { onAdd({ ...c, value: c.value.trim() }); setC({ ...c, value: '' }); } };
    const groups: [string, string[]][] = [['Alert fields', BASE_FIELDS], ...(fields.length ? [['Seen in recent alerts', fields] as [string, string[]]] : [])];
    return (
        <form className="grid grid-cols-1 sm:grid-cols-[minmax(0,2fr)_auto_minmax(0,2fr)_auto] gap-2 items-end"
            onSubmit={(e) => { e.preventDefault(); add(); }}>
            <div><Label htmlFor="cond-field">Field</Label><FieldPicker inputId="cond-field" value={c.field} groups={groups} onChange={(field) => setC({ ...c, field })} /></div>
            <div><Label htmlFor="cond-op">Operator</Label>
                <Select id="cond-op" value={c.op} onChange={(e) => setC({ ...c, op: e.target.value })}>
                    {OPS.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
                </Select></div>
            <div><Label htmlFor="cond-value">Value</Label>
                <ValuePicker inputId="cond-value" fieldName={c.field} value={c.value} suggest={c.op !== 'in_cidr'}
                    placeholder={c.op === 'in_cidr' ? '10.0.0.0/8' : 'pick a value or type one'}
                    scope={scope} scopeKey={scopeKey} onChange={(value) => setC({ ...c, value })} /></div>
            <Button type="submit" disabled={!valid}>Add filter</Button>
        </form>
    );
}
// With the pre-triage columns on, the received time drops the year and seconds to leave room (the full time is the tooltip).
const received = (iso: string, short: boolean) => short
    ? new Date(iso).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })
    : new Date(iso).toLocaleString();
const alertStatusTone = (s: string): Tone => (s === 'pending' ? 'medium' : s === 'promoted' ? 'ok' : 'neutral');
type SortKey = 'severity' | 'created_at' | 'priority';
/** Pre-triage columns (priority, verdict, confidence): present only while the organization's alerts are being scored. */
const PRETRIAGE_COLUMNS = 3;
const PAGE_SIZES = [10, 40, 100] as const;

function SimilarAlerts({ alertId, onOpen }: { alertId: number; onOpen: (id: number) => void }) {
    const { data } = useQuery<Alert[]>({
        queryKey: ['alerts', alertId, 'similar'],
        queryFn: async () => (await api.get(`/alerts/${alertId}/similar`)).data,
    });
    if (!data?.length) return null;
    return (
        <div className="mb-3">
            <h3 className="label-caps mb-1">Similar alerts <span className="num">({data.length})</span></h3>
            <ul className="space-y-1">
                {data.map(s => (
                    <li key={s.id} className="text-xs flex items-center gap-2">
                        <SeverityStamp severity={s.severity} />
                        <button onClick={() => onOpen(s.id)} className="text-accent hover:underline">#{s.id} {s.title}</button>
                        {s.case_id && <Link to={`/cases/${s.case_id}`} className="text-accent hover:underline">Case #{s.case_id}</Link>}
                    </li>
                ))}
            </ul>
        </div>
    );
}

/** "Filter by" shortcuts: one click turns a payload value into a filter (agent name equals test, and so on). */
function PayloadFilterLinks({ payload, onPick }: { payload: unknown; onPick: (field: string, value: string) => void }) {
    // Values worth matching exactly: short identifiers (agent, host, user, IP, rule), not timestamps or log lines.
    const pairs = payloadPaths(payload).filter(([, v]) => v !== '' && v.length <= 60 && !/^\d{4}-\d{2}-\d{2}T/.test(v)).slice(0, 16);
    if (!pairs.length) return null;
    return (
        <div className="mb-3">
            <h3 className="label-caps mb-1">Filter alerts by</h3>
            <ul className="flex flex-wrap gap-1.5">
                {pairs.map(([field, value]) => (
                    <li key={field}>
                        <button type="button" onClick={() => onPick(field, value)} title={`Show alerts where ${field} equals ${value}`}
                            className="inline-flex items-center gap-1 h-6 px-1.5 rounded-sm border border-line bg-panel text-xs hover:border-accent">
                            <span className="text-fg-3 font-mono">{shortField(field)}</span><span className="font-mono text-fg truncate max-w-[16rem]">{value}</span>
                        </button>
                    </li>
                ))}
            </ul>
        </div>
    );
}

/** Dismiss one alert or the selection. The note is optional: Enter in the empty field dismisses straight away. */
function DismissModal({ ids, onClose, onDone }: { ids: number[]; onClose: () => void; onDone: () => void }) {
    const qc = useQueryClient();
    const [note, setNote] = useState('');
    const many = ids.length > 1;
    const dismiss = useMutation({
        mutationFn: async () => {
            const reason = note.trim() || undefined;
            return many ? api.post('/alerts/bulk', { ids, action: 'dismiss', reason }) : api.post(`/alerts/${ids[0]}/dismiss`, { reason });
        },
        onSuccess: () => { qc.invalidateQueries({ queryKey: ['alerts'] }); onDone(); },
    });
    return (
        <Modal open onClose={onClose} size="md" title={many ? `Dismiss ${ids.length} alerts` : `Dismiss alert #${ids[0]}`}>
            <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); dismiss.mutate(); }}>
                <div>
                    <Label htmlFor="dismiss-note">Note (optional)</Label>
                    <Input id="dismiss-note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000}
                        placeholder="Why this is not worth a case" />
                </div>
                {dismiss.isError && <p role="alert" className="text-sm text-severity-critical">{apiErrorMessage(dismiss.error, 'Could not dismiss.')}</p>}
                <div className="flex justify-end gap-2">
                    <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
                    <Button type="submit" disabled={dismiss.isPending}>Dismiss</Button>
                </div>
            </form>
        </Modal>
    );
}

/** One alert by id (GET /alerts/{id}), wherever it sits in the list: similar-alert links open here. */
function AlertDetailModal({ alertId, onOpen, onClose }: { alertId: number; onOpen: (id: number) => void; onClose: () => void }) {
    const { data: a, isLoading, isError, error } = useQuery<Alert>({
        queryKey: ['alerts', alertId, 'detail'],
        queryFn: async () => (await api.get(`/alerts/${alertId}`)).data,
    });
    return (
        <Modal open onClose={onClose} size="xl" title={a ? `Alert #${a.id}` : `Alert #${alertId}`}>
            {isLoading ? (
                <Skeleton rows={4} />
            ) : isError || !a ? (
                <p className="text-sm text-severity-critical">{apiErrorMessage(error, 'Could not load this alert.')}</p>
            ) : (
                <div className="space-y-3">
                    <div className="flex flex-wrap items-center gap-2 text-sm">
                        <SeverityStamp severity={a.severity} />
                        <Stamp tone={alertStatusTone(a.status)}>{a.status}</Stamp>
                        <span className="font-mono text-xs text-fg-2">{a.source}</span>
                        <span className="text-xs text-fg-3">{new Date(a.created_at).toLocaleString()}</span>
                        {a.case_id && <Link to={`/cases/${a.case_id}`} className="text-xs text-accent hover:underline">Case #{a.case_id}</Link>}
                    </div>
                    <p className="font-medium text-fg">{a.title}</p>
                    {a.status === 'dismissed' && a.dismiss_reason && !a.pretriage?.action && <p className="text-xs text-fg-2">Dismissed: {a.dismiss_reason}</p>}
                    <PretriageDetails a={a} />
                    <SimilarAlerts alertId={a.id} onOpen={onOpen} />
                    <AlertRuns alertId={a.id} />
                    <pre className="text-xs text-fg-2 overflow-x-auto bg-surface p-3 rounded-sm">{JSON.stringify(a.payload, null, 2)}</pre>
                </div>
            )}
        </Modal>
    );
}

export default function AlertsList() {
    const qc = useQueryClient();
    // Filters, page and page size live in the URL so dashboard widgets can deep-link a pre-filtered view.
    const [sp, setSp] = useSearchParams();
    useRememberedFilters('alerts', ALERT_FILTER_KEYS);
    const statusFilter = sp.get('status') ?? 'pending';
    const severityFilter = sp.get('severity') ?? 'all';
    const sourceFilter = sp.get('source') ?? 'all';
    const kindFilter = sp.get('kind') ?? '';      // one kind of alert / one device: set by the dashboard's links
    const deviceFilter = sp.get('device') ?? '';
    const pretriageFilter = ['any', 'promoted', 'dismissed'].includes(sp.get('pretriage') ?? '') ? sp.get('pretriage')! : 'all';
    const conds = parseWhere(sp.get('where'));
    const receivedFrom = sp.get('from') ?? '';
    const receivedTo = sp.get('to') ?? '';
    // A relative range ("24h", "today") wins over from/to and is turned into an instant at each fetch.
    const range = RANGE_RE.test(sp.get('range') ?? '') ? sp.get('range')! : '';
    const refresh = [30, 60, 300].includes(Number(sp.get('refresh'))) ? Number(sp.get('refresh')) : 0;
    const timeActive = !!range || !!receivedFrom || !!receivedTo;
    const timeParams = (): Record<string, string> => range ? { received_from: rangeStart(range)! } : {
        ...(isoOf(receivedFrom) && { received_from: isoOf(receivedFrom)! }),
        ...(isoOf(receivedTo) && { received_before: isoOf(receivedTo)! }),
    };
    const setConds = (next: Condition[]) => { setParams({ where: next.length ? JSON.stringify(next.map((c) => [c.field, c.op, c.value])) : null }); resetView(); };
    const [showFields, setShowFields] = useState(conds.length > 0);
    const sizeParam = Number(sp.get('size'));
    const PAGE_SIZE = (PAGE_SIZES as readonly number[]).includes(sizeParam) ? sizeParam : 40;
    const page = Math.max(0, Number(sp.get('page') ?? 1) - 1 || 0);
    // Writes one or more params; 'all' (and the defaults) drop the key so URLs stay short. Any change but page returns to page 1.
    const setParams = (next: Record<string, string | number | null>) => setSp(prev => {
        const p = new URLSearchParams(prev);
        if (!('page' in next)) p.delete('page');
        for (const [k, v] of Object.entries(next)) {
            const dflt = k === 'status' ? 'pending' : k === 'size' ? '40' : k === 'page' ? '1' : 'all';
            if (v === null || String(v) === dflt) p.delete(k); else p.set(k, String(v));
        }
        return p;
    }, { replace: true });
    const setPage = (n: number) => setParams({ page: n + 1 });
    const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 }>({ key: 'created_at', dir: -1 });
    const [selected, setSelected] = useState<Set<number>>(new Set());
    const [bulkPromote, setBulkPromote] = useState(false);
    const [expanded, setExpanded] = useState<number | null>(null);
    const [promoting, setPromoting] = useState<Alert | null>(null);
    const [dismissing, setDismissing] = useState<number[] | null>(null);
    const [actionError, setActionError] = useState<string | null>(null);
    const canAct = useCanRun();  // promote/dismiss/suppress need analyst or admin
    const cols = useAlertColumns();

    // Server sort keys: 'severity' = most severe first, '-severity' = least severe first.
    const sortParam = sort.key === 'severity' ? (sort.dir === -1 ? 'severity' : '-severity') : `${sort.dir === -1 ? '-' : ''}${sort.key}`;
    const params = {
        skip: page * PAGE_SIZE, limit: PAGE_SIZE, sort: sortParam,
        ...(statusFilter !== 'all' && { status: statusFilter }),
        ...(severityFilter !== 'all' && { severity: severityFilter }),
        ...(sourceFilter !== 'all' && { source: sourceFilter }),
        ...(pretriageFilter !== 'all' && { pretriage_action: pretriageFilter }),
        ...(kindFilter && { kind: kindFilter }), ...(deviceFilter && { device: deviceFilter }),
        ...(conds.length && { where: JSON.stringify(conds) }),
    };
    const timeKey = range || `${receivedFrom}|${receivedTo}`;
    const { data: result, isLoading, isError, refetch } = useQuery({
        queryKey: ['alerts', 'list', params, timeKey],
        refetchInterval: refresh ? refresh * 1000 : false,
        queryFn: async () => {
            const r = await api.get<Alert[]>('/alerts/', { params: { ...params, ...timeParams() } });
            return { items: r.data, total: Number(r.headers['x-total-count'] ?? r.data.length) };
        },
        placeholderData: keepPreviousData,
    });
    const filtered = result?.items ?? [];
    const total = result?.total ?? 0;
    // The priority column and the pre-triage filter appear once the organization's alerts are being scored.
    const scored = pretriageFilter !== 'all' || sort.key === 'priority' || filtered.some(a => a.priority != null);
    const colSpan = FIXED_COLUMN_COUNT + cols.visibleCount + (scored ? PRETRIAGE_COLUMNS : 0);
    const { data: sources = [] } = useQuery<string[]>({
        queryKey: ['alerts', 'sources'],
        queryFn: async () => (await api.get('/alerts/sources')).data,
    });
    // Changing a filter or the sort order returns to page 1 and drops the selection.
    const resetView = () => setSelected(new Set());
    // If the current page emptied (e.g. last alert dismissed), step back to the last page that has rows.
    const lastPage = result ? Math.max(0, Math.ceil(result.total / PAGE_SIZE) - 1) : 0;
    const overshot = !!result && result.items.length === 0 && result.total > 0 && page > lastPage;
    useEffect(() => { if (overshot) setPage(lastPage); });

    const reopen = useMutation({
        mutationFn: async (id: number) => (await api.post(`/alerts/${id}/reopen`)).data,
        onMutate: () => setActionError(null),
        onSuccess: () => qc.invalidateQueries({ queryKey: ['alerts'] }),
        onError: (e) => setActionError(apiErrorMessage(e, 'Could not reopen the alert.')),
    });

    const selectedIds = filtered.filter(a => selected.has(a.id)).map(a => a.id);
    const allSelected = filtered.length > 0 && selectedIds.length === filtered.length;
    const toggle = (id: number) => setSelected(prev => {
        const next = new Set(prev);
        if (next.has(id)) next.delete(id); else next.add(id);
        return next;
    });
    const sortHeader = (key: SortKey, label: string) => (
        <button onClick={() => { setSort(s => ({ key, dir: s.key === key ? (-s.dir as 1 | -1) : -1 })); setParams({}); resetView(); }}
            // uppercase: preflight resets text-transform on buttons, so sortable headers would lose the caps.
            className="inline-flex items-center gap-1 uppercase tracking-[inherit] hover:text-fg">
            {label}{sort.key === key && (sort.dir === -1 ? <ChevronDown size={12} /> : <ChevronUp size={12} />)}
        </button>
    );
    // The open alert lives in the URL (?alert=12), so a link to an alert opens it and the address can be shared.
    const viewing = /^\d+$/.test(sp.get('alert') ?? '') ? Number(sp.get('alert')) : null;
    const setViewing = (id: number | null) => setSp(prev => {
        const p = new URLSearchParams(prev);
        if (id === null) p.delete('alert'); else p.set('alert', String(id));
        return p;
    });
    const openAlert = setViewing;

    const filtersActive = statusFilter !== 'pending' || severityFilter !== 'all' || sourceFilter !== 'all'
        || pretriageFilter !== 'all' || !!kindFilter || !!deviceFilter || conds.length > 0 || timeActive;
    const clearFilters = () => { setParams({ status: null, severity: null, source: null, pretriage: null, kind: null, device: null, where: null, from: null, to: null, range: null }); resetView(); };
    const addCond = (c: Condition) => {
        if (conds.length < MAX_CONDITIONS && !conds.some((x) => x.field === c.field && x.op === c.op && x.value === c.value)) setConds([...conds, c]);
    };
    // Field suggestions: payload paths seen in recent alerts of the selected source.
    const { data: knownFields = [] } = useQuery({
        queryKey: ['alerts', 'fields', sourceFilter], enabled: showFields, staleTime: 60_000,
        queryFn: async () => (await api.get('/alerts/fields', { params: sourceFilter !== 'all' ? { source: sourceFilter } : {} })).data as { field: string }[],
    });
    const suppressLink = (id: number) => (
        <Link to={`/alerts/suppressions?from_alert=${id}`} title="Create a suppression rule pre-filled from this alert"
            aria-label="Suppress similar alerts" className={buttonClass('ghost', 'sm')}><BellOff size={12} aria-hidden /><span className="sm:hidden 2xl:inline">Suppress similar</span></Link>
    );

    // Viewers see the linked case only; promote, dismiss and suppress need analyst or admin.
    const rowActions = (a: Alert) => !canAct ? (
        a.case_id ? <Link to={`/cases/${a.case_id}`} className="text-xs text-accent hover:underline">Case #{a.case_id}</Link>
            : <span className="text-xs text-fg-3">—</span>
    ) : a.status === 'pending' ? (
        <div className="flex flex-wrap sm:flex-nowrap items-center gap-1">
            <Button size="sm" onClick={() => setPromoting(a)}><CheckCircle size={12} aria-hidden />Promote</Button>
            <Button size="sm" variant="ghost" onClick={() => setDismissing([a.id])} aria-label="Dismiss" title="Dismiss, with an optional note"><X size={12} aria-hidden /><span className={cn(scored && 'sm:hidden 2xl:inline')}>Dismiss</span></Button>
            {suppressLink(a.id)}
        </div>
    ) : a.case_id ? (
        <Link to={`/cases/${a.case_id}`} className="text-xs text-accent hover:underline">Case #{a.case_id}</Link>
    ) : (
        <div className="flex flex-wrap sm:flex-nowrap items-center gap-1">
            {a.status === 'dismissed' && (
                <Button size="sm" variant="ghost" title="Put the alert back in the queue as pending"
                    disabled={reopen.isPending && reopen.variables === a.id} onClick={() => reopen.mutate(a.id)}><RotateCcw size={12} aria-hidden />Reopen</Button>
            )}
            {!a.suppression_rule_id && suppressLink(a.id)}
        </div>
    );

    return (
        <div className="p-4 space-y-4">
            <div className="flex flex-wrap items-center gap-2">
                <p className="mr-auto text-sm text-fg-3 num">{isLoading ? '\u00a0' : total === 0 ? '0 alerts' : `Showing ${(page * PAGE_SIZE + 1).toLocaleString()}–${(page * PAGE_SIZE + filtered.length).toLocaleString()} of ${total.toLocaleString()} alerts`}</p>
                <Select inputSize="sm" className="w-auto" aria-label="Source" value={sourceFilter} onChange={e => { setParams({ source: e.target.value }); resetView(); }}>
                    <option value="all">All sources</option>
                    {sources.map(s => <option key={s} value={s}>{s}</option>)}
                </Select>
                <Select inputSize="sm" className="w-auto" aria-label="Severity" value={severityFilter} onChange={e => { setParams({ severity: e.target.value }); resetView(); }}>
                    <option value="all">All severities</option>
                    {SEVERITIES.map(s => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
                </Select>
                <Select inputSize="sm" className="w-auto" aria-label="Status" value={statusFilter} onChange={e => { setParams({ status: e.target.value }); resetView(); }}>
                    <option value="all">All statuses</option>
                    <option value="pending">Pending</option>
                    <option value="promoted">Promoted</option>
                    <option value="dismissed">Dismissed</option>
                </Select>
                {scored && (
                    <Select inputSize="sm" className="w-auto" aria-label="Handled by pre-triage" value={pretriageFilter} onChange={e => { setParams({ pretriage: e.target.value }); resetView(); }}>
                        <option value="all">Any handling</option>
                        <option value="any">Handled by pre-triage</option>
                        <option value="promoted">Promoted by pre-triage</option>
                        <option value="dismissed">Dismissed by pre-triage</option>
                    </Select>
                )}
                <TimeRangePicker value={{ range, from: receivedFrom, to: receivedTo }} refresh={refresh}
                    onChange={(v) => { setParams({ range: v.range || null, from: v.from || null, to: v.to || null }); resetView(); }}
                    onRefresh={(n) => setParams({ refresh: n || null, page: page + 1 })} />
                <Button size="sm" variant={showFields ? 'secondary' : 'ghost'} aria-expanded={showFields} aria-controls="alert-field-filters"
                    onClick={() => setShowFields((v) => !v)}><ListFilter size={13} aria-hidden />Field filters</Button>
                <ColumnsMenu cols={cols} />
            </div>

            {showFields && (
                <section id="alert-field-filters" aria-label="Field filters" className="space-y-3 border-b border-line pb-4">
                    <ConditionAdder fields={knownFields.map((f) => f.field)} onAdd={addCond}
                        scopeKey={`${statusFilter}|${severityFilter}|${sourceFilter}|${timeKey}`}
                        scope={() => ({
                            ...(statusFilter !== 'all' && { status: statusFilter }), ...(severityFilter !== 'all' && { severity: severityFilter }),
                            ...(sourceFilter !== 'all' && { source: sourceFilter }), ...timeParams(),
                        })} />
                    <p className="text-xs text-fg-3">Value suggestions come from every stored alert that matches the source, severity, status and time range above, with how many alerts have each value.</p>
                </section>
            )}

            {(conds.length > 0 || timeActive || !!kindFilter || !!deviceFilter) && (
                <ul aria-label="Active field filters" className="flex flex-wrap items-center gap-1.5">
                    {([['kind', 'Kind of alert', kindFilter.replace(/^[^|]*\|/, '')], ['device', 'Device', deviceFilter]] as const).filter(([, , v]) => v).map(([key, label, v]) => (
                        <li key={key}><button type="button" onClick={() => { setParams({ [key]: null }); resetView(); }} aria-label={`Remove filter: ${label}`}
                            className="inline-flex items-center gap-1 h-7 px-2 rounded-sm border border-accent/40 bg-accent/10 text-xs text-fg hover:border-accent">
                            {label}: <span className="font-mono truncate max-w-[24rem]">{v}</span><X size={12} aria-hidden />
                        </button></li>
                    ))}
                    {conds.map((c, i) => (
                        <li key={`${c.field}|${c.op}|${c.value}`}>
                            <button type="button" onClick={() => setConds(conds.filter((_, j) => j !== i))} aria-label={`Remove filter: ${describe(c)}`}
                                className="inline-flex items-center gap-1 h-7 px-2 rounded-sm border border-accent/40 bg-accent/10 text-xs text-fg hover:border-accent">
                                <span className="font-mono">{shortField(c.field)}</span> {opLabel(c.op)} <span className="font-mono">{c.value}</span>
                                <X size={12} aria-hidden />
                            </button>
                        </li>
                    ))}
                    {timeActive && (
                        <li><button type="button" onClick={() => { setParams({ from: null, to: null, range: null }); resetView(); }} aria-label="Remove filter: received time"
                            className="inline-flex items-center gap-1 h-7 px-2 rounded-sm border border-accent/40 bg-accent/10 text-xs text-fg hover:border-accent">
                            Received: {range ? rangeLabel(range) : absoluteLabel(receivedFrom, receivedTo)}<X size={12} aria-hidden />
                        </button></li>
                    )}
                </ul>
            )}

            {canAct && selectedIds.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 px-3 py-2 rounded-md border border-line bg-raised text-sm">
                    <span className="text-fg-2 num">{selectedIds.length} selected</span>
                    <Button size="sm" onClick={() => setBulkPromote(true)}><CheckCircle size={12} aria-hidden />Promote selected…</Button>
                    <Button size="sm" variant="secondary" onClick={() => setDismissing(selectedIds)}><X size={12} aria-hidden />Dismiss selected…</Button>
                    <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setSelected(new Set())}>Clear</Button>
                </div>
            )}

            {actionError && (
                <p role="alert" className="flex items-center gap-2 text-sm text-severity-critical">
                    {actionError}
                    <button type="button" onClick={() => setActionError(null)} aria-label="Dismiss error" className="text-fg-3 hover:text-fg"><X size={14} /></button>
                </p>
            )}

            {isError ? <ErrorState message="Could not load alerts." onRetry={() => refetch()} /> : isLoading ? <Skeleton rows={8} /> : (
            <div className="-mx-4 overflow-x-auto border-y border-line">
                <table className="w-full text-sm text-left">
                    <thead className="border-b border-line bg-surface">
                        <tr className="label-caps">
                            <th className="px-3 py-2 w-8">
                                {canAct && <input type="checkbox" aria-label="Select all" checked={allSelected}
                                    onChange={() => setSelected(allSelected ? new Set() : new Set(filtered.map(a => a.id)))} />}
                            </th>
                            <th className="px-3 py-2 w-8"><span className="sr-only">Details</span></th>
                            <th className="pl-1 pr-2 py-2 w-16">ID</th>
                            {scored && <>
                                <th className="hidden sm:table-cell pl-3 pr-2 py-2 w-20">{sortHeader('priority', 'Priority')}</th>
                                <th className="hidden sm:table-cell px-2 py-2 w-28">Verdict</th>
                                <th className="hidden sm:table-cell px-2 py-2 w-24" title="How sure pre-triage is of the verdict, 0 to 100">Confidence</th>
                            </>}
                            {cols.isVisible('severity') && <th className="hidden sm:table-cell px-3 py-2 w-28">{sortHeader('severity', 'Severity')}</th>}
                            {/* Below sm the title needs the width: source hides here and shows in the expanded details instead. */}
                            {cols.isVisible('source') && <th className={cn('hidden sm:table-cell px-3 py-2', scored ? 'w-28' : 'w-40')}>Source</th>}
                            <th className={cn('px-3 py-2', scored ? 'sm:min-w-48' : 'sm:min-w-56')}>Title</th>
                            {cols.isVisible('status') && <th className="hidden sm:table-cell px-3 py-2 w-28">Status</th>}
                            {cols.isVisible('created_at') && <th className={cn('hidden sm:table-cell px-3 py-2', scored ? 'w-32' : 'w-40')}>{sortHeader('created_at', 'Received')}</th>}
                            <th className="hidden sm:table-cell px-3 py-2 w-56 2xl:w-72">Actions</th>
                        </tr>
                    </thead>
                    <tbody className="divide-y divide-line">
                        {filtered.length === 0 ? (
                            <tr><td colSpan={colSpan}>
                                {filtersActive
                                    ? <EmptyState title="No alerts match these filters" action={<Button size="sm" variant="secondary" onClick={clearFilters}>Clear filters</Button>} />
                                    : <EmptyState title="No pending alerts" body="Alerts sent to your webhooks land here for triage." />}
                            </td></tr>
                        ) : filtered.map(a => (
                            <Fragment key={a.id}>
                                <tr className="group hover:bg-raised">
                                    <td className="px-3 py-2.5">
                                        {canAct && <input type="checkbox" aria-label={`Select alert ${a.id}`} checked={selected.has(a.id)} onChange={() => toggle(a.id)} />}
                                    </td>
                                    <td className="px-3 py-2.5">
                                        <button onClick={() => setExpanded(expanded === a.id ? null : a.id)} className="text-muted hover:text-fg-2"
                                            aria-expanded={expanded === a.id} aria-label={`${expanded === a.id ? 'Hide' : 'Show'} details for alert ${a.id}`}>
                                            {expanded === a.id ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
                                        </button>
                                    </td>
                                    <td className="pl-1 pr-2 py-2.5">
                                        <Link to={`/alerts?alert=${a.id}`} onClick={(e) => { e.preventDefault(); openAlert(a.id); }}
                                            title="Open this alert" className="num text-xs text-fg-2 hover:text-accent hover:underline">#{a.id}</Link>
                                    </td>
                                    {scored && <>
                                        <td className="hidden sm:table-cell pl-3 pr-2 py-2.5 num text-sm text-fg" title={a.pretriage?.reasons?.join('\n')}>
                                            {a.priority ?? <span className="text-fg-3">—</span>}
                                        </td>
                                        <td className="hidden sm:table-cell px-2 py-2.5">
                                            {a.pretriage?.verdict ? <Stamp tone={verdictTone(a.pretriage.verdict)}>{a.pretriage.verdict}</Stamp> : <span className="text-xs text-fg-3">{a.priority == null ? '—' : 'not rated'}</span>}
                                        </td>
                                        <td className="hidden sm:table-cell px-2 py-2.5 num text-sm text-fg-2">
                                            {a.pretriage?.verdict ? a.pretriage.confidence : <span className="text-fg-3">—</span>}
                                        </td>
                                    </>}
                                    {cols.isVisible('severity') && <td className="hidden sm:table-cell px-3 py-2.5"><SeverityStamp severity={a.severity} /></td>}
                                    {cols.isVisible('source') && <td className="hidden sm:table-cell px-3 py-2.5"><span className="text-xs text-fg-2">{a.source}</span></td>}
                                    <td className="px-3 py-2.5 font-medium text-fg">
                                        {/* Phones: severity rides above the title instead of taking a column. */}
                                        <span className="sm:hidden mb-1.5 flex flex-wrap items-center gap-1.5">
                                            <SeverityStamp severity={a.severity} />
                                            {a.pretriage?.verdict && <Stamp tone={verdictTone(a.pretriage.verdict)}>{a.pretriage.verdict}</Stamp>}
                                            {a.priority != null && <span className="num text-xs font-normal text-fg-3">priority {a.priority}</span>}
                                        </span>
                                        <span className="block sm:inline">{a.title}</span>
                                        {a.suppression_rule_id && (
                                            <Link to="/alerts/suppressions" title="Dismissed at ingest by a suppression rule"
                                                className="ml-1.5 text-xs font-normal text-muted hover:text-fg-2">rule #{a.suppression_rule_id}</Link>
                                        )}
                                        {a.pretriage?.action && <span className="ml-1.5 text-xs font-normal text-muted">{a.pretriage.action} by pre-triage</span>}
                                        {/* Phones: the actions column would scroll off-screen, so actions sit under the title. */}
                                        <div className="sm:hidden mt-2 font-normal">{rowActions(a)}</div>
                                    </td>
                                    {cols.isVisible('status') && <td className="hidden sm:table-cell px-3 py-2.5"><Stamp tone={alertStatusTone(a.status)}>{a.status}</Stamp></td>}
                                    {cols.isVisible('created_at') && <td className="hidden sm:table-cell px-3 py-2.5 text-fg-3 text-xs whitespace-nowrap num" title={new Date(a.created_at).toLocaleString()}>{received(a.created_at, scored)}</td>}
                                    <td className="hidden sm:table-cell px-3 py-2.5">{rowActions(a)}</td>
                                </tr>
                                {expanded === a.id && (
                                    <tr><td colSpan={colSpan} className="px-4 py-3 bg-surface">
                                        <PretriageDetails a={a} />
                                        {a.status === 'dismissed' && a.dismiss_reason && !a.pretriage?.action && <p className="mb-3 text-xs text-fg-2">Dismissed: {a.dismiss_reason}</p>}
                                        <SimilarAlerts alertId={a.id} onOpen={openAlert} />
                                        <AlertRuns alertId={a.id} />
                                        <p className="sm:hidden mb-2 text-xs text-fg-3">Source: <span className="text-fg-2">{a.source}</span></p>
                                        <PayloadFilterLinks payload={a.payload} onPick={(field, value) => { addCond({ field, op: 'equals', value }); setShowFields(true); }} />
                                        <pre className="text-xs text-fg-2 overflow-x-auto">{JSON.stringify(a.payload, null, 2)}</pre>
                                    </td></tr>
                                )}
                            </Fragment>
                        ))}
                    </tbody>
                </table>
            </div>
            )}

            {total > PAGE_SIZES[0] && (
                <nav aria-label="Pagination" className="flex flex-wrap items-center justify-end gap-2 text-sm text-fg-3">
                    <label className="mr-auto inline-flex items-center gap-2">Per page
                        <Select inputSize="sm" className="w-auto" value={PAGE_SIZE} onChange={e => { setParams({ size: e.target.value }); resetView(); }}>
                            {PAGE_SIZES.map(n => <option key={n} value={n}>{n}</option>)}
                        </Select>
                    </label>
                    <span className="num">Page {page + 1} of {Math.max(1, Math.ceil(total / PAGE_SIZE))}</span>
                    <Button size="sm" variant="secondary" disabled={page === 0} onClick={() => { setPage(page - 1); resetView(); }}><ChevronLeft size={12} aria-hidden />Prev</Button>
                    <Button size="sm" variant="secondary" disabled={(page + 1) * PAGE_SIZE >= total} onClick={() => { setPage(page + 1); resetView(); }}>Next<ChevronRight size={12} aria-hidden /></Button>
                </nav>
            )}

            {viewing !== null && <AlertDetailModal alertId={viewing} onOpen={setViewing} onClose={() => setViewing(null)} />}
            {promoting && <PromoteAlertModal alert={promoting} onClose={() => setPromoting(null)} />}
            {dismissing && <DismissModal ids={dismissing} onClose={() => setDismissing(null)}
                onDone={() => { if (dismissing.length > 1) setSelected(new Set()); setDismissing(null); }} />}
            {bulkPromote && selectedIds.length > 0 && (
                <PromoteAlertModal alert={filtered.find(a => a.id === selectedIds[0])!} ids={selectedIds}
                    onClose={() => setBulkPromote(false)} />
            )}
        </div>
    );
}
