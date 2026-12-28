export interface Option { key: string; label: string; type: 'select' | 'number' | 'text' | 'textarea' | 'multiselect'; choices: [string, string][]; default: unknown }
export interface WidgetSpec { type: string; title: string; category: string; about: string; options: Option[]; width: 'full' | 'half' }
export interface Widget { id: string; type: string; width: 'full' | 'half'; title?: string; config: Record<string, unknown> }
export interface Report { id: number; name: string; description: string | null; widgets: Widget[]; period: Period; updated_at: string | null }
export type Format = 'count' | 'percent' | 'duration';
export type WidgetData =
    | { kind: 'number'; value: number | null; previous: number | null; format: Format; better: 'up' | 'down' | null; note: string; metric: string | null }
    | { kind: 'bars'; style: 'bar' | 'pie'; rows: { label: string; value: number }[]; note?: string }
    | { kind: 'series'; labels: string[]; series: { name: string; values: (number | null)[] }[]; format: Format; better?: 'up' | 'down' | null; note?: string }
    | { kind: 'table'; columns: string[]; rows: (string | number | null)[][]; case_ids?: (number | null)[]; alert_ids?: (number | null)[]; metrics?: (string | null)[]; note?: string }
    | { kind: 'matrix'; columns: MatrixColumn[]; briefs_matched: boolean; note?: string }
    | { kind: 'static' } | { kind: 'error'; message: string };
export interface MatrixCell { id: string; name: string; cases: number; briefs: number; metric: string }
export interface MatrixColumn extends MatrixCell { key: string; events: number; techniques: MatrixCell[] }

export type Period = 'last_month' | 'this_month' | 'last_quarter' | 'this_quarter' | 'last_7_days' | 'last_30_days' | 'custom';
export const PERIODS: [Period, string][] = [
    ['last_month', 'Last month'], ['this_month', 'This month'], ['last_quarter', 'Last quarter'], ['this_quarter', 'This quarter'],
    ['last_7_days', 'Last 7 days'], ['last_30_days', 'Last 30 days'], ['custom', 'Custom dates'],
];
// UTC calendar dates: the backend reads the range as whole UTC days.
const ymd = (d: Date) => d.toISOString().slice(0, 10);
const utc = (y: number, m: number, d: number) => new Date(Date.UTC(y, m, d));
export function periodRange(p: Exclude<Period, 'custom'>, now = new Date()): [string, string] {
    const y = now.getUTCFullYear(), m = now.getUTCMonth(), q = Math.floor(m / 3) * 3;
    const back = (days: number) => ymd(new Date(now.getTime() - days * 86_400_000));
    if (p === 'last_month') return [ymd(utc(y, m - 1, 1)), ymd(utc(y, m, 0))];
    if (p === 'this_month') return [ymd(utc(y, m, 1)), ymd(now)];
    if (p === 'last_quarter') return [ymd(utc(y, q - 3, 1)), ymd(utc(y, q, 0))];
    if (p === 'this_quarter') return [ymd(utc(y, q, 1)), ymd(now)];
    return [back(p === 'last_7_days' ? 6 : 29), ymd(now)];
}
