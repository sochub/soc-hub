import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';

/** How it was found, root cause, avoidable: optional on every case, asked for when it is resolved or closed. */
export interface Closure { found_by: string; root_cause: string; root_cause_detail: string; avoidable: string; prevention: string }
export const CLOSURE_KEYS = ['found_by', 'root_cause', 'root_cause_detail', 'avoidable', 'prevention'] as const;
type Source = Partial<Record<keyof Closure, string | null>> | null | undefined;

export const closureOf = (c: Source): Closure =>
    Object.fromEntries(CLOSURE_KEYS.map((k) => [k, c?.[k] ?? ''])) as unknown as Closure;
/** The PUT body: an empty field is sent as null, which clears it. */
export const closurePayload = (v: Closure) =>
    Object.fromEntries(CLOSURE_KEYS.map((k) => [k, v[k].trim() || null])) as Record<keyof Closure, string | null>;
export const closureLabel = (v: string) => { const s = v.replace(/_/g, ' '); return s.charAt(0).toUpperCase() + s.slice(1); };

interface Options { found_by: string[]; avoidable: string[]; root_causes: string[] }
export function useClosureOptions(enabled = true) {
    return useQuery({
        queryKey: ['closure-options'], enabled, staleTime: 5 * 60 * 1000,
        queryFn: async () => (await api.get('/cases/closure-options')).data as Options,
    });
}
