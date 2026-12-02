import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';

/** Root cause and avoidable (how it was found is the case's source): optional on every case, asked for when it is resolved or closed. */
export interface Closure { root_cause: string; root_cause_detail: string; avoidable: string; prevention: string }
export const CLOSURE_KEYS = ['root_cause', 'root_cause_detail', 'avoidable', 'prevention'] as const;
type Source = Partial<Record<keyof Closure, string | null>> | null | undefined;

export const closureOf = (c: Source): Closure =>
    Object.fromEntries(CLOSURE_KEYS.map((k) => [k, c?.[k] ?? ''])) as unknown as Closure;
/** The PUT body: an empty field is sent as null, which clears it. */
export const closurePayload = (v: Closure) =>
    Object.fromEntries(CLOSURE_KEYS.map((k) => [k, v[k].trim() || null])) as Record<keyof Closure, string | null>;
export const closureLabel = (v: string) => { const s = v.replace(/_/g, ' '); return s.charAt(0).toUpperCase() + s.slice(1); };

interface Options { avoidable: string[]; root_causes: string[] }
/** How a case was found: the choices for its source. Cases made by integrations carry the tool's own name. */
export const CASE_SOURCES: [string, string][] = [
    ['user-reported', 'User reported'], ['siem', 'SIEM'], ['email', 'Email'], ['phone', 'Phone'],
    ['threat-hunt', 'Threat hunt'], ['third-party', 'Third party'], ['other', 'Other'],
];

/** "threat-hunt" -> "Threat hunt"; a source an integration wrote ("EDR") is shown as it is. */
export const sourceLabel = (v: string) => CASE_SOURCES.find(([value]) => value === v.toLowerCase())?.[1] ?? v;

export function useClosureOptions(enabled = true) {
    return useQuery({
        queryKey: ['closure-options'], enabled, staleTime: 5 * 60 * 1000,
        queryFn: async () => (await api.get('/cases/closure-options')).data as Options,
    });
}
