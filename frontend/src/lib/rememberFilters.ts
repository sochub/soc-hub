import { useEffect, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';

const PREFIX = 'filters:';

/** Pure half of the hook, so it can be checked without a browser: what to do with the address and the stored value.
 *  - 'restore': the page was opened without filters and some were remembered: put them back in the address.
 *  - otherwise the address is the truth: remember its filters (`save` is '' when there are none). */
export function rememberStep(keys: readonly string[], current: URLSearchParams, stored: string | null, first: boolean):
    { restore: [string, string][] } | { save: string } {
    const mine = new URLSearchParams();
    for (const k of keys) { const v = current.get(k); if (v !== null) mine.set(k, v); }
    const now = mine.toString();
    if (first && !now && stored) {
        const back = [...new URLSearchParams(stored)].filter(([k]) => keys.includes(k));
        if (back.length) return { restore: back };
    }
    return { save: now };
}

/** Remember a list's filters in this browser: opening the page without filter parameters (the sidebar link) brings
 *  the last ones back. Filters in the address always win, so shared links and drill-down links work as before, and
 *  clearing the filters on the page forgets them.
 *  ponytail: the page renders once unfiltered before the restore lands (one extra request). Per browser, not per
 *  account: forgetFilters() runs on sign-out and on switching organization. Server-side saved views if people
 *  want them on every device. */
export function useRememberedFilters(name: string, keys: readonly string[]) {
    const [sp, setSp] = useSearchParams();
    const first = useRef(true);
    const query = sp.toString();
    useEffect(() => {
        const key = PREFIX + name;
        try {
            const step = rememberStep(keys, new URLSearchParams(query), localStorage.getItem(key), first.current);
            first.current = false;
            if ('restore' in step) {
                setSp((p) => { step.restore.forEach(([k, v]) => p.set(k, v)); return p; }, { replace: true });
            } else if (step.save) localStorage.setItem(key, step.save);
            else localStorage.removeItem(key);
        } catch { /* storage blocked: filters just are not remembered */ }
        // keys is a constant list per page
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [name, query]);
}

/** Drop every remembered filter: the next person (or organization) has other owners, tags and sources. */
export function forgetFilters() {
    try {
        Object.keys(localStorage).filter((k) => k.startsWith(PREFIX)).forEach((k) => localStorage.removeItem(k));
    } catch { /* storage blocked */ }
}
