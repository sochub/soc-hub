/** A central list of ignored indicators, as an organization or (with `subscribers`) a super admin sees it. */
export interface IgnoredList {
    id: number; name: string; description: string | null; shared: boolean;
    /** Organizations get author and author_organization only when show_author is on; super admins always. */
    show_author: boolean; author: string | null; author_organization: string | null;
    entries: number; expired: number; subscribed: boolean; subscribers: number | null;
}

/** "By Robin Example, Org Nord"; null when neither is known. */
export const byline = (l: IgnoredList) => {
    const who = [l.author, l.author_organization].filter(Boolean).join(', ');
    return who ? `By ${who}` : null;
};

/** A refused field arrives as a list of messages, everything else as a sentence. */
export const apiError = (err: unknown, fallback: string) => {
    const d = (err as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail;
    if (typeof d === 'string') return d;
    const msg = Array.isArray(d) ? (d[0] as { msg?: unknown } | undefined)?.msg : null;
    return typeof msg === 'string' ? msg.replace(/^Value error, /, '') : fallback;
};
