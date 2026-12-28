/** Where an alert can be opened in the product that raised it.
 *
 *  Payloads are untrusted and often hold the attacker's own URLs (a phishing link, a payload download), so a link is only
 *  taken from the field a product documents for it, and only when it points at that product's own host. */
type Rule = {
    product: string;
    /** Path of the link inside the payload. */
    path: string[];
    /** Hosts the link may point to (the host itself or a subdomain). Absent when any host is possible: then `source` is required. */
    hosts?: string[];
    /** Only for alerts of this source: the field is too common, or the host says too little. */
    source?: string;
    /** Path of the product's name inside the payload, for a source that passes on other products' findings. */
    productPath?: string[];
};

const RULES: Rule[] = [
    { product: 'CrowdStrike', path: ['falcon_host_link'], hosts: ['crowdstrike.com'] },
    { product: 'Defender', path: ['alertWebUrl'], hosts: ['security.microsoft.com', 'security.microsoft.us'] },
    { product: 'Sentinel', path: ['properties', 'incidentUrl'], hosts: ['portal.azure.com', 'portal.azure.us', 'security.microsoft.com'] },
    { product: 'GitHub', path: ['html_url'], hosts: ['github.com'], source: 'github' },
    { product: 'Cloudflare', path: ['resolve_link'], hosts: ['dash.cloudflare.com'] },
    { product: 'Google Admin', path: ['securityInvestigationToolLink'], hosts: ['admin.google.com'] },
    { product: 'Proofpoint', path: ['threatsInfoMap', '0', 'threatUrl'], hosts: ['threatinsight.proofpoint.com'] },
    { product: 'Proofpoint', path: ['threatURL'], hosts: ['threatinsight.proofpoint.com'] },
    { product: 'Wazuh', path: ['wazuh_url'], source: 'wazuh' },
    { product: 'Security Hub', path: ['SourceUrl'], source: 'aws-securityhub', productPath: ['ProductName'] },
];

/** `raw` is the URL exactly as the payload spells it. */
export type SourceLink = { product: string; href: string; host: string; raw: string };

function at(value: unknown, path: string[]): unknown {
    return path.reduce<unknown>((v, k) => (v && typeof v === 'object' && Object.hasOwn(v, k) ? (v as Record<string, unknown>)[k] : undefined), value);
}

export function alertSourceLink(alert: { source: string; payload: unknown }): SourceLink | null {
    for (const r of RULES) {
        if (r.source && alert.source !== r.source) continue;
        const raw = at(alert.payload, r.path);
        if (typeof raw !== 'string') continue;
        let url: URL;
        try { url = new URL(raw); } catch { continue; }
        if (url.protocol !== 'https:' || url.username || url.password) continue;
        if (r.hosts && !r.hosts.some((h) => url.hostname === h || url.hostname.endsWith(`.${h}`))) continue;
        const name = r.productPath && at(alert.payload, r.productPath);
        return { product: typeof name === 'string' && name.trim() && name.length <= 40 ? name.trim() : r.product, href: url.href, host: url.hostname, raw };
    }
    return null;
}
