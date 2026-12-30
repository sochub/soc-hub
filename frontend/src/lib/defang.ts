const dots = (s: string) => s.replaceAll('.', '[.]');
const colons = (s: string) => s.replaceAll(':', '[:]');

/** The value with its dots and scheme defanged by type. Keep in step with backend/app/reports/defang.py. */
export function defang(value: string, type: string): string {
    const t = type.toLowerCase();
    if (t === 'url') {
        const v = value.replace(/^http(s?)/i, (_, s: string) => `hxxp${s.toLowerCase()}`);
        const sep = v.indexOf('://');
        if (sep < 0) return dots(v);
        const rest = v.slice(sep + 3);
        const slash = rest.indexOf('/');
        const host = slash < 0 ? rest : rest.slice(0, slash);
        const path = slash < 0 ? '' : rest.slice(slash);
        const end = host.startsWith('[') ? (host.includes(']') ? host.indexOf(']') + 1 : host.length) : 0; // IPv6
        return v.slice(0, sep + 3) + (end ? colons(host.slice(0, end)) + host.slice(end) : dots(host)) + path;
    }
    if (['domain', 'hostname', 'fqdn'].includes(t)) return dots(value);
    if (['ip', 'ip_address', 'ipv4', 'ipv6'].includes(t)) {
        if (value.includes(':')) return colons(value);
        const last = value.lastIndexOf('.');
        return last < 0 ? value : `${value.slice(0, last)}[.]${value.slice(last + 1)}`;
    }
    if (t === 'email') {
        const at = value.indexOf('@');
        return at < 0 ? value : `${value.slice(0, at)}[@]${dots(value.slice(at + 1))}`;
    }
    return value;
}
