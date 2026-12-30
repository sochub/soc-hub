const dots = (s: string) => s.replace(/(?<!\[)\.(?!\])/g, '[.]'); // leaves an already defanged [.] alone
const hxxp = (s: string) => s.replace(/http(s?):\/\//gi, (_, tls: string) => `hxxp${tls.toLowerCase()}://`); // also a link inside a redirect

/**
 * The value written so that nothing turns it into a link, as in the PDF report (backend/app/reports/defang.py).
 * A type or value with nothing to defang (hashes, usernames) comes back unchanged.
 */
export function defang(value: string, type: string): string {
    const t = type.toLowerCase();
    const url = /^(\w[\w+.-]*):\/\/([^/]*)(.*)$/s.exec(value);
    if (url) { // whatever the type says: an "other" artifact can hold a link too
        const [, scheme, host, path] = url;
        const safe = host.startsWith('[') ? host.replace(/^\[[^\]]*\]?/, (ip) => ip.replace(/:/g, '[:]')) : dots(host);
        return hxxp(`${scheme}://${safe}${path}`);
    }
    if (['url', 'domain', 'hostname', 'fqdn'].includes(t)) return dots(value);
    if (['ip', 'ip_address', 'ipv4', 'ipv6'].includes(t)) {
        if (/:.*:/.test(value)) return value.replace(/:/g, '[:]');
        return value.replace(/(?<!\[)\.(?=[^.]*$)(?!\])/, '[.]');
    }
    if (t === 'email') return value.replace(/^([^@[]*)@(.*)$/s, (_, local: string, domain: string) => `${local}[@]${dots(domain)}`);
    return value;
}
