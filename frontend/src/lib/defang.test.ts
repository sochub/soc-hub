// Runnable check: npx tsx src/lib/defang.test.ts
import assert from 'node:assert/strict';
import { defang } from './defang';

// The cases of backend/tests/test_report_helpers.py, so a copied value reads as in the report.
for (const [value, type, want] of [
    ['http://evil.com/a.b', 'url', 'hxxp://evil[.]com/a.b'],
    ['https://x.y.com', 'url', 'hxxps://x[.]y[.]com'],
    ['HTTPS://Evil.com/a', 'url', 'hxxps://Evil[.]com/a'],
    ['http://[2001:db8::1]/x', 'url', 'hxxp://[2001[:]db8[:][:]1]/x'],
    ['evil.com/a', 'url', 'evil[.]com/a'],
    ['evil.co.uk', 'domain', 'evil[.]co[.]uk'],
    ['a.evil.com', 'hostname', 'a[.]evil[.]com'],
    ['a.evil.com', 'fqdn', 'a[.]evil[.]com'],
    ['1.2.3.4', 'ip_address', '1.2.3[.]4'],
    ['1.2.3.4', 'ipv4', '1.2.3[.]4'],
    ['2001:db8::1', 'ip', '2001[:]db8[:][:]1'],
    ['::1', 'ipv6', '[:][:]1'],
    ['a.b@evil.com', 'email', 'a.b[@]evil[.]com'],
    // nothing to defang
    ['d41d8cd98f00b204e9800998ecf8427e', 'file_hash', 'd41d8cd98f00b204e9800998ecf8427e'],
    ['j.doe', 'username', 'j.doe'],
    ['WS-FIN-014', 'hostname', 'WS-FIN-014'],
    ['', 'url', ''],
]) assert.equal(defang(value, type), want);
console.log('ok');
