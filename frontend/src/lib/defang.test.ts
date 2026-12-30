// Runnable check: npx tsx src/lib/defang.test.ts
import assert from 'node:assert/strict';
import { defang } from './defang';

// the same results as the report (backend/tests/test_report_helpers.py)
assert.equal(defang('HTTPS://Evil.com/a.b', 'url'), 'hxxps://Evil[.]com/a.b');
assert.equal(defang('http://[2001:db8::1]:8080/x', 'url'), 'hxxp://[2001[:]db8[:][:]1]:8080/x');
assert.equal(defang('evil.com/a', 'url'), 'evil[.]com/a');
assert.equal(defang('a.evil.com', 'domain'), 'a[.]evil[.]com');
assert.equal(defang('1.2.3.4', 'ip'), '1.2.3[.]4');
assert.equal(defang('::1', 'ipv6'), '[:][:]1');
assert.equal(defang('bob.b@evil.co.uk', 'email'), 'bob.b[@]evil[.]co[.]uk');
// a port is not IPv6
assert.equal(defang('1.2.3.4:443', 'ip'), '1.2.3[.]4:443');
// a link stored under another type
assert.equal(defang('https://evil.com/x', 'other'), 'hxxps://evil[.]com/x');
assert.equal(defang('http://evil.com', 'domain'), 'hxxp://evil[.]com');
// the host a "user@" trick hides
assert.equal(defang('https://bank.com@evil.com/x', 'url'), 'hxxps://bank[.]com@evil[.]com/x');
// a redirect carries a second link
assert.equal(defang('https://evil.com/r?u=http://drop.com/a', 'url'), 'hxxps://evil[.]com/r?u=hxxp://drop.com/a');
// already defanged values do not change again
for (const [v, t] of [['hxxps://evil[.]com/x', 'url'], ['evil[.]com', 'domain'], ['1.2.3[.]4', 'ip'], ['a[@]evil[.]com', 'email']])
    assert.equal(defang(v, t), v);
// nothing to defang
for (const [v, t] of [['9f86d081884c7d65', 'file_hash'], ['j.doe', 'username'], ['v1.2', 'my_custom_type'], ['', 'url']])
    assert.equal(defang(v, t), v);
// long input stays fast
const start = Date.now();
for (const [v, t] of [['.'.repeat(200_000), 'domain'], ['.'.repeat(200_000), 'ip'], ['a'.repeat(200_000), 'url'], ['@'.repeat(200_000), 'email'], [`http://[${':'.repeat(200_000)}`, 'url']])
    defang(v, t);
assert.ok(Date.now() - start < 1000, `took ${Date.now() - start} ms`);
console.log('ok');
