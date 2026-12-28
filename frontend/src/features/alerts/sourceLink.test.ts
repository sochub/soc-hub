// Runnable check: npx tsx src/features/alerts/sourceLink.test.ts
import assert from 'node:assert/strict';
import { alertSourceLink } from './sourceLink';

const link = (source: string, payload: unknown) => alertSourceLink({ source, payload })?.href ?? null;
const falcon = 'https://falcon.eu-1.crowdstrike.com/activity-v2/detections/x';
assert.equal(link('crowdstrike', { falcon_host_link: falcon }), falcon);
// a webhook names its own source: the product's field and host are enough
assert.equal(link('Our EDR', { falcon_host_link: falcon }), falcon);
assert.equal(link('ms-sentinel', { properties: { incidentUrl: 'https://portal.azure.com/#asset/x' } }), 'https://portal.azure.com/#asset/x');
assert.equal(link('proofpoint-tap', { threatsInfoMap: [{ threatUrl: 'https://threatinsight.proofpoint.com/x' }] }), 'https://threatinsight.proofpoint.com/x');
// the clicked (malicious) URL is never offered
assert.equal(link('proofpoint-tap', { url: 'https://evil.example/login', threatURL: 'https://threatinsight.proofpoint.com/y' }), 'https://threatinsight.proofpoint.com/y');
assert.equal(link('proofpoint-tap', { url: 'https://evil.example/login' }), null);
// nor another Proofpoint host: urldefense redirects anywhere
assert.equal(link('proofpoint-tap', { threatURL: 'https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example' }), null);
// github.com hosts anyone's content and html_url is a common field, so only GitHub's own alerts get the button
const gh = 'https://github.com/acme/api/security/dependabot/7';
assert.equal(link('github', { html_url: gh }), gh);
assert.equal(link('Our EDR', { html_url: gh }), null);
assert.equal(link('github', { html_url: 'https://evil.example/' }), null);
// another host, a lookalike, userinfo, plain http and script URLs are refused
for (const bad of ['https://evil.example/x', 'https://crowdstrike.com.evil.example/', 'https://notcrowdstrike.com/',
    'https://falcon.crowdstrike.com@evil.example/', 'https://u:p@falcon.crowdstrike.com/', 'http://falcon.crowdstrike.com/', 'javascript:alert(1)', '', 7]) {
    assert.equal(link('crowdstrike', { falcon_host_link: bad }), null, String(bad));
}
// self-hosted products: any https host, but only for their own source
assert.equal(link('wazuh', { wazuh_url: 'https://wazuh.acme.example/app' }), 'https://wazuh.acme.example/app');
assert.equal(link('email', { wazuh_url: 'https://wazuh.acme.example/app' }), null);
// Security Hub passes on findings of other products: the button names the one the link leads to
const hub = (payload: object) => alertSourceLink({ source: 'aws-securityhub', payload: { SourceUrl: 'https://console.aws.amazon.com/x', ...payload } })?.product;
assert.equal(hub({ ProductName: 'GuardDuty' }), 'GuardDuty');
for (const p of [{}, { ProductName: ' ' }, { ProductName: 7 }, { ProductName: 'x'.repeat(41) }]) assert.equal(hub(p), 'Security Hub');
for (const p of [null, 'text', [], {}]) assert.equal(link('wazuh', p), null);
console.log('ok');
