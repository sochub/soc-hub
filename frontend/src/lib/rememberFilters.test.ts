// Runnable check: npx tsx src/lib/rememberFilters.test.ts
import assert from 'node:assert/strict';
import { rememberStep } from './rememberFilters';

const KEYS = ['status', 'owner'];
const sp = (s: string) => new URLSearchParams(s);
// opened from the sidebar with something remembered: restore, own keys only
assert.deepEqual(rememberStep(KEYS, sp(''), 'status=active&evil=1', true), { restore: [['status', 'active']] });
// a link with filters wins and becomes what is remembered
assert.deepEqual(rememberStep(KEYS, sp('status=closed&page=3'), 'status=active', true), { save: 'status=closed' });
// other parameters (a deep link to "new case") do not block the restore
assert.deepEqual(rememberStep(KEYS, sp('new=1'), 'owner=7', true), { restore: [['owner', '7']] });
// clearing the filters later on the page forgets them
assert.deepEqual(rememberStep(KEYS, sp(''), 'status=active', false), { save: '' });
// nothing remembered, nothing to do
assert.deepEqual(rememberStep(KEYS, sp(''), null, true), { save: '' });
console.log('ok');
