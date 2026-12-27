// Checks the pure logic of the Security Command Center (static/dashboard.js) under Node.
// No DOM is needed: the file only draws when `document` exists. Exits non-zero on failure.
'use strict';
const assert = require('assert');
const path = require('path');
const D = require(path.join(__dirname, '..', 'static', 'dashboard.js'));

let checks = 0;
const ok = (cond, label) => { assert.ok(cond, label); checks += 1; };
const eq = (a, b, label) => { assert.deepStrictEqual(a, b, label); checks += 1; };

const record = (n, event, actor = 'owner', role = 'owner', result = 'success') => ({
  body: { sequence: n, event, actor, role, result, timestamp: `2026-12-24T16:00:${String(n).padStart(2, '0')}+00:00` },
  tag: String(n).padStart(8, 'a'),
});
const goodAudit = n => ({ records: Array.from({ length: n }, (_, i) => record(i + 1, 'login')), verification: { passed: true }, checkpoint: { passed: true } });
const keys = (classic, hybrid) => ({ suites: { 'X25519-HKDF-SHA256-AES256GCM-v1': classic, 'X25519-MLKEM768-HKDF-SHA256-AES256GCM-v1': hybrid } });
const users = counts => counts.map((n, i) => ({ name: `u${i}`, passkeys: n }));
const values = f => f.map(x => x.value);

// ---- the score is the weighted share of checks that pass
let f = D.factorsFrom({ audit: goodAudit(5), signed: true, keys: keys(4, 0), passkeyUsers: users([0, 0, 0, 0]) });
eq(values(f), [100, 100, 100, 0, 0], 'fresh install: integrity checks pass, hybrid and passkeys do not');
eq(D.scoreOf(f), { score: 60, available: 5, total: 5 }, 'weights 25+15+20 of 100');
f = D.factorsFrom({ audit: goodAudit(5), signed: true, keys: keys(0, 4), passkeyUsers: users([0, 0, 0, 0]) });
eq(D.scoreOf(f).score, 80, 'after migration the hybrid weight (20) is earned');
f = D.factorsFrom({ audit: goodAudit(5), signed: true, keys: keys(0, 4), passkeyUsers: users([1, 2, 0, 0]) });
eq(values(f), [100, 100, 100, 100, 50], 'two of four accounts have a passkey');
eq(D.scoreOf(f).score, 90, '80 plus half of the 20-point passkey weight');
f = D.factorsFrom({ audit: goodAudit(5), signed: true, keys: keys(0, 4), passkeyUsers: users([1, 1, 1, 1]) });
eq(D.scoreOf(f).score, 100, 'everything in place');
eq(D.nextSteps(f), [], 'nothing left to do at 100');

// ---- a role that cannot read some endpoints is scored on what it can read
f = D.factorsFrom({ audit: goodAudit(5), signed: true, keys: null, passkeyUsers: null });
eq(values(f), [100, 100, 100, null, null], 'auditor: key inventory and passkeys are owner-only');
eq(D.scoreOf(f), { score: 100, available: 3, total: 5 }, 'renormalised over the visible checks');
f = D.factorsFrom({ audit: goodAudit(5), signed: null, keys: null, passkeyUsers: null });
eq(f[2].value, null, 'no Ed25519 in the browser: the check is unavailable, not failed');
eq(D.scoreOf(D.factorsFrom({})).score, null, 'nothing readable gives no score');
eq(D.gradeOf(null, true).label, 'NO DATA', 'no data grade');

// ---- integrity failures dominate the grade
const broken = { records: goodAudit(3).records, verification: { passed: false }, checkpoint: { passed: true } };
f = D.factorsFrom({ audit: broken, signed: true, keys: keys(0, 4), passkeyUsers: users([1, 1]) });
eq(values(f).slice(0, 2), [0, 100], 'chain failure is a zero');
eq(D.gradeOf(D.scoreOf(f).score, false), { label: 'INTEGRITY FAILURE', tone: 'crit' }, 'a high score cannot hide a broken chain');
eq(D.alertsFrom(broken.records, false)[0].tone, 'crit', 'integrity failure is the first alert');
eq(D.alertsFrom(goodAudit(3).records, true), [], 'no denied events, no alerts');

// ---- grade thresholds
for (const [score, label] of [[100, 'HARDENED'], [90, 'HARDENED'], [89, 'STRONG'], [70, 'STRONG'], [69, 'PARTIAL'], [40, 'PARTIAL'], [39, 'EXPOSED'], [0, 'EXPOSED']]) {
  eq(D.gradeOf(score, true).label, label, `grade at ${score}`);
}

// ---- next steps point at the right page
f = D.factorsFrom({ audit: goodAudit(5), signed: true, keys: keys(4, 0), passkeyUsers: users([0, 0]) });
eq(D.nextSteps(f).map(s => [s.key, s.page]), [['hybrid', 'keys'], ['passkeys', 'auth']], 'hybrid -> Key management, passkeys -> Role accounts');

// ---- key suites
eq(D.suitesOf(keys(3, 2)), { classical: 3, hybrid: 2, other: 0, total: 5 }, 'suite counts');
eq(D.suitesOf({ suites: { 'SOMETHING-ELSE': 2 } }), { classical: 0, hybrid: 0, other: 2, total: 2 }, 'unknown suites are not counted as hybrid');
eq(D.suitesOf(null).total, 0, 'missing inventory');

// ---- alerts: newest first, repeated denials escalate, policy blocks are informational
const mixed = [
  record(1, 'login failed', 'shopper', 'customer', 'denied'),
  record(2, 'login', 'owner'),
  record(3, 'login failed', 'shopper', 'customer', 'denied'),
  record(4, 'password login refused: passkey required', 'courier', 'courier', 'denied'),
  record(5, 'login failed', 'shopper', 'customer', 'denied'),
  record(6, 'login failed', 'owner', 'owner', 'denied'),
];
let alerts = D.alertsFrom(mixed, true);
eq(alerts.map(a => a.sequence), [6, 5, 4, 3, 1], 'newest first');
eq(alerts.map(a => a.tone), ['warn', 'crit', 'info', 'crit', 'crit'], 'three denials by one actor are critical; a passkey policy block is info');
eq(D.alertsFrom(Array.from({ length: 12 }, (_, i) => record(i + 1, 'login failed', `u${i}`, 'x', 'denied')), true).length, 5, 'at most five alerts');

// ---- sign-in table
const events = [record(1, 'owner setup'), record(2, 'login'), record(3, 'secure order created'), record(4, 'passkey sign-in'), record(5, 'login failed', 'x', 'customer', 'denied'), record(6, 'logout')];
let rows = D.loginRows(events, 10);
eq(rows.map(r => r.sequence), [6, 5, 4, 2], 'only sign-in events, newest first');
eq(rows.map(r => r.method), ['Session', 'Password', 'Passkey', 'Password'], 'method mapping');
eq(rows.map(r => r.ok), [true, false, true, true], 'denied rows are marked');
eq(D.loginRows(events, 2).length, 2, 'limit');

// ---- activity series
let c = D.cumulative(Array.from({ length: 5 }, (_, i) => record(i + 1, 'login', 'o', 'o', i === 2 ? 'denied' : 'success')));
eq(c.points.map(p => p.count), [1, 2, 3, 4, 5], 'cumulative count');
eq(c.denied, [2], 'denied positions');
c = D.cumulative(Array.from({ length: 500 }, (_, i) => record(i + 1, 'login')), 120);
eq(c.points.length, 120, 'downsampled');
eq([c.points[0].i, c.points[119].i], [0, 499], 'first and last event are kept');
eq(D.cumulative([]).points, [], 'empty history');

// ---- smooth path never overshoots a rising series
const pts = [0, 1, 2, 8, 9, 20].map((y, i) => ({ x: i * 10, y: 100 - y * 4 }));
const d = D.smoothPath(pts);
ok(d.startsWith('M0.00 100.00'), 'starts at the first point');
const segments = d.slice(1).split('C').slice(1).map(seg => seg.match(/-?\d+\.\d+/g).map(Number));
eq(segments.length, pts.length - 1, 'one curve per interval');
segments.forEach((seg, k) => {
  const lo = Math.min(pts[k].y, pts[k + 1].y) - 0.001, hi = Math.max(pts[k].y, pts[k + 1].y) + 0.001;
  ok(seg[1] >= lo && seg[1] <= hi && seg[3] >= lo && seg[3] <= hi, `interval ${k}: control heights stay between its end points (no overshoot)`);
  eq([seg[4], seg[5]], [pts[k + 1].x, pts[k + 1].y], `interval ${k} ends at the next point`);
});
eq(D.smoothPath([]), '', 'no points');
ok(/^M5\.00 7\.00$/.test(D.smoothPath([{ x: 5, y: 7 }])), 'single point');

console.log(`dashboard logic: ${checks} checks passed`);
