'use strict';
/*
 * CIPHER-X Security Command Center (frontend only).
 *
 * Every number on the dashboard comes from an endpoint the app already has
 * (status, audit, transparency/checkpoint, keys, passkeys/users, orders,
 * fraudshield). Nothing is invented: when the signed-in role may not read an
 * endpoint, the matching widget says so instead of showing a made-up value.
 *
 * Part 1 is pure logic (no DOM) and is exported for the Node cross-check.
 * Part 2 draws the page. The strict CSP forbids inline script and inline
 * style attributes, so all dynamic styling goes through the CSSOM.
 */
(function (root) {
  // ---------------------------------------------------------------- logic
  const WEIGHTS = { chain: 25, checkpoint: 15, signed: 20, hybrid: 20, passkeys: 20 };
  const NAMES = {
    chain: 'Audit chain',
    checkpoint: 'Checkpoint',
    signed: 'Signed log head',
    hybrid: 'Hybrid keys',
    passkeys: 'Passkeys',
  };
  const ORDER = ['chain', 'checkpoint', 'signed', 'hybrid', 'passkeys'];
  const HINTS = {
    chain: ['Audit chain failed verification. Treat the history as untrusted and investigate.', 'audit'],
    checkpoint: ['The checkpoint file does not match the database. Compare it with the preserved copy.', 'audit'],
    signed: ['The log head signature did not verify. Do not trust this checkpoint.', 'audit'],
    hybrid: ['Run Migrate under Key management to move envelopes to X25519 + ML-KEM-768.', 'keys'],
    passkeys: ['Register a passkey for every account under Role accounts.', 'auth'],
  };

  // The checks that are below 100 %, each with where to fix it.
  function nextSteps(factors) {
    return factors.filter(f => f.value !== null && f.value < 100).map(f => ({ key: f.key, name: f.name, value: f.value, text: HINTS[f.key][0], page: HINTS[f.key][1] }));
  }
  const LOGIN_EVENTS = {
    'login': 'Password',
    'login failed': 'Password',
    'password login refused: passkey required': 'Password',
    'passkey sign-in': 'Passkey',
    'logout': 'Session',
  };

  const pct = (part, whole) => (whole > 0 ? Math.round((100 * part) / whole) : null);

  function suitesOf(keys) {
    const out = { classical: 0, hybrid: 0, other: 0, total: 0 };
    for (const [name, count] of Object.entries((keys && keys.suites) || {})) {
      const n = Number(count) || 0;
      if (/MLKEM/i.test(name)) out.hybrid += n;
      else if (/X25519/i.test(name)) out.classical += n;
      else out.other += n;
      out.total += n;
    }
    return out;
  }

  // inputs: { audit, signed: true|false|null, keys, passkeyUsers }
  // A null input means "this role cannot read it" and drops that check.
  function factorsFrom(inputs) {
    const { audit, signed, keys, passkeyUsers } = inputs;
    const list = [];
    for (const key of ORDER) list.push({ key, name: NAMES[key], weight: WEIGHTS[key], value: null, detail: 'Not visible to your role' });
    const by = k => list.find(f => f.key === k);
    if (audit) {
      const n = audit.records.length;
      const chainOk = !!(audit.verification && audit.verification.passed);
      const cpOk = !!(audit.checkpoint && audit.checkpoint.passed);
      Object.assign(by('chain'), { value: chainOk ? 100 : 0, detail: chainOk ? `${n} records verified` : 'Chain verification FAILED' });
      Object.assign(by('checkpoint'), { value: cpOk ? 100 : 0, detail: cpOk ? 'External checkpoint matches' : 'Checkpoint does NOT match' });
    }
    if (signed === true) Object.assign(by('signed'), { value: 100, detail: 'Ed25519 signature valid' });
    else if (signed === false) Object.assign(by('signed'), { value: 0, detail: 'Signature invalid' });
    else if (audit) Object.assign(by('signed'), { value: null, detail: 'Ed25519 unavailable in this browser' });
    if (keys) {
      const s = suitesOf(keys);
      const v = pct(s.hybrid, s.total);
      Object.assign(by('hybrid'), v === null ? { value: null, detail: 'No key envelopes yet' } : { value: v, detail: `${s.hybrid} of ${s.total} envelopes hybrid` });
    }
    if (passkeyUsers) {
      const withKey = passkeyUsers.filter(u => u.passkeys > 0).length;
      const v = pct(withKey, passkeyUsers.length);
      Object.assign(by('passkeys'), v === null ? { value: null, detail: 'No accounts' } : { value: v, detail: `${withKey} of ${passkeyUsers.length} accounts have a passkey` });
    }
    return list;
  }

  function scoreOf(factors) {
    let have = 0, weight = 0, sum = 0;
    for (const f of factors) {
      if (f.value === null) continue;
      have += 1;
      weight += f.weight;
      sum += f.weight * f.value;
    }
    return { score: weight ? Math.round(sum / weight) : null, available: have, total: factors.length };
  }

  function gradeOf(score, integrityOk) {
    if (score === null) return { label: 'NO DATA', tone: 'info' };
    if (!integrityOk) return { label: 'INTEGRITY FAILURE', tone: 'crit' };
    if (score >= 90) return { label: 'HARDENED', tone: 'ok' };
    if (score >= 70) return { label: 'STRONG', tone: 'ok' };
    if (score >= 40) return { label: 'PARTIAL', tone: 'warn' };
    return { label: 'EXPOSED', tone: 'crit' };
  }

  const isDenied = r => r && r.body && r.body.result === 'denied';

  function alertsFrom(records, integrityOk) {
    const out = [];
    if (!integrityOk) out.push({ tone: 'crit', title: 'Audit verification failed', meta: 'The hash chain or its external checkpoint does not match.' });
    const denied = records.filter(isDenied);
    const perActor = {};
    for (const r of denied) perActor[r.body.actor] = (perActor[r.body.actor] || 0) + 1;
    for (const r of denied.slice().reverse().slice(0, 5)) {
      const policy = /^password login refused/.test(r.body.event);
      const tone = policy ? 'info' : perActor[r.body.actor] >= 3 ? 'crit' : 'warn';
      out.push({ tone, title: r.body.event, actor: r.body.actor, role: r.body.role, timestamp: r.body.timestamp, sequence: r.body.sequence });
    }
    return out;
  }

  function loginRows(records, limit) {
    const rows = [];
    for (const r of records.slice().reverse()) {
      const method = LOGIN_EVENTS[r.body.event];
      if (!method) continue;
      rows.push({ timestamp: r.body.timestamp, actor: r.body.actor, role: r.body.role, method, event: r.body.event, ok: r.body.result !== 'denied', sequence: r.body.sequence });
      if (rows.length >= (limit || 6)) break;
    }
    return rows;
  }

  // One point per audit event (cumulative count). x is the event's position
  // in the history, so a burst of events shows as a steep climb.
  function cumulative(records, maxPoints) {
    const n = records.length;
    const cap = maxPoints || 120;
    const idx = [];
    if (n <= cap) for (let i = 0; i < n; i++) idx.push(i);
    else for (let k = 0; k < cap; k++) idx.push(Math.round((k * (n - 1)) / (cap - 1)));
    const pts = idx.map(i => ({ i, count: i + 1 }));
    const denied = [];
    records.forEach((r, i) => { if (isDenied(r)) denied.push(i); });
    return { points: pts, denied, total: n };
  }

  // Smooth path through points (screen coordinates). Control heights are
  // clamped between the two end points, so a rising series never overshoots.
  function smoothPath(p) {
    if (!p.length) return '';
    if (p.length === 1) return `M${p[0].x.toFixed(2)} ${p[0].y.toFixed(2)}`;
    let d = `M${p[0].x.toFixed(2)} ${p[0].y.toFixed(2)}`;
    for (let k = 0; k < p.length - 1; k++) {
      const p0 = p[k - 1] || p[k], p1 = p[k], p2 = p[k + 1], p3 = p[k + 2] || p[k + 1];
      const lo = Math.min(p1.y, p2.y), hi = Math.max(p1.y, p2.y);
      const c1x = p1.x + (p2.x - p0.x) / 6, c2x = p2.x - (p3.x - p1.x) / 6;
      const c1y = Math.min(hi, Math.max(lo, p1.y + (p2.y - p0.y) / 6));
      const c2y = Math.min(hi, Math.max(lo, p2.y - (p3.y - p1.y) / 6));
      d += `C${c1x.toFixed(2)} ${c1y.toFixed(2)} ${c2x.toFixed(2)} ${c2y.toFixed(2)} ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`;
    }
    return d;
  }

  const api = { suitesOf, factorsFrom, scoreOf, gradeOf, alertsFrom, loginRows, cumulative, smoothPath, nextSteps, WEIGHTS, ORDER };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (typeof document === 'undefined') return;
  root.CipherXDashboard = api;

  // ------------------------------------------------------------------ view
  const SVGNS = 'http://www.w3.org/2000/svg';
  const $ = id => document.getElementById(id);
  const cc = $('command-center');
  if (!cc) return;

  const reduced = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const ease = t => 1 - Math.pow(1 - t, 3);
  const fmt = n => Number(n).toLocaleString('en-US');
  const svg = (tag, attrs, text) => {
    const n = document.createElementNS(SVGNS, tag);
    for (const k in attrs || {}) n.setAttribute(k, attrs[k]);
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const h = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const clock = ms => new Date(ms).toLocaleTimeString([], { hour12: false });
  function ago(iso) {
    const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
    if (!Number.isFinite(s)) return '';
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }

  const running = new WeakMap();
  function tween(key, from, to, ms, step) {
    const prev = running.get(key);
    if (prev) cancelAnimationFrame(prev);
    if (reduced() || from === to) { step(to); return; }
    const t0 = performance.now();
    const tick = now => {
      const t = Math.min(1, (now - t0) / ms);
      step(from + (to - from) * ease(t));
      if (t < 1) running.set(key, requestAnimationFrame(tick));
      else running.delete(key);
    };
    running.set(key, requestAnimationFrame(tick));
  }

  const S = { token: 0, sig: {}, role: null, timer: null, kick: null, edKey: undefined, replay: false, lastAudit: null, resize: null };
  const sigOf = (k, v) => { const s = JSON.stringify(v); if (S.sig[k] === s) return false; S.sig[k] = s; return true; };

  // ---- count-up numbers
  function setCount(id, value, restricted) {
    const n = $(id);
    const box = n.parentElement;
    box.classList.toggle('na', restricted);
    box.title = restricted ? 'Not readable with your role' : '';
    if (restricted || value === null) { n.textContent = '\u2014'; n.dataset.v = '0'; return; }
    const from = Number(n.dataset.v || 0);
    n.dataset.v = String(value);
    tween(n, from, value, 900, v => { n.textContent = fmt(Math.round(v)); });
  }

  // ---- gauge
  const GR = 62, GC = 2 * Math.PI * GR, GARC = GC * 0.75;
  const bar = $('cc-gauge-bar');
  const track = cc.querySelector('.g-track');
  for (const c of [bar, track]) c.style.strokeDashoffset = '0';
  track.style.strokeDasharray = `${GARC} ${GC}`;
  const ticks = [];
  (function buildTicks() {
    const g = $('cc-ticks');
    for (let k = 0; k <= 30; k++) {
      const a = (135 + (270 * k) / 30) * Math.PI / 180;
      const long = k % 5 === 0;
      const r1 = 72, r2 = long ? 77.5 : 75;
      const t = svg('line', { x1: 80 + r1 * Math.cos(a), y1: 80 + r1 * Math.sin(a), x2: 80 + r2 * Math.cos(a), y2: 80 + r2 * Math.sin(a), class: 'tick' });
      g.append(t);
      ticks.push(t);
    }
  })();
  function setGauge(score, tone, fresh) {
    const frac = score === null ? 0 : score / 100;
    bar.setAttribute('class', `g-bar tone-${tone}`);
    if (fresh) { bar.classList.add('no-tr'); bar.style.strokeDasharray = `0 ${GC}`; void bar.getBoundingClientRect(); bar.classList.remove('no-tr'); }
    bar.style.strokeDasharray = `${GARC * frac} ${GC}`;
    ticks.forEach((t, k) => {
      const lit = frac > 0 && k / 30 <= frac + 0.0001;
      t.setAttribute('class', `tick${lit ? ` on tone-${tone}` : ''}`);
      t.style.transitionDelay = reduced() ? '0s' : `${(k * 22)}ms`;
    });
    const out = $('cc-score');
    out.className = `tone-${tone}`;
    if (score === null) { out.textContent = '--'; out.dataset.v = '0'; return; }
    const from = fresh ? 0 : Number(out.dataset.v || 0);
    out.dataset.v = String(score);
    tween(out, from, score, 1100, v => { out.textContent = String(Math.round(v)); });
  }

  // ---- radar
  const RC = { x: 120, y: 108 }, RR = 66;
  const radar = { area: null, dots: [], vals: [0, 0, 0, 0, 0] };
  const axis = k => (-90 + k * 72) * Math.PI / 180;
  const at = (k, r) => ({ x: RC.x + r * Math.cos(axis(k)), y: RC.y + r * Math.sin(axis(k)) });
  (function buildRadar() {
    const s = $('cc-radar');
    for (const f of [0.25, 0.5, 0.75, 1]) {
      const pts = ORDER.map((_, k) => { const p = at(k, RR * f); return `${p.x.toFixed(1)},${p.y.toFixed(1)}`; }).join(' ');
      s.append(svg('polygon', { points: pts, class: 'r-ring' }));
    }
    ORDER.forEach((key, k) => {
      const e = at(k, RR);
      s.append(svg('line', { x1: RC.x, y1: RC.y, x2: e.x, y2: e.y, class: 'r-axis' }));
      const l = at(k, RR + 14);
      const anchor = Math.abs(Math.cos(axis(k))) < 0.2 ? 'middle' : Math.cos(axis(k)) > 0 ? 'start' : 'end';
      s.append(svg('text', { x: l.x.toFixed(1), y: (l.y + 3.5).toFixed(1), 'text-anchor': anchor, class: 'r-label' }, NAMES[key]));
    });
    radar.area = svg('polygon', { class: 'r-area', points: ORDER.map(() => `${RC.x},${RC.y}`).join(' ') });
    s.append(radar.area);
    ORDER.forEach(() => { const d = svg('circle', { r: 3.4, cx: RC.x, cy: RC.y, class: 'r-dot' }); radar.dots.push(d); s.append(d); });
  })();
  function drawRadar(vals) {
    const pts = vals.map((v, k) => at(k, (RR * v) / 100));
    radar.area.setAttribute('points', pts.map(p => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' '));
    pts.forEach((p, k) => { radar.dots[k].setAttribute('cx', p.x.toFixed(1)); radar.dots[k].setAttribute('cy', p.y.toFixed(1)); });
  }
  function setRadar(values, fresh) {
    const to = values.map(v => (v === null ? 0 : v));
    const from = fresh ? [0, 0, 0, 0, 0] : radar.vals.slice();
    radar.vals = to.slice();
    radar.dots.forEach((d, k) => d.setAttribute('class', `r-dot${values[k] === null ? ' na' : ''}`));
    tween(radar, 0, 1, 1000, t => drawRadar(to.map((v, k) => from[k] + (v - from[k]) * t)));
  }

  // ---- factor list (built once)
  const factorEls = {};
  (function buildFactors() {
    const ul = $('cc-factors');
    for (const key of ORDER) {
      const li = h('li', 'factor');
      const top = h('div', 'f-top');
      const name = h('span', 'f-name', NAMES[key]);
      const val = h('span', 'f-val', '--');
      top.append(name, val);
      const meter = h('div', 'f-meter');
      const fill = h('i');
      meter.append(fill);
      const detail = h('small', 'f-detail', '');
      li.append(top, meter, detail);
      ul.append(li);
      factorEls[key] = { li, val, fill, detail };
    }
  })();
  function setFactors(factors, waiting) {
    for (const f of factors) {
      const e = factorEls[f.key];
      e.val.textContent = waiting ? '--' : f.value === null ? 'n/a' : `${f.value}%`;
      e.fill.style.width = `${f.value === null ? 0 : f.value}%`;
      e.detail.textContent = waiting ? 'Waiting for data' : f.detail;
      e.li.className = `factor ${f.value === null ? 'na' : f.value >= 100 ? 'ok' : f.value >= 50 ? 'warn' : 'crit'}`;
    }
  }

  // ---- what would raise the score
  function setNext(steps, complete) {
    const ul = $('cc-next');
    ul.replaceChildren();
    if (steps === null) return;
    if (!steps.length) {
      const li = h('li', 'next done');
      li.append(h('span', 'n-text', complete ? 'All five checks are complete.' : 'Nothing to fix in the checks your role can read.'));
      ul.append(li);
      return;
    }
    steps.forEach((st, k) => {
      const li = h('li', `next ${st.value >= 50 ? 'warn' : 'crit'}`);
      li.style.setProperty('--i', String(k));
      const text = h('span', 'n-text');
      text.append(h('b', '', `${st.name} ${st.value}%`), document.createTextNode(' ' + st.text));
      const go = h('button', 'secondary link-btn', 'Open');
      go.type = 'button';
      go.addEventListener('click', () => { const target = document.querySelector(`[data-page="${st.page}"]`); if (target) target.click(); });
      li.append(text, go);
      ul.append(li);
    });
  }

  // ---- activity sparkline
  function setSpark(records) {
    const s = $('cc-spark');
    s.replaceChildren();
    const W = 600, H = 150, padT = 14, padB = 10;
    for (const f of [0.25, 0.5, 0.75]) {
      const y = padT + (H - padT - padB) * f;
      s.append(svg('line', { x1: 0, x2: W, y1: y, y2: y, class: 's-grid' }));
    }
    const data = cumulative(records);
    const n = data.points.length;
    if (!n) { $('cc-activity-sub').textContent = 'No events yet'; $('cc-spark-from').textContent = '--'; $('cc-spark-to').textContent = '--'; return; }
    const maxC = Math.max(2, data.total);
    const X = i => (data.total <= 1 ? W / 2 : (i / (data.total - 1)) * W);
    const Y = c => H - padB - ((c - 1) / (maxC - 1)) * (H - padT - padB);
    const pts = data.points.map(p => ({ x: X(p.i), y: Y(p.count) }));
    const line = smoothPath(pts);
    const area = n > 1 ? `${line}L${pts[n - 1].x.toFixed(2)} ${H}L${pts[0].x.toFixed(2)} ${H}Z` : '';
    const defs = svg('defs');
    const grad = svg('linearGradient', { id: 'cc-spark-grad', x1: 0, y1: 0, x2: 0, y2: 1 });
    grad.append(svg('stop', { offset: 0, 'stop-color': '#00FF88', 'stop-opacity': 0.34 }), svg('stop', { offset: 1, 'stop-color': '#00FF88', 'stop-opacity': 0 }));
    defs.append(grad);
    s.append(defs);
    if (area) s.append(svg('path', { d: area, class: 's-area', fill: 'url(#cc-spark-grad)' }));
    const stroke = svg('path', { d: line, class: 's-line', pathLength: 1, 'vector-effect': 'non-scaling-stroke' });
    s.append(stroke);
    const head = pts[n - 1];
    s.append(svg('path', { d: `M${head.x.toFixed(2)} ${head.y.toFixed(2)}h0.01`, class: 's-head', 'vector-effect': 'non-scaling-stroke' }));
    for (const i of data.denied) {
      s.append(svg('path', { d: `M${X(i).toFixed(2)} ${Y(i + 1).toFixed(2)}h0.01`, class: 's-denied', 'vector-effect': 'non-scaling-stroke' }));
    }
    s.classList.remove('in');
    void s.getBoundingClientRect();
    requestAnimationFrame(() => s.classList.add('in'));
    const first = records[0].body.timestamp, last = records[records.length - 1].body.timestamp;
    $('cc-spark-from').textContent = new Date(first).toLocaleTimeString([], { hour12: false });
    $('cc-spark-to').textContent = new Date(last).toLocaleTimeString([], { hour12: false });
    const dn = data.denied.length;
    $('cc-activity-sub').textContent = `${fmt(data.total)} events / ${fmt(dn)} denied`;
    s.setAttribute('aria-label', `${data.total} audit events, ${dn} denied`);
  }

  // ---- crypto agility
  function setSuites(keys) {
    const box = $('cc-suites');
    box.replaceChildren();
    if (!keys) { box.append(h('p', 'cc-empty', 'The key inventory is visible to the owner role only.')); return; }
    const s = suitesOf(keys);
    if (!s.total) { box.append(h('p', 'cc-empty', 'No key envelopes yet. Create the owner account first.')); return; }
    const rows = [['Classical X25519', s.classical, 'classic'], ['Hybrid X25519 + ML-KEM-768', s.hybrid, 'hybrid']];
    if (s.other) rows.push(['Other suites', s.other, 'classic']);
    for (const [label, count, kind] of rows) {
      const row = h('div', `suite ${kind}`);
      const top = h('div', 's-top');
      top.append(h('span', 's-name', label), h('b', '', fmt(count)));
      const meter = h('div', 'f-meter');
      const fill = h('i');
      meter.append(fill);
      row.append(top, meter);
      box.append(row);
      void meter.offsetWidth;
      fill.style.width = `${(100 * count) / s.total}%`;
    }
    const facts = h('dl', 'suite-facts');
    const add = (k, v) => { facts.append(h('dt', '', k), h('dd', '', v)); };
    add('Public key, classical', `${fmt(keys.x25519_public_bytes)} B`);
    add('Public key, hybrid', `${fmt(keys.hybrid_public_bytes)} B`);
    add('ML-KEM encapsulation', `${fmt(keys.mlkem_encapsulation_bytes)} B`);
    box.append(facts, h('p', 'cc-note', 'A hybrid envelope stays safe unless both X25519 and ML-KEM-768 are broken.'));
  }

  // ---- hash chain
  const NODE_W = 164;
  function setChain(audit, integrityOk) {
    S.lastAudit = [audit, integrityOk];
    const ol = $('cc-chain');
    ol.replaceChildren();
    const badge = $('cc-chain-badge');
    badge.textContent = integrityOk ? 'Chain verified' : 'Verification failed';
    badge.className = `cc-badge ${integrityOk ? 'ok' : 'crit'}`;
    const room = Math.floor((ol.parentElement.clientWidth + 30) / NODE_W);
    const recent = audit.records.slice(-Math.min(12, Math.max(4, room)));
    recent.forEach((r, k) => {
      const li = h('li', `node${integrityOk ? '' : ' bad'}${k === recent.length - 1 ? ' newest' : ''}`);
      li.append(h('span', 'n-seq', `#${r.body.sequence}`), h('strong', 'n-ev', r.body.event), h('code', 'n-tag', `${String(r.tag).slice(0, 8)}\u2026`));
      li.title = `${r.body.event} / ${r.body.actor} / ${r.body.timestamp}`;
      li.style.setProperty('--i', String(k));
      ol.append(li);
    });
    const sc = ol.parentElement;
    requestAnimationFrame(() => { sc.scrollLeft = sc.scrollWidth; });
    $('cc-chain-note').textContent = `${fmt(audit.records.length)} records / checkpoint ${audit.checkpoint.passed ? 'matches' : 'MISMATCH'} / verified in ${Number(audit.duration_ms).toFixed(1)} ms. Each record's HMAC covers the one before it; the newest ${recent.length} are shown.`;
    ol.dataset.shown = String(recent.length);
  }

  // ---- alerts and sign-ins
  function setAlerts(list) {
    const ul = $('cc-alerts');
    ul.replaceChildren();
    if (!list.length) {
      const li = h('li', 'alert ok');
      li.append(h('span', 'a-dot'));
      const d = h('div');
      d.append(h('strong', '', 'All clear'), h('small', '', 'No denied events in the recorded history.'));
      li.append(d);
      ul.append(li);
      return;
    }
    list.forEach((a, k) => {
      const li = h('li', `alert ${a.tone}`);
      li.style.setProperty('--i', String(k));
      li.append(h('span', 'a-dot'));
      const d = h('div');
      d.append(h('strong', '', a.title));
      const who = a.actor === undefined ? a.meta : `${a.actor || 'unknown'}${a.role ? ' / ' + a.role : ''} / ${ago(a.timestamp)}`;
      d.append(h('small', '', who));
      li.append(d);
      if (a.sequence !== undefined) li.append(h('span', 'a-seq', `#${a.sequence}`));
      ul.append(li);
    });
  }
  function setLogins(rows) {
    const body = $('cc-logins');
    body.replaceChildren();
    if (!rows.length) {
      const tr = h('tr');
      const td = h('td', 'cc-empty', 'No sign-in events recorded yet.');
      td.colSpan = 5;
      tr.append(td);
      body.append(tr);
      return;
    }
    rows.forEach((r, k) => {
      const tr = h('tr');
      tr.style.setProperty('--i', String(k));
      const time = h('td', 'mono', new Date(r.timestamp).toLocaleTimeString([], { hour12: false }));
      time.title = r.timestamp;
      const res = h('td');
      const kind = r.event === 'logout' ? 'info' : r.ok ? 'ok' : 'warn';
      res.append(h('span', `badge ${kind}`, r.event === 'logout' ? 'Signed out' : r.ok ? 'Success' : 'Denied'));
      tr.append(time, h('td', '', r.actor || 'unknown'), h('td', '', r.role || '\u2014'), h('td', '', r.method), res);
      body.append(tr);
    });
  }

  // ---- state
  function setState(state, title, text, action) {
    cc.dataset.state = state;
    const locked = state !== 'live';
    $('cc-lock').hidden = !locked;
    if (locked) {
      $('cc-lock-title').textContent = title;
      $('cc-lock-text').textContent = text;
      $('cc-lock-action').hidden = !action;
    }
    const dot = $('cc-dot');
    dot.className = `live-dot${state === 'live' ? ' ok' : state === 'error' ? ' warn' : ''}`;
  }
  function empty() {
    S.sig = {};
    setGauge(null, 'info', false);
    $('cc-grade').textContent = 'LOCKED';
    setRadar([null, null, null, null, null], false);
    setFactors(factorsFrom({}), true);
    setNext(null);
    for (const id of ['kpi-records', 'kpi-orders', 'kpi-envelopes', 'kpi-passkeys', 'kpi-denied', 'kpi-flagged']) setCount(id, null, false);
    $('cc-spark').replaceChildren();
    $('cc-activity-sub').textContent = 'No data';
    $('cc-spark-from').textContent = '--';
    $('cc-spark-to').textContent = '--';
    setSuites(null);
    S.lastAudit = null;
    $('cc-chain').replaceChildren();
    $('cc-chain-badge').textContent = 'Not loaded';
    $('cc-chain-badge').className = 'cc-badge';
    setAlerts([{ tone: 'info', title: 'Waiting for data', meta: 'Alerts come from denied events in the audit trail.' }]);
    setLogins([]);
  }

  async function get(path) {
    try {
      const r = await fetch('/api/v3/' + path, { credentials: 'same-origin', headers: { Accept: 'application/json' }, cache: 'no-store' });
      let data = null;
      try { data = await r.json(); } catch (e) { /* not JSON */ }
      return { ok: r.ok, status: r.status, data };
    } catch (e) {
      return { ok: false, status: 0, data: null, network: true };
    }
  }

  async function ed25519() {
    if (S.edKey !== undefined) return S.edKey;
    try {
      await crypto.subtle.importKey('raw', new Uint8Array(32), { name: 'Ed25519' }, false, ['verify']);
      S.edKey = true;
    } catch (e) { S.edKey = false; }
    return S.edKey;
  }
  function pinnedKey() {
    try { const w = JSON.parse(localStorage.getItem('cipherx-tlog-witness')); return w && w.public_key; } catch (e) { return null; }
  }
  async function signedHead(cp) {
    const lib = root.CipherXTransparency;
    if (!lib || !cp || !(await ed25519())) return null;
    return lib.verifyCheckpoint(cp, pinnedKey() || cp.public_key);
  }

  const overviewVisible = () => !$('overview').hidden;

  async function load() {
    if (!overviewVisible()) return;
    const token = ++S.token;
    const st = await get('status');
    if (token !== S.token) return;
    if (st.network || !st.ok) {
      if (cc.dataset.state === 'live') { $('cc-live-text').textContent = 'Connection lost. Retrying\u2026'; $('cc-dot').className = 'live-dot warn'; }
      else { setState('error', 'Cannot reach the server', 'The dashboard will retry automatically.', false); $('cc-live-text').textContent = 'Offline'; }
      return;
    }
    const s = st.data || {};
    S.role = s.role || null;
    if (!s.configured) { empty(); setState('setup', 'Create the owner account', 'The command center starts once the local owner account exists.', true); $('cc-live-text').textContent = 'Locked: set up the owner account'; return; }
    if (!s.role) { empty(); setState('locked', 'Sign in to see live data', 'The command center reads the audit trail and key inventory. Owner and auditor roles can open it.', true); $('cc-live-text').textContent = 'Locked: sign in to load live data'; return; }
    if (s.role !== 'owner' && s.role !== 'auditor') { empty(); setState('restricted', 'Not available for your role', `Signed in as ${s.role}. The audit trail and key inventory are limited to the owner and auditor roles.`, false); $('cc-live-text').textContent = `Restricted for ${s.role}`; return; }

    const owner = s.role === 'owner';
    const none = Promise.resolve({ ok: false, data: null });
    const [audit, cp, keys, pk, orders, fraud] = await Promise.all([
      get('audit'), get('transparency/checkpoint'),
      owner ? get('keys') : none, owner ? get('passkeys/users') : none,
      owner ? get('orders') : none, owner ? get('fraudshield') : none,
    ]);
    if (token !== S.token) return;
    if (!audit.ok || !audit.data) { setState('error', 'Audit trail unavailable', `The server answered ${audit.status || 'no response'}. Retrying automatically.`, false); $('cc-live-text').textContent = 'Audit trail unavailable'; return; }

    const a = audit.data;
    const signed = await signedHead(cp.ok ? cp.data : null);
    const keyData = keys.ok ? keys.data : null;
    const pkUsers = pk.ok && pk.data ? pk.data.users : null;
    const factors = factorsFrom({ audit: a, signed, keys: keyData, passkeyUsers: pkUsers });
    const { score, available, total } = scoreOf(factors);
    const integrityOk = factors[0].value === 100 && factors[1].value === 100;
    const grade = gradeOf(score, integrityOk);
    const wasLive = cc.dataset.state === 'live';
    const fresh = !wasLive || S.replay;
    S.replay = false;
    if (fresh) S.sig = {};

    setState('live');
    $('cc-live-text').textContent = `Live / updated ${clock(Date.now())}`;

    if (sigOf('score', [score, grade.label, available])) {
      setGauge(score, grade.tone, fresh);
      $('cc-grade').textContent = grade.label;
      $('cc-grade').className = `tone-${grade.tone}`;
      setNext(nextSteps(factors), available === total);
      $('cc-score-note').textContent = available < total
        ? `Based on ${available} of ${total} checks your ${S.role} role can read. It is a coverage score, not a penetration test or risk rating.`
        : 'All five checks read live. It is a coverage score, not a penetration test or risk rating.';
    }
    if (sigOf('radar', factors.map(f => [f.value, f.detail]))) { setRadar(factors.map(f => f.value), fresh); setFactors(factors); }
    if (sigOf('kpi', [a.records.length, orders.ok && orders.data && orders.data.orders.length, keyData && suitesOf(keyData).total, pkUsers && pkUsers.reduce((x, u) => x + u.passkeys, 0), fraud.ok && fraud.data && fraud.data.flagged])) {
      setCount('kpi-records', a.records.length, false);
      setCount('kpi-orders', orders.ok && orders.data ? orders.data.orders.length : null, !(orders.ok && orders.data));
      setCount('kpi-envelopes', keyData ? suitesOf(keyData).total : null, !keyData);
      setCount('kpi-passkeys', pkUsers ? pkUsers.reduce((x, u) => x + u.passkeys, 0) : null, !pkUsers);
      setCount('kpi-denied', a.records.filter(isDenied).length, false);
      setCount('kpi-flagged', fraud.ok && fraud.data ? fraud.data.flagged : null, !(fraud.ok && fraud.data));
    }
    const last = a.records.length ? a.records[a.records.length - 1] : null;
    if (sigOf('records', [a.records.length, last && last.tag, integrityOk])) {
      setSpark(a.records);
      setChain(a, integrityOk);
      setAlerts(alertsFrom(a.records, integrityOk));
      setLogins(loginRows(a.records, 6));
    }
    if (sigOf('suites', keyData)) setSuites(keyData);
  }

  // ---- scheduling
  function schedule(ms) { clearTimeout(S.kick); S.kick = setTimeout(load, ms); }
  $('cc-refresh').addEventListener('click', async e => {
    const b = e.currentTarget;
    b.disabled = true;
    S.sig = {};
    try { await load(); } finally { b.disabled = false; }
  });
  new MutationObserver(() => schedule(150)).observe($('identity'), { childList: true, characterData: true, subtree: true });
  new MutationObserver(() => { if (overviewVisible()) { S.replay = true; schedule(30); } }).observe($('overview'), { attributes: true, attributeFilter: ['hidden'] });
  S.timer = setInterval(() => { if (!document.hidden && overviewVisible() && S.role) load(); }, 20000);
  window.addEventListener('resize', () => {
    clearTimeout(S.resize);
    S.resize = setTimeout(() => { if (S.lastAudit && cc.dataset.state === 'live' && overviewVisible()) setChain(S.lastAudit[0], S.lastAudit[1]); }, 250);
  });
  document.addEventListener('visibilitychange', () => { if (!document.hidden && overviewVisible()) schedule(100); });

  cc.querySelectorAll('.cc-card').forEach((card, k) => card.style.setProperty('--i', String(k)));
  empty();
  setState('locked', 'Sign in to see live data', 'The command center reads the audit trail and key inventory. Owner and auditor roles can open it.', true);
  schedule(0);
})(typeof globalThis !== 'undefined' ? globalThis : this);
