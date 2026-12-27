/* Transparency-log verifier that runs inside the auditor's browser.

   The server publishes signed checkpoints and Merkle proofs. This file checks them
   with the PUBLIC key only (WebCrypto Ed25519 and SHA-256); the server is never asked
   "is this right?", it is asked for evidence that the browser checks for itself.

   The checkpoint the auditor saves here (localStorage) is the "witness": a later
   consistency check proves the log still contains everything that was in it then.
   The pure functions at the top are also loaded by Node in the test-suite so the same
   code that runs in the browser is checked against proofs produced in Python.

   Hashing rules: RFC 9162 section 2.1 (leaf = SHA-256(0x00 || data),
   node = SHA-256(0x01 || left || right)). Proof checks: sections 2.1.3.2 and 2.1.4.2. */
(function () {
  'use strict';

  const CONTEXT = 'CIPHER-X/tlog-checkpoint/v1\n';
  const ORIGIN = 'cipherx-audit-log/v1';
  const subtle = (globalThis.crypto || {}).subtle;
  const text = new TextEncoder();

  function hexToBytes(hex) {
    if (typeof hex !== 'string' || hex.length % 2 || /[^0-9a-f]/.test(hex)) throw new Error('Bad hex value');
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  const bytesToHex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
  function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }
  async function sha256(data) { return new Uint8Array(await subtle.digest('SHA-256', data)); }
  const leafHash = data => sha256(concat(Uint8Array.of(0), data));
  const nodeHash = (l, r) => sha256(concat(Uint8Array.of(1), l, r));
  const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

  async function verifyInclusion(index, size, leaf, path, root) {
    if (!(index >= 0 && index < size)) return false;
    let fn = index, sn = size - 1, r = leaf;
    for (const p of path) {
      if (sn === 0) return false;
      if ((fn & 1) || fn === sn) {
        r = await nodeHash(p, r);
        if (!(fn & 1)) { while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; } }
      } else {
        r = await nodeHash(r, p);
      }
      fn >>= 1; sn >>= 1;
    }
    return sn === 0 && same(r, root);
  }

  async function verifyConsistency(first, second, firstRoot, secondRoot, proof) {
    if (!(first >= 0 && first <= second)) return false;
    if (first === second) return same(firstRoot, secondRoot) && proof.length === 0;
    if (first === 0) return proof.length === 0 && same(firstRoot, await sha256(new Uint8Array(0)));
    proof = proof.slice();
    if ((first & (first - 1)) === 0) proof.unshift(firstRoot);
    if (proof.length === 0) return false;
    let fn = first - 1, sn = second - 1;
    while (fn & 1) { fn >>= 1; sn >>= 1; }
    let fr = proof[0], sr = proof[0];
    for (const c of proof.slice(1)) {
      if (sn === 0) return false;
      if ((fn & 1) || fn === sn) {
        fr = await nodeHash(c, fr);
        sr = await nodeHash(c, sr);
        if (!(fn & 1)) { while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; } }
      } else {
        sr = await nodeHash(sr, c);
      }
      fn >>= 1; sn >>= 1;
    }
    return same(fr, firstRoot) && same(sr, secondRoot) && sn === 0;
  }

  async function verifyCheckpoint(cp, publicKeyHex) {
    try {
      if (cp.origin !== ORIGIN || !Number.isInteger(cp.size) || cp.size < 0) return false;
      if (!/^[0-9a-f]{64}$/.test(cp.root)) return false;
      const key = await subtle.importKey('raw', hexToBytes(publicKeyHex), { name: 'Ed25519' }, false, ['verify']);
      const message = text.encode(`${CONTEXT}${cp.origin}\n${cp.size}\n${cp.root}\n${cp.timestamp}\n`);
      return await subtle.verify({ name: 'Ed25519' }, key, hexToBytes(cp.signature), message);
    } catch (error) {
      return false;
    }
  }

  const api = { hexToBytes, bytesToHex, leafHash, nodeHash, sha256, verifyInclusion, verifyConsistency, verifyCheckpoint };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (typeof document === 'undefined') return;
  globalThis.CipherXTransparency = api;

  /* ---------------------------------------------------------------- user interface */

  const STORE = 'cipherx-tlog-witness';
  const saved = () => { try { return JSON.parse(localStorage.getItem(STORE)); } catch (e) { return null; } };
  const keep = value => { try { localStorage.setItem(STORE, JSON.stringify(value)); return true; } catch (e) { return false; } };
  const drop = () => { try { localStorage.removeItem(STORE); } catch (e) { /* storage unavailable */ } };
  const short = hex => hex.slice(0, 16) + '…';

  function render(title, checks, verdict) {
    const box = el('tlog-result');
    const list = node('ul');
    list.className = 'tlog-checks';
    for (const c of checks) {
      const item = node('li', `${c.ok ? '✓' : '✗'} ${c.name}${c.detail ? ' — ' + c.detail : ''}`);
      item.className = c.ok ? 'pass' : 'fail';
      list.append(item);
    }
    const head = node('h3', title);
    const end = node('p', verdict.text);
    end.className = verdict.ok ? 'pass' : 'fail';
    box.replaceChildren(head, list, end);
  }

  function witnessKey() {
    const w = saved();
    return w ? w.public_key : null;
  }

  async function currentCheckpoint() {
    const cp = await call('transparency/checkpoint');
    const pinned = witnessKey();
    const key = pinned || cp.public_key;
    const ok = await verifyCheckpoint(cp, key);
    return { cp, key, pinned: !!pinned, signatureOk: ok };
  }

  action('tlog-checkpoint', async () => {
    const { cp, pinned, signatureOk } = await currentCheckpoint();
    render('Signed checkpoint', [
      { name: 'Ed25519 signature valid', ok: signatureOk, detail: pinned ? 'against the public key you pinned' : 'first use: this key is not pinned yet' },
      { name: `Tree size ${cp.size}`, ok: true },
      { name: `Root ${short(cp.root)}`, ok: true, detail: `key ${cp.key_id}` }
    ], { ok: signatureOk, text: signatureOk ? 'Checkpoint is authentic. Save it as your witness to be able to detect rewriting later.' : 'Signature check failed.' });
  });

  action('tlog-save', async () => {
    const { cp, key, signatureOk } = await currentCheckpoint();
    const old = saved();
    let toSave = cp;
    const checks = [{ name: 'Ed25519 signature valid', ok: signatureOk }];
    if (!signatureOk) { render('Not saved', checks, { ok: false, text: 'Refused: the signature does not verify.' }); return; }
    if (old) {
      if (old.public_key !== cp.public_key) {
        checks.push({ name: 'Same log key as the saved witness', ok: false });
        render('Not saved', checks, { ok: false, text: 'Refused: the log now uses a different signing key.' });
        return;
      }
      let advances = cp.size >= old.checkpoint.size;
      let detail = advances ? '' : 'the log is shorter than your saved checkpoint';
      if (advances) {
        const c = await call('transparency/consistency/' + old.checkpoint.size);
        advances = c.first_size === old.checkpoint.size
          && await verifyCheckpoint(c.checkpoint, key)
          && await verifyConsistency(old.checkpoint.size, c.checkpoint.size,
            hexToBytes(old.checkpoint.root), hexToBytes(c.checkpoint.root), c.proof.map(hexToBytes));
        detail = advances ? `proof of ${c.proof.length} hashes` : 'consistency proof failed';
        if (advances) toSave = c.checkpoint;
      }
      checks.push({ name: 'New checkpoint extends the saved one', ok: advances, detail });
      if (!advances) { render('Not saved', checks, { ok: false, text: 'Refused: your saved witness was NOT replaced.' }); return; }
    }
    const stored = keep({ checkpoint: toSave, public_key: toSave.public_key });
    checks.push({ name: `Saved size ${toSave.size}, root ${short(toSave.root)}`, ok: stored, detail: stored ? 'public key pinned' : 'browser storage unavailable' });
    render('Witness checkpoint', checks, { ok: stored, text: stored ? 'Saved in this browser. The server cannot change it.' : 'Could not store the checkpoint.' });
  });

  action('tlog-consistency', async () => {
    const w = saved();
    if (!w) { render('No witness', [{ name: 'Saved checkpoint', ok: false }], { ok: false, text: 'Save a checkpoint first.' }); return; }
    const { cp, signatureOk } = await currentCheckpoint();
    const checks = [{ name: 'Current checkpoint signed by the pinned key', ok: signatureOk }];
    if (!signatureOk) { render('Consistency', checks, { ok: false, text: 'Not trustworthy: bad signature.' }); return; }
    const longEnough = cp.size >= w.checkpoint.size;
    checks.push({ name: `Log is not shorter than your checkpoint (${cp.size} ≥ ${w.checkpoint.size})`, ok: longEnough });
    if (!longEnough) { render('Consistency', checks, { ok: false, text: 'ROLLBACK DETECTED: entries you saw earlier are gone.' }); return; }
    const c = await call('transparency/consistency/' + w.checkpoint.size);
    const proofOk = await verifyConsistency(w.checkpoint.size, c.checkpoint.size,
      hexToBytes(w.checkpoint.root), hexToBytes(c.checkpoint.root), c.proof.map(hexToBytes));
    checks.push({ name: 'Consistency proof against YOUR saved root', ok: proofOk, detail: `${c.proof.length} proof hashes` });
    render('Consistency', checks, proofOk
      ? { ok: true, text: `Append-only: all ${w.checkpoint.size} entries you saw are still there, unchanged.` }
      : { ok: false, text: 'HISTORY REWRITTEN: the log does not contain what you saved earlier.' });
  });

  action('tlog-inclusion', async () => {
    const sequence = parseInt(el('tlog-seq').value, 10);
    if (!(sequence >= 1)) { render('Inclusion', [{ name: 'Event number', ok: false }], { ok: false, text: 'Enter an event number (1 or more).' }); return; }
    const r = await call('transparency/inclusion/' + sequence);
    const pinned = witnessKey();
    const key = pinned || r.checkpoint.public_key;
    const data = text.encode(r.leaf_input);
    const computed = await leafHash(data);
    const parsed = JSON.parse(r.leaf_input);
    const checks = [
      { name: 'Checkpoint signature', ok: await verifyCheckpoint(r.checkpoint, key), detail: pinned ? 'pinned key' : 'first use, key not pinned' },
      { name: 'Leaf hash recomputed here from the event text', ok: bytesToHex(computed) === r.leaf_hash },
      { name: 'Event text is event #' + sequence, ok: parsed.body.sequence === sequence, detail: `${parsed.body.event} / ${parsed.body.actor}` },
      { name: 'Proof was made for the signed tree size', ok: r.checkpoint.size === r.tree_size, detail: `size ${r.checkpoint.size}` },
      { name: 'Merkle inclusion proof', ok: await verifyInclusion(r.leaf_index, r.tree_size, computed, r.path.map(hexToBytes), hexToBytes(r.checkpoint.root)), detail: `${r.path.length} proof hashes, tree size ${r.tree_size}` }
    ];
    const ok = checks.every(c => c.ok);
    render('Inclusion of event #' + sequence, checks, { ok, text: ok ? 'This exact event is in the signed log.' : 'Verification failed.' });
  });

  action('tlog-forget', async () => {
    drop();
    render('Witness removed', [{ name: 'Saved checkpoint deleted from this browser', ok: true }], { ok: true, text: 'Nothing is pinned any more.' });
  });

  action('tlog-demo', async () => {
    const r = await call('lab/transparency', { scenario: el('tlog-scenario').value });
    const checks = r.checks.map(c => ({ name: c.name, ok: c.passed }));
    el('tlog-demo-result').replaceChildren(
      node('p', r.story),
      (() => {
        const list = node('ul');
        list.className = 'tlog-checks';
        for (const c of checks) { const li = node('li', `${c.ok ? '✓' : '✗'} ${c.name}`); li.className = c.ok ? 'pass' : 'fail'; list.append(li); }
        return list;
      })(),
      Object.assign(node('p', r.detected
        ? 'Rewriting detected, although the attacker holds every server key. Only the auditor’s saved checkpoint exposed it.'
        : 'No tampering in this scenario, so all three checks pass.'), { className: r.detected ? 'fail' : 'pass' }),
      node('p', r.note));
  });
})();
