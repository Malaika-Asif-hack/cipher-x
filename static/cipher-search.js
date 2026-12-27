/* CipherSearch panel: exact-match search over encrypted orders.

   Loaded after final.js and uses its helpers (el, node, call, notice) and its `role`
   variable. The server does all cryptography; this file only sends the field and the typed
   value over the existing CSRF-protected API and shows what comes back, using textContent
   only (stored customer values are never inserted as HTML). Nothing typed here is kept:
   the search term is not persisted anywhere and is not put in the address bar. */
'use strict';

(function () {
  const SEARCH_ROLES = ['owner', 'courier', 'accountant'];
  const HELP = {
    customer_name: 'Not case sensitive; extra spaces are ignored. Example: Ali',
    phone: 'Spaces, hyphens and brackets are ignored. Example: 0300 0000000',
    order_id: 'The 24-character order ID shown after checkout and in the vault list.',
    email: 'Not case sensitive. Example: ali@example.com',
    transaction_id: 'Wallet transaction reference (online wallet orders). Example: DEMO000000'
  };
  const LABEL = { delivery: 'Delivery record', payment: 'Payment record' };
  let state = null;

  const canSearch = () => SEARCH_ROLES.includes(role);
  const hint = (text, kind) => { const h = el('cs-hint'); h.textContent = text; h.className = 'hint' + (kind ? ' ' + kind : ''); };

  function format(value) {
    if (Array.isArray(value)) return value.map(format).join('; ');
    if (value && typeof value === 'object' && 'id' in value && 'qty' in value) return 'product ' + value.id + ' × ' + value.qty;
    if (value && typeof value === 'object') return Object.entries(value).map(([k, v]) => k.replace(/_/g, ' ') + ' ' + format(v)).join(', ');
    return String(value);
  }

  function rows(object, prefix) {
    const out = [];
    for (const [key, value] of Object.entries(object)) {
      const name = (prefix ? prefix + ' ' : '') + key.replace(/_/g, ' ');
      if (value && typeof value === 'object' && !Array.isArray(value) && !('error' in value)) out.push(...rows(value, name));
      else out.push([name, format(value)]);
    }
    return out;
  }

  function badge(text, kind) { const b = node('span', text); b.className = 'cc-badge' + (kind ? ' ' + kind : ''); return b; }

  function renderResults(result) {
    const box = el('cs-results');
    box.replaceChildren();
    const s = result.stats;
    const summary = node('p');
    summary.className = 'cs-summary';
    const strong = node('strong', result.count + (result.count === 1 ? ' match' : ' matches'));
    summary.append(strong, document.createTextNode(
      ' for ' + result.label.toLowerCase() + ' · 1 index lookup · ' + s.compartments_decrypted +
      ' encrypted record' + (s.compartments_decrypted === 1 ? '' : 's') + ' opened out of ' + s.orders_in_database +
      ' order' + (s.orders_in_database === 1 ? '' : 's') + ' in the database · ' + s.duration_ms + ' ms'));
    box.append(summary);
    if (!result.count) {
      const empty = node('p', 'No order has that exact value in this field, so no encrypted record was opened.');
      empty.className = 'cs-empty';
      box.append(empty);
      return;
    }
    for (const match of result.matches) {
      const card = node('article');
      card.className = 'cs-match';
      const head = node('div');
      head.className = 'cs-match-head';
      head.append(node('h3', 'Order ' + match.order_id), badge(match.status));
      card.append(head);
      for (const [compartment, data] of Object.entries(match.records)) {
        const block = node('div');
        block.className = 'cs-record';
        block.append(node('h4', LABEL[compartment] || compartment));
        const list = node('dl');
        list.className = 'cs-kv';
        for (const [k, v] of rows(data)) {
          const dd = node('dd', v);
          if (k === 'error') dd.className = 'cs-error';
          list.append(node('dt', k), dd);
        }
        block.append(list);
        card.append(block);
      }
      box.append(card);
    }
    if (result.truncated) {
      const more = node('p', 'More matches exist; only the first ' + result.matches.length + ' are shown.');
      more.className = 'cs-summary';
      box.append(more);
    }
  }

  function tile(value, label) {
    const t = node('div');
    t.className = 'cs-tile';
    t.append(node('strong', String(value)), node('span', label));
    return t;
  }

  function renderStatus() {
    const box = el('cs-status');
    const admin = el('cs-admin');
    if (!state) { box.hidden = true; admin.hidden = true; return; }
    box.replaceChildren();
    box.hidden = false;
    const head = node('div');
    head.className = 'cs-status-head';
    head.append(node('h3', 'Blind index status'), badge(state.state === 'ready' ? 'Ready' : 'Needs attention', state.state === 'ready' ? 'ok' : 'crit'));
    box.append(head);
    if (state.state === 'ready') {
      const tiles = node('div');
      tiles.className = 'cs-tiles';
      const entries = Object.values(state.entries || {}).reduce((a, b) => a + b, 0);
      tiles.append(
        tile('v' + state.key_version, 'search key version · id ' + state.key_id),
        tile(state.indexed + ' / ' + state.orders, 'orders indexed'),
        tile(entries, 'blind index entries'),
        tile(state.algorithm, state.key_derivation));
      box.append(tiles);
    } else {
      box.append(node('p', state.message || 'Search is not available.'));
    }
    const note = node('p', 'The index stores HMAC tokens and opaque handles only, never a name, phone number or order ID. The search key is kept in ' + state.key_storage + '.');
    note.className = 'cs-note';
    box.append(note);

    const owner = role === 'owner';
    admin.hidden = !owner;
    if (owner) {
      el('cs-migrate').disabled = !(state.state === 'ready' && state.unindexed > 0);
      el('cs-rotate').disabled = !el('cs-confirm').checked;
      el('cs-admin-note').textContent = state.state === 'ready'
        ? (state.unindexed > 0 ? state.unindexed + ' existing order' + (state.unindexed === 1 ? ' is' : 's are') + ' not searchable yet. Index existing orders decrypts them once as the owner to build their blind index.' : 'Every order is indexed. Rotating the key re-indexes all orders with a new key and destroys the old one.')
        : 'Rotating the search key rebuilds the index with a new key.';
    }
  }

  function applyRole() {
    const allowed = canSearch();
    const select = el('cs-field');
    let firstOpen = null;
    const fields = state ? Object.fromEntries(state.fields.map(f => [f.name, f])) : {};
    for (const option of select.options) {
      const meta = fields[option.value];
      const ok = allowed && (!meta || meta.searchable);
      option.disabled = !ok;
      const base = option.dataset.label || (option.dataset.label = option.textContent);
      option.textContent = ok || !allowed ? base : base + ' (not available to your role)';
      if (ok && !firstOpen) firstOpen = option;
    }
    if (select.selectedOptions[0] && select.selectedOptions[0].disabled && firstOpen) select.value = firstOpen.value;
    const ready = allowed && state && state.state === 'ready';
    select.disabled = !allowed;
    el('cs-term').disabled = !ready;
    el('cs-search').disabled = !ready;
    el('cs-term').placeholder = ready ? HELP[select.value] || '' : 'Sign in to search';
    if (!role) hint('Sign in as owner, courier or accountant to search encrypted orders.');
    else if (!allowed) hint('Your role (' + role + ') can see index status but cannot search or open records.');
    else if (!state) hint('Loading index status…');
    else if (state.state !== 'ready') hint(state.message || 'Search is not available.', 'bad');
    else if (state.unindexed > 0) hint(state.unindexed + ' order' + (state.unindexed === 1 ? ' is' : 's are') + ' not indexed yet' + (role === 'owner' ? '. Use "Index existing orders" below.' : '; ask the owner to index existing orders.'), 'warn');
    else hint(HELP[select.value] || '');
  }

  async function loadStatus() {
    const response = await fetch('/api/v3/search/status', { headers: { 'X-CSRF-Token': document.querySelector('meta[name=csrf]').content } });
    if (!response.ok) throw Error('HTTP ' + response.status);
    return response.json();
  }

  window.refreshCipherSearch = async function refreshCipherSearch() {
    if (!role) { state = null; el('cs-results').replaceChildren(); el('cs-term').value = ''; renderStatus(); applyRole(); return; }
    if (![...SEARCH_ROLES, 'auditor'].includes(role)) { state = null; renderStatus(); applyRole(); return; }
    try { state = await loadStatus(); } catch (error) { state = null; }
    if (!canSearch()) el('cs-results').replaceChildren();
    renderStatus();
    applyRole();
  };

  el('cs-field').addEventListener('change', () => { el('cs-term').placeholder = HELP[el('cs-field').value] || ''; if (state && state.state === 'ready' && state.unindexed === 0) hint(HELP[el('cs-field').value] || ''); el('cs-results').replaceChildren(); });

  el('cs-form').addEventListener('submit', async event => {
    event.preventDefault();
    const button = el('cs-search');
    button.disabled = true;
    try {
      const result = await call('search', { field: el('cs-field').value, term: el('cs-term').value });
      renderResults(result);
    } catch (error) {
      el('cs-results').replaceChildren();
      notice(error.message, true);
    } finally {
      button.disabled = !(canSearch() && state && state.state === 'ready');
    }
  });

  el('cs-confirm').addEventListener('change', () => { el('cs-rotate').disabled = !el('cs-confirm').checked; });

  el('cs-migrate').addEventListener('click', async event => {
    event.preventDefault();
    const button = event.currentTarget;
    button.disabled = true;
    try {
      const r = await call('search/migrate', {});
      notice('Indexed ' + r.newly_indexed + ' existing order' + (r.newly_indexed === 1 ? '' : 's') + '; ' + r.already_indexed + ' were already indexed.');
      await window.refreshCipherSearch();
    } catch (error) { notice(error.message, true); button.disabled = false; }
  });

  el('cs-rotate').addEventListener('click', async event => {
    event.preventDefault();
    const button = event.currentTarget;
    button.disabled = true;
    try {
      const r = await call('search/rotate', { confirm: el('cs-confirm').checked });
      el('cs-confirm').checked = false;
      el('cs-results').replaceChildren();
      notice('Search key rotated to v' + r.key_version + '; ' + r.orders_reindexed + ' order' + (r.orders_reindexed === 1 ? '' : 's') + ' re-indexed and the old key destroyed.');
      await window.refreshCipherSearch();
    } catch (error) { notice(error.message, true); }
    finally { button.disabled = !el('cs-confirm').checked; }
  });
}());
