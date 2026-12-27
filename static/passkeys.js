/* Passkey (WebAuthn / FIDO2) sign-in and management.
   Loaded after final.js and uses its helpers: el, node, call, action, status, notice.
   The browser, not this script, decides whether a passkey may be used for the current
   site name, which is what makes a look-alike page unable to collect a working sign-in. */
'use strict';

const b64u = {
  enc(buffer) {
    let text = '';
    new Uint8Array(buffer).forEach(byte => { text += String.fromCharCode(byte); });
    return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  },
  dec(value) {
    const base = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4);
    const raw = atob(base);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes.buffer;
  }
};

const passkeysSupported = !!(window.PublicKeyCredential && navigator.credentials);

function creationOptions(o) {
  return {
    ...o,
    challenge: b64u.dec(o.challenge),
    user: { ...o.user, id: b64u.dec(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map(c => ({ ...c, id: b64u.dec(c.id) }))
  };
}

function requestOptions(o) {
  return {
    ...o,
    challenge: b64u.dec(o.challenge),
    allowCredentials: (o.allowCredentials || []).map(c => ({ ...c, id: b64u.dec(c.id) }))
  };
}

function registrationJSON(c) {
  const r = c.response;
  return {
    id: c.id,
    rawId: b64u.enc(c.rawId),
    type: c.type,
    response: {
      clientDataJSON: b64u.enc(r.clientDataJSON),
      attestationObject: b64u.enc(r.attestationObject),
      transports: r.getTransports ? r.getTransports() : []
    },
    clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {}
  };
}

function assertionJSON(c) {
  const r = c.response;
  return {
    id: c.id,
    rawId: b64u.enc(c.rawId),
    type: c.type,
    response: {
      clientDataJSON: b64u.enc(r.clientDataJSON),
      authenticatorData: b64u.enc(r.authenticatorData),
      signature: b64u.enc(r.signature),
      userHandle: r.userHandle ? b64u.enc(r.userHandle) : null
    },
    clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {}
  };
}

function friendlyPasskeyError(error) {
  const name = error && error.name;
  if (name === 'NotAllowedError') return 'Passkey request was cancelled or timed out.';
  if (name === 'InvalidStateError') return 'This device already holds a passkey for this account.';
  if (name === 'SecurityError') return 'The browser refused this site name for passkeys. Open http://localhost:5000/secure (not 127.0.0.1).';
  if (name === 'NotSupportedError') return 'This device cannot create a passkey with PIN or biometric verification.';
  return error && error.message ? error.message : 'Passkey request failed.';
}

function runButton(button, work) {
  button.addEventListener('click', async event => {
    event.preventDefault();
    button.disabled = true;
    try { await work(); } catch (error) { notice(friendlyPasskeyError(error), true); } finally { button.disabled = false; }
  });
}

function when(stamp) {
  return stamp ? new Date(stamp).toLocaleString() : 'never';
}

async function passkeySignIn() {
  const begin = await call('passkeys/login/begin', {});
  const credential = await navigator.credentials.get({ publicKey: requestOptions(begin.options) });
  await call('passkeys/login/complete', { credential: assertionJSON(credential) });
  el('password').value = '';
  await status();
  notice('Signed in with a passkey. Backend permissions follow your role.');
}

async function addPasskey() {
  const password = el('pk-password').value;
  const begin = await call('passkeys/register/begin', { label: el('pk-label').value.trim(), password });
  const credential = await navigator.credentials.create({ publicKey: creationOptions(begin.options) });
  const done = await call('passkeys/register/complete', { credential: registrationJSON(credential) });
  el('pk-password').value = '';
  el('pk-label').value = '';
  await refreshPasskeys();
  notice(done.backed_up
    ? 'Passkey added. It is synced by your device account, so it also works on your other devices.'
    : 'Passkey added. It stays on this device only: add a second one as a spare.');
}

async function removePasskey(id) {
  await call('passkeys/remove', { credential_id: id, password: el('pk-password').value });
  el('pk-password').value = '';
  await refreshPasskeys();
  notice('Passkey removed.');
}

async function setPolicy(required) {
  await call('passkeys/policy', { required, password: el('pk-password').value });
  el('pk-password').value = '';
  await refreshPasskeys();
  notice(required
    ? 'Passkey-only sign-in is on. A stolen password alone no longer opens this account.'
    : 'Password sign-in is allowed again for your account.');
}

async function revokeAccount(name) {
  const done = await call('passkeys/revoke', { name, password: el('pk-password').value });
  el('pk-password').value = '';
  await refreshPasskeys();
  notice(`Removed ${done.removed} passkey(s) from ${name}. Password sign-in is open for that account again.`);
}

function renderPasskeyList(info) {
  const list = el('pk-list');
  list.replaceChildren();
  if (!info.passkeys.length) {
    const item = node('li', 'No passkeys yet. Add one to stop relying on a password alone.');
    item.className = 'none';
    list.append(item);
  }
  for (const key of info.passkeys) {
    const item = node('li');
    const text = node('div');
    const title = node('strong', key.label);
    const chip = node('span', key.backed_up ? 'SYNCED' : 'THIS DEVICE ONLY');
    chip.className = 'chip';
    title.append(chip);
    text.append(title, node('small', `Added ${when(key.created)} · last used ${when(key.last_used)}`));
    const remove = node('button', 'Remove');
    remove.className = 'secondary';
    runButton(remove, () => removePasskey(key.id));
    item.append(text, remove);
    list.append(item);
  }
}

function renderPasskeyState(info) {
  const count = info.passkeys.length;
  const policy = el('pk-policy');
  policy.textContent = info.required ? 'Allow password sign-in again' : 'Require a passkey for my account';
  policy.dataset.next = String(!info.required);
  const needs = info.minimum > 1
    ? `Owners need ${info.minimum} passkeys before password sign-in can be switched off, so losing one device is not a lock-out.`
    : 'You need at least one passkey before password sign-in can be switched off.';
  el('pk-state').textContent = `Passkey-only sign-in: ${info.required ? 'ON' : 'OFF'}. You have ${count} of ${info.maximum} passkeys. ${needs}`;
}

async function renderPasskeyAdmin(me) {
  const admin = el('pk-admin');
  admin.hidden = role !== 'owner';
  if (role !== 'owner') return;
  const { users } = await call('passkeys/users');
  const body = el('pk-users');
  body.replaceChildren();
  for (const user of users) {
    const row = node('tr');
    const action = node('td');
    if (user.name !== me) {
      const revoke = node('button', 'Revoke all');
      revoke.className = 'secondary';
      revoke.disabled = user.passkeys === 0 && !user.required;
      runButton(revoke, () => revokeAccount(user.name));
      action.append(revoke);
    }
    row.append(node('td', user.name), node('td', user.role), node('td', String(user.passkeys)), node('td', user.required ? 'yes' : 'no'), action);
    body.append(row);
  }
}

async function refreshPasskeys() {
  const panel = el('passkey-panel');
  panel.hidden = !role || !passkeysSupported;
  if (panel.hidden) return;
  const info = await call('passkeys');
  renderPasskeyList(info);
  renderPasskeyState(info);
  await renderPasskeyAdmin(info.user);
}

if (passkeysSupported) {
  el('passkey-login').hidden = false;
  el('passkey-hint').hidden = false;
  runButton(el('passkey-login'), passkeySignIn);
  runButton(el('pk-add'), addPasskey);
  runButton(el('pk-policy'), () => setPolicy(el('pk-policy').dataset.next === 'true'));
  if (typeof role !== 'undefined' && role) refreshPasskeys().catch(error => notice(error.message, true));
} else {
  notice('This browser cannot use passkeys. Password sign-in still works.', true);
}
