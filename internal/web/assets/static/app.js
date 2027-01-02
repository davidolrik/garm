(() => {
  'use strict';

  // ---- helpers
  const b64uToBuf = (s) => {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
  };
  const bufToB64u = (b) => {
    let s = '';
    for (const x of new Uint8Array(b)) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const flashEl = document.getElementById('flash');
  let flashTimer;
  const flash = (msg, bad) => {
    flashEl.textContent = msg;
    flashEl.className = 'flash' + (bad ? ' bad' : '');
    flashEl.hidden = false;
    clearTimeout(flashTimer);
    flashTimer = setTimeout(() => { flashEl.hidden = true; }, 5000);
  };
  const post = async (url, body) => {
    const r = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {}),
    });
    let j = {};
    try { j = await r.json(); } catch (_) {}
    if (!r.ok) throw new Error(j.error || ('request failed (' + r.status + ')'));
    return j;
  };

  // ---- WebAuthn
  const getOpts = (o) => {
    const pk = o.publicKey;
    pk.challenge = b64uToBuf(pk.challenge);
    for (const c of pk.allowCredentials || []) c.id = b64uToBuf(c.id);
    return { publicKey: pk };
  };
  const createOpts = (o) => {
    const pk = o.publicKey;
    pk.challenge = b64uToBuf(pk.challenge);
    pk.user.id = b64uToBuf(pk.user.id);
    for (const c of pk.excludeCredentials || []) c.id = b64uToBuf(c.id);
    return { publicKey: pk };
  };
  const assertionJSON = (c) => ({
    id: c.id, rawId: bufToB64u(c.rawId), type: c.type,
    response: {
      authenticatorData: bufToB64u(c.response.authenticatorData),
      clientDataJSON: bufToB64u(c.response.clientDataJSON),
      signature: bufToB64u(c.response.signature),
      userHandle: c.response.userHandle ? bufToB64u(c.response.userHandle) : undefined,
    },
    clientExtensionResults: {},
  });
  const attestationJSON = (c) => ({
    id: c.id, rawId: bufToB64u(c.rawId), type: c.type,
    response: {
      attestationObject: bufToB64u(c.response.attestationObject),
      clientDataJSON: bufToB64u(c.response.clientDataJSON),
      transports: c.response.getTransports ? c.response.getTransports() : [],
    },
    clientExtensionResults: {},
  });

  const review = document.getElementById('host-review');
  let hostChange;
  async function reviewHost(body) {
    const error = document.getElementById('host-error');
    error.hidden = true;
    try {
      hostChange = await post('/api/hosts/begin', body);
    } catch (e) {
      error.textContent = e.message;
      error.hidden = false;
      error.scrollIntoView({ block: 'nearest' });
      return;
    }
    const add = body.action === 'add';
    const button = review.querySelector('[data-action="host-confirm"]');
    button.textContent = add ? 'Trust key' : 'Remove key';
    button.className = 'btn ' + (add ? 'primary' : 'deny');
    document.getElementById('review-title').textContent = add ? 'Trust this SSH host?' : 'Remove this host key?';
    document.getElementById('review-host').textContent = body.host;
    document.getElementById('review-type').textContent = hostChange.algorithm + (add ? ' · port ' + body.port : '');
    document.getElementById('review-fp').textContent = hostChange.fingerprint;
    document.getElementById('review-note').textContent = add
      ? 'Verify this fingerprint with the server owner before trusting it for all Garm users.'
      : 'This removes the mapping for all Garm users. Existing SSH connections stay open.';
    review.showModal();
  }

  // Naming a host key from the log: the server looks the key up by its
  // fingerprint, so only a key a host really presented can be trusted here.
  const trustDialog = document.getElementById('host-trust');
  const trustForm = document.getElementById('trust-form');
  const trustError = document.getElementById('trust-error');

  // Rules stay on the revision the admin opened. The server checks it
  // again after the passkey prompt so two editors cannot overwrite each other.
  const editor = document.getElementById('rule-editor');
  const form = document.getElementById('rule-form');
  const ruleError = document.getElementById('rule-error');
  const fields = form?.elements;
  function showFields() {
    const ssh = fields.Kind.value === 'ssh-auth';
    const ask = fields.Action.value === 'ask';
    document.getElementById('allow-warning').hidden = !ssh || fields.Action.value !== 'allow';
    const toggle = (id, show) => {
      const fieldset = document.getElementById(id);
      fieldset.disabled = fieldset.hidden = !show;
    };
    toggle('ssh-fields', ssh);
    toggle('sig-fields', fields.Kind.value === 'sshsig');
    toggle('ask-fields', ask);
    fields.Scope.querySelector('[value="session+host"]').disabled = !ssh;
    if (!ssh && fields.Scope.value === 'session+host') fields.Scope.value = 'once';
    fields.TTL.disabled = fields.TTL.parentElement.hidden = fields.Scope.value === 'once';
    fields.Forwarded.parentElement.hidden = fields.Action.value === 'deny';
  }
  form?.addEventListener('change', showFields);
  function openRule(row) {
    form.reset();
    form.dataset.index = row?.dataset.index ?? '';
    const rule = row ? JSON.parse(row.dataset.rule) : { Owner: form.dataset.owner };
    for (const [name, value] of Object.entries(rule)) {
      if (name === 'Forwarded') fields[name].checked = value;
      else fields[name].value = name === 'Scope' && !value ? 'once' : value;
    }
    form.querySelector('details').open = !!(rule.Session || rule.Process || rule.Forwarded);
    document.getElementById('rule-title').textContent = row ? 'Edit rule' : 'Add rule';
    ruleError.hidden = true;
    showFields();
    editor.showModal();
    editor.scrollTop = 0;
  }
  async function changeRules(action, index, rule) {
    const revision = document.getElementById('rule-list').dataset.revision;
    const b = await post('/api/rules/begin', { action, revision, index, rule });
    const cred = await navigator.credentials.get(getOpts(b.options));
    await post('/api/rules/finish?id=' + encodeURIComponent(b.id), assertionJSON(cred));
    location.reload();
  }
  function changeRow(el, action) {
    const row = el.closest('[data-index]');
    const name = JSON.parse(row.dataset.rule).Name;
    if (action === 'remove' && !confirm('Remove rule “' + name + '”? Later rules may take effect.')) return;
    return changeRules(action, Number(row.dataset.index));
  }

  const keyForm = document.getElementById('key-form');
  const fileInput = document.getElementById('private-file');
  function keySource() {
    const importing = keyForm.elements.source.value === 'import';
    document.getElementById('import-fields').hidden = !importing;
    document.getElementById('generate-note').hidden = importing;
    fileInput.disabled = !importing;
    if (!importing) fileInput.value = '';
    keyForm.querySelector('button').textContent = importing ? 'Import key' : 'Generate key';
  }
  if (keyForm) {
    keyForm.elements.source.addEventListener('change', keySource);
    keySource();
  }
  function base64(bytes) {
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary);
  }
  async function changeKey(body, file) {
    keyForm.inert = true;
    let bytes;
    try {
      if (file) {
        if (!file.size || file.size > 65536) throw new Error('Choose a nonempty key file up to 64 KiB.');
        bytes = new Uint8Array(await file.arrayBuffer());
        body.digest = base64(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
      }
      const b = await post('/api/keys/begin', { ...body, owner: keyForm.dataset.owner });
      const cred = await navigator.credentials.get(getOpts(b.options));
      await post('/api/keys/finish?id=' + encodeURIComponent(b.id), {
        assertion: assertionJSON(cred), key: bytes ? base64(bytes) : undefined,
      });
      if (body.action !== 'remove') {
        keyForm.reset();
        keySource();
      }
      flash(body.name + (body.action === 'remove' ? ' removed' : ' added'));
      await refresh();
    } finally {
      bytes?.fill(0);
      if (file) fileInput.value = '';
      keyForm.inert = false;
    }
  }

  const userEditor = document.getElementById('user-editor');
  const userForm = document.getElementById('user-form');
  const passkeyDialog = document.getElementById('passkey-link');
  const inviteDialog = passkeyDialog || document.getElementById('user-link');
  const inviteURL = document.getElementById('invite-url');
  const userError = document.getElementById('user-error');
  inviteDialog?.addEventListener('close', () => {
    inviteURL.value = '';
    if (passkeyDialog) document.getElementById('passkey-continue').removeAttribute('href');
  });
  inviteURL?.addEventListener('focus', () => inviteURL.select());

  function openUser(row) {
    const f = userForm.elements;
    const user = row?.dataset;
    userForm.dataset.version = user?.version || '';
    f.username.value = user?.name || '';
    f.username.readOnly = !!user;
    f.fullName.value = user?.fullName || '';
    f.email.value = user?.email || '';
    f.role.value = user?.role || 'user';
    f.role.disabled = user?.self === 'true';
    f.uid.value = user && user.uid !== '-1' ? user.uid : '';
    document.getElementById('user-title').textContent = user ? 'Edit user' : 'Add user';
    document.getElementById('user-help').textContent = user
      ? 'Changing the UID revokes active Garm sessions. A role change signs the user out and cancels outstanding enrolment links.'
      : 'After confirmation you’ll get a one-time link to share with this user.';
    userError.hidden = true;
    userEditor.showModal();
  }

  async function changeUser(body) {
    const b = await post('/api/users/begin', body);
    const cred = await navigator.credentials.get(getOpts(b.options));
    const result = await post('/api/users/finish?id=' + encodeURIComponent(b.id), assertionJSON(cred));
    userEditor.close();
    if (result.link) {
      document.getElementById('invite-name').textContent = body.name;
      inviteURL.value = result.link;
      inviteDialog.querySelector('[data-action="user-copy"]').textContent = 'Copy link';
      inviteDialog.showModal();
    } else {
      flash(body.action === 'remove' ? 'User removed' : 'User updated');
    }
    await refresh();
  }

  async function changePasskey(action, row, name) {
    const b = await post('/api/passkeys/begin', {
      action, name, id: row ? Number(row.id) : undefined, version: row?.version,
    });
    const cred = await navigator.credentials.get(getOpts(b.options));
    const result = await post('/api/passkeys/finish?id=' + encodeURIComponent(b.id), assertionJSON(cred));
    if (action === 'remove') {
      location.replace('/login');
    } else if (action === 'rename') {
      flash('Passkey renamed');
      await refresh();
    } else {
      inviteURL.value = result.link;
      document.getElementById('passkey-continue').href = result.link;
      inviteDialog.querySelector('[data-action="user-copy"]').textContent = 'Copy link';
      inviteDialog.showModal();
    }
  }

  const clientForm = document.getElementById('client-form');
  const connectDialog = document.getElementById('client-connect');
  function showConnect(name) {
    const { port } = clientForm.dataset;
    if (!port) return;
    const host = location.hostname.replace(/^\[|\]$/g, '');
    const cmd = document.getElementById('client-connect-cmd');
    cmd.value = 'garm connect ' + host + (port === '2222' ? '' : ' --port ' + port) +
      ' --name claude -- claude';
    document.getElementById('client-connect-name').textContent = name;
    connectDialog.querySelector('[data-action="client-connect-copy"]').textContent = 'Copy command';
    connectDialog.showModal();
  }
  async function changeClient(body) {
    const b = await post('/api/clients/begin', body);
    const message = body.action === 'add' ? 'Register client' : 'Remove client and revoke its sessions';
    if (!confirm(message + ' “' + body.name + '” for ' + body.owner + '?\n' + b.fingerprint)) return;
    const cred = await navigator.credentials.get(getOpts(b.options));
    await post('/api/clients/finish?id=' + encodeURIComponent(b.id), assertionJSON(cred));
    if (body.action === 'add') {
      clientForm.reset();
      flash('Client registered');
      showConnect(body.name);
    } else {
      flash('Client removed');
    }
    await refresh();
  }

  const actions = {
    'client-add'() {
      if (!clientForm.reportValidity()) return;
      const f = clientForm.elements;
      const publicKey = f.publicKey.value.trim();
      if (publicKey.includes('PRIVATE KEY')) throw new Error('Use the public .pub file only.');
      return changeClient({ action: 'add', owner: f.owner.value, name: f.clientName.value.trim(), publicKey });
    },
    async 'client-copy'(el) {
      await navigator.clipboard.writeText(el.closest('article').querySelector('.fingerprint').textContent);
      el.textContent = 'Copied';
    },
    'client-connect'(el) { showConnect(el.closest('article').dataset.name); },
    'client-connect-close'() { connectDialog.close(); },
    async 'client-connect-copy'(el) {
      const cmd = document.getElementById('client-connect-cmd');
      try {
        await navigator.clipboard.writeText(cmd.value);
        el.textContent = 'Copied';
      } catch (_) {
        cmd.select();
        el.textContent = 'Copy manually';
      }
    },
    'client-remove'(el) {
      const { name, owner, fp } = el.closest('article').dataset;
      return changeClient({ action: 'remove', owner, name, fingerprint: fp });
    },
    'passkey-add'() { return changePasskey('enroll'); },
    'passkey-rename'(el) {
      const row = el.closest('article').dataset;
      const name = prompt('Passkey name in Garm (up to 40 characters)', row.name)?.trim();
      if (name && name !== row.name) return changePasskey('rename', row, name);
    },
    'passkey-remove'(el) {
      const row = el.closest('article').dataset;
      if (confirm('Remove “' + row.name + '” (#' + row.id + ') from Garm? Confirm with another passkey. You will be signed out on every device.')) {
        return changePasskey('remove', row);
      }
    },
    'user-add'() { openUser(); },
    'user-edit'(el) { openUser(el.closest('article')); },
    'user-cancel'() { userEditor.close(); },
    'user-close'() { inviteDialog.close(); },
    async 'user-copy'(el) {
      try {
        await navigator.clipboard.writeText(inviteURL.value);
        el.textContent = 'Copied';
      } catch (_) {
        inviteURL.select();
        el.textContent = 'Copy manually';
      }
    },
    async 'user-save'() {
      if (!userForm.reportValidity()) return;
      const f = userForm.elements;
      const version = userForm.dataset.version;
      const body = { action: version ? 'edit' : 'add', version, name: f.username.value.trim(),
        fullName: f.fullName.value, email: f.email.value,
        role: f.role.value, uid: f.uid.value === '' ? null : f.uid.valueAsNumber };
      userError.hidden = true;
      userForm.inert = true;
      try {
        await changeUser(body);
      } catch (e) {
        userError.textContent = e.name === 'NotAllowedError' ? 'Cancelled' : e.message;
        userError.hidden = false;
      } finally {
        userForm.inert = false;
      }
    },
    'user-invite'(el) {
      const { name, version } = el.closest('article').dataset;
      if (confirm('Replace all unused enrolment links for ' + name + '?')) {
        return changeUser({ action: 'invite', name, version });
      }
    },
    'user-remove'(el) {
      const { name, version } = el.closest('article').dataset;
      if (confirm('Remove ' + name + '? This permanently deletes their SSH keys and passkeys and revokes their Garm sessions.')) {
        return changeUser({ action: 'remove', name, version });
      }
    },
    'key-create'() {
      if (!keyForm.reportValidity()) return;
      const action = keyForm.elements.source.value;
      const name = keyForm.elements.keyName.value.trim();
      return changeKey({ action, name }, action === 'import' ? fileInput.files[0] : null);
    },
    'key-remove'(el) {
      const { name, fp } = el.closest('article').dataset;
      if (!confirm('Permanently delete “' + name + '” for ' + keyForm.dataset.owner + '?\n' + fp +
          '\n\nGarm will delete the private key. Existing SSH connections stay open.')) return;
      return changeKey({ action: 'remove', name, fingerprint: fp });
    },
    async 'key-copy'(el) {
      await navigator.clipboard.writeText(el.closest('article').querySelector('pre').textContent);
      flash('Public key copied');
    },
    'key-download'(el) {
      const row = el.closest('article');
      const link = document.createElement('a');
      link.download = row.dataset.name + '.pub';
      link.href = URL.createObjectURL(new Blob([row.querySelector('pre').textContent + '\n'], { type: 'text/plain' }));
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    },
    'rule-new'() { openRule(); },
    'rule-edit'(el) { openRule(el.closest('[data-index]')); },
    'rule-cancel'() { editor.close(); },
    'rule-up'(el) { return changeRow(el, 'up'); },
    'rule-down'(el) { return changeRow(el, 'down'); },
    'rule-remove'(el) { return changeRow(el, 'remove'); },
    async 'rule-save'() {
      if (!form.reportValidity()) return;
      const rule = {};
      for (const [key, value] of new FormData(form)) rule[key] = value.trim();
      rule.Forwarded = rule.Action !== 'deny' && fields.Forwarded.checked;
      const index = form.dataset.index;
      ruleError.hidden = true;
      form.inert = true;
      try {
        if (index === '') await changeRules('add', undefined, rule);
        else await changeRules('edit', Number(index), rule);
      } catch (e) {
        ruleError.textContent = e.name === 'NotAllowedError' ? 'Cancelled' : e.message;
        ruleError.hidden = false;
        ruleError.scrollIntoView({ block: 'nearest' });
      } finally {
        form.inert = false;
      }
    },
    async 'host-add'(el) {
      if (!el.form.reportValidity()) return;
      const fields = el.form.elements;
      await reviewHost({ action: 'add', host: fields.host.value.trim(), port: fields.port.valueAsNumber });
    },
    async 'host-remove'(el) {
      await reviewHost({ action: 'remove', host: el.dataset.host, fingerprint: el.dataset.fp });
    },
    'host-cancel'() { review.close(); },
    'host-trust'(el) {
      trustForm.reset();
      trustForm.dataset.fp = el.dataset.fp;
      // The name is the client's word for where it was connecting: a starting point to check.
      trustForm.elements.host.value = el.dataset.host || '';
      document.getElementById('trust-hint').hidden = !el.dataset.host;
      document.getElementById('trust-type').textContent = el.dataset.type;
      document.getElementById('trust-fp').textContent = el.dataset.fp;
      trustError.hidden = true;
      trustDialog.showModal();
    },
    'host-trust-cancel'() { trustDialog.close(); },
    async 'host-trust-save'() {
      if (!trustForm.reportValidity()) return;
      trustError.hidden = true;
      trustForm.inert = true;
      try {
        const change = await post('/api/hosts/begin', { action: 'trust', host: trustForm.elements.host.value.trim(), fingerprint: trustForm.dataset.fp });
        const cred = await navigator.credentials.get(getOpts(change.options));
        await post('/api/hosts/finish?id=' + encodeURIComponent(change.id), assertionJSON(cred));
        trustDialog.close();
        flash('Host key trusted');
        await refresh();
      } catch (e) {
        trustError.textContent = e.name === 'NotAllowedError' ? 'Cancelled' : e.message;
        trustError.hidden = false;
      } finally {
        trustForm.inert = false;
      }
    },
    async 'host-confirm'() {
      const change = hostChange;
      review.close();
      const cred = await navigator.credentials.get(getOpts(change.options));
      await post('/api/hosts/finish?id=' + encodeURIComponent(change.id), assertionJSON(cred));
      document.getElementById('host-form').reset();
      flash('Host keys updated');
      await refresh();
    },
    async login(el) {
      const b = await post('/api/login/begin');
      const cred = await navigator.credentials.get(getOpts(b.options));
      await post('/api/login/finish?id=' + encodeURIComponent(b.id), assertionJSON(cred));
      location.href = el.dataset.next || '/';
    },
    async enroll(el) {
      const base = '/api/enroll/' + encodeURIComponent(el.dataset.token);
      const name = (document.getElementById('pkname').value || '').trim();
      const b = await post(base + '/begin', { name });
      const cred = await navigator.credentials.create(createOpts(b.options));
      await post(base + '/finish?id=' + encodeURIComponent(b.id), attestationJSON(cred));
      location.href = '/settings';
    },
    async approve(el) {
      const base = '/api/requests/' + encodeURIComponent(el.dataset.id);
      const decision = el.dataset.decision;
      const b = await post(base + '/begin', { decision });
      const cred = await navigator.credentials.get(getOpts(b.options));
      await post(base + '/finish?decision=' + encodeURIComponent(decision), assertionJSON(cred));
      flash('Allowed');
      location.href = '/';
    },
    async deny(el) {
      await post('/api/requests/' + encodeURIComponent(el.dataset.id) + '/deny');
      flash('Denied');
      location.href = '/';
    },
    async revoke(el) {
      if (!confirm('Revoke session "' + el.dataset.name + '"? Its socket disappears and pending requests are denied.')) return;
      await post('/api/sessions/' + encodeURIComponent(el.dataset.id) + '/revoke');
      flash('Session revoked');
      refresh();
    },
    async 'push-enable'() {
      if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
        throw new Error('This browser cannot receive push here. On iPhone, open Garm from the Home Screen.');
      }
      const perm = await Notification.requestPermission();
      if (perm !== 'granted') throw new Error('Notifications were not allowed.');
      const reg = await navigator.serviceWorker.ready;
      const { key } = await (await fetch('/api/push/key', { credentials: 'same-origin' })).json();
      const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64uToBuf(key) });
      await post('/api/push/subscribe', sub.toJSON());
      flash('Notifications enabled on this device');
      pushState();
    },
    async 'push-test'() {
      const r = await post('/api/push/test');
      flash(r.sent ? 'Test sent to ' + r.sent + ' device(s)' : 'No device accepted the test push', !r.sent);
    },
  };

  document.addEventListener('click', async (ev) => {
    const el = ev.target.closest('[data-action]');
    if (!el || !actions[el.dataset.action]) return;
    ev.preventDefault();
    if (el.disabled || keyForm?.inert || (review && document.querySelector('[data-action]:disabled'))) return;
    el.disabled = true;
    try {
      await actions[el.dataset.action](el);
    } catch (e) {
      // A cancelled Face ID prompt is not an error worth shouting about.
      flash(e && e.name === 'NotAllowedError' ? 'Cancelled' : (e.message || String(e)), true);
    } finally {
      el.disabled = false;
    }
  });

  // ---- countdowns
  const tick = () => {
    const now = Date.now();
    for (const t of document.querySelectorAll('.timer')) {
      const end = +t.dataset.expires, start = +t.dataset.created;
      const left = Math.max(0, end - now);
      const s = Math.ceil(left / 1000);
      t.querySelector('span').textContent = left ? (s >= 60 ? Math.floor(s / 60) + 'm ' + (s % 60) + 's' : s + 's') + ' left' : 'timed out';
      t.querySelector('i').style.width = (end > start ? (100 * left) / (end - start) : 0) + '%';
      t.classList.toggle('low', left < 20000);
    }
  };
  setInterval(tick, 500);
  tick();

  // ---- live updates
  const live = document.querySelector('[data-live]');
  let refreshing = false, again = false;
  async function refresh() {
    if (!live) return;
    if (refreshing) { again = true; return; }
    refreshing = true;
    try {
      const r = await fetch(location.href, { credentials: 'same-origin', headers: { 'X-Fragment': '1' } });
      if (r.status === 401) { location.href = '/login'; return; }
      if (r.ok) {
        // Do not yank the page from under a tap or a Face ID prompt.
        const html = await r.text();
        if (clientForm || review || keyForm || userEditor || passkeyDialog || trustDialog) {
          // Keep the form and fingerprint dialog intact during live updates.
          const page = new DOMParser().parseFromString(html, 'text/html');
          const id = trustDialog ? 'log-list' : clientForm ? 'client-list' : passkeyDialog ? 'passkey-list' : review ? 'host-list' : keyForm ? 'key-list' : 'user-list';
          const list = page.getElementById(id);
          if (list) document.getElementById(id).replaceWith(list);
        } else if (!editor && !document.querySelector('[data-action]:disabled') && !document.querySelector('#profile-form.dirty')) {
          live.innerHTML = html;
        }
        const n = +r.headers.get('X-Pending') || 0;
        const badge = document.getElementById('badge');
        if (badge) { badge.textContent = n; badge.hidden = !n; }
        if (navigator.setAppBadge) (n ? navigator.setAppBadge(n) : navigator.clearAppBadge()).catch(() => {});
        tick();
        sweep();
        if (document.body.dataset.page === 'notifications') pushState();
      }
    } catch (_) {
    } finally {
      refreshing = false;
      if (again) { again = false; refresh(); }
    }
  }
  if (live) {
    const es = new EventSource('/events');
    es.addEventListener('change', refresh);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  }

  // Close notifications whose request is gone. Only the pending list knows
  // the full set, so only it sweeps.
  async function sweep() {
    if (document.body.dataset.page !== 'pending' || !('serviceWorker' in navigator)) return;
    try {
      const reg = await navigator.serviceWorker.getRegistration();
      if (!reg || !reg.getNotifications) return;
      const open = new Set([...document.querySelectorAll('[data-request]')].map((e) => e.dataset.request));
      for (const n of await reg.getNotifications()) if (!open.has(n.tag)) n.close();
    } catch (_) {}
  }

  async function pushState() {
    const el = document.getElementById('push-state');
    if (!el) return;
    if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
      el.textContent = 'Push is not available in this browser.';
      return;
    }
    const reg = await navigator.serviceWorker.getRegistration();
    const sub = reg && (await reg.pushManager.getSubscription());
    el.textContent = sub
      ? 'This device receives a notification for each request.'
      : (+el.dataset.subs ? 'Enabled on ' + el.dataset.subs + ' other device(s), not this one.' : 'Not enabled yet. Without it, requests only show on the Pending page.');
  }

  // ---- profile and user menu
  // A live update must not wipe a half-typed profile.
  document.addEventListener('input', (e) => {
    const form = e.target.closest('#profile-form');
    if (form) form.classList.add('dirty');
  });
  const who = document.querySelector('.who');
  if (who) {
    document.addEventListener('click', (e) => { if (!who.contains(e.target)) who.open = false; });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') who.open = false; });
  }

  // ---- sidebar
  // A short window scrolls the sidebar, which can leave the open settings page
  // out of view. Hidden links, as in the phone tab bar, are left alone.
  const current = document.querySelector('.tabs .sub .on');
  if (current) current.scrollIntoView({ block: 'nearest' });

  if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').then(pushState, () => {});
  sweep();
})();
