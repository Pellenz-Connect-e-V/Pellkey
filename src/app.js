'use strict';
/* PellKey UI. All crypto happens in the Rust backend; the UI only ever sees
   item metadata and the item it currently shows. */

const T = window.__TAURI__;
const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const errText = (e) => (typeof e === 'string' ? e : (e && e.message) || String(e));

/** Writes to PellKey's log (the backend scrubs it again). Never pass passwords, keys or content. */
const logLine = (level, msg) => { T.core.invoke('log_ui', { level, msg: String(msg) }).catch(() => {}); };

/** Every backend call. A failure is logged with the command name and the error text only:
 *  the arguments (passwords, keys, plain text) never reach the log. */
const invoke = (cmd, args) => T.core.invoke(cmd, args).catch((e) => {
  // NEEDS_PASSPHRASE is a question, not a failure, and names the key's owner.
  if (!errText(e).startsWith('NEEDS_PASSPHRASE:')) logLine('warn', `${cmd} fehlgeschlagen: ${errText(e)}`);
  throw e;
});
window.addEventListener('error', (e) => { const f = baseNameOf(e.filename); logLine('error', `Oberfläche: ${e.message}${f ? ` (${f}:${e.lineno})` : ''}`); });
window.addEventListener('unhandledrejection', (e) => logLine('error', `Oberfläche: ${errText(e.reason)}`));
function baseNameOf(p) { return String(p || '').split(/[\\/]/).pop(); }
const fmtDate = (s) => (s ? new Date(s * 1000).toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric' }) : '');
const baseName = (p) => String(p).split(/[\\/]/).pop();

const KINDS = [
  { id: 'all', label: 'Alle', icon: 'list-bullets' },
  { id: 'pgp', label: 'OpenPGP', icon: 'certificate' },
  { id: 'ssh', label: 'SSH', icon: 'terminal-window' },
  { id: 'minisign', label: 'minisign', icon: 'seal-check' },
];
const kindOf = (item) => KINDS.find((k) => k.id === item.kind) || { id: item.kind, label: item.kind, icon: 'key' };

/** Settings with their defaults; stored (not secret) in %APPDATA%\PellKey\settings.json. */
const DEFAULTS = {
  theme: 'system', zoom: 1, openLastVault: true,
  autoLockMinutes: 5, lockOnMinimize: false, clipboardSeconds: 30,
  pgpSuite: 'cv25519', pgpYears: 3, pgpEncryptToSelf: true, pgpEncryptArmor: false, pgpSignArmor: true,
  sshAlgo: 'ed25519',
  autoUpdate: true,
};
const pref = (k) => state.settings[k] ?? DEFAULTS[k];

const state = {
  settings: {}, path: '', items: [], folders: [],
  filter: { type: 'kind', id: 'all' }, selected: null, query: '', busy: false,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function renderIcons(root = document) {
  root.querySelectorAll('i[data-icon]').forEach((i) => { i.outerHTML = icon(i.dataset.icon); });
}

function show(screen) {
  document.body.dataset.screen = screen;
  const f = $(`#${screen} input:not([type=checkbox])`);
  if (f) setTimeout(() => f.focus(), 40);
}

function toast(msg, kind = '', ms = 3400) {
  const t = document.createElement('div');
  t.className = `toast ${kind}`; t.textContent = msg;
  $('#toasts').append(t);
  setTimeout(() => t.remove(), ms);
}

/** Opens a dialog; resolves with the form on OK, null on cancel. `check(form)` may return an error text. */
function modal({ title, body = '', ok = 'OK', cancel = 'Abbrechen', danger = false, wide = false, cls = '', sticky = false, onOpen, check }) {
  modal.cancel?.(); // never leave an older dialog waiting
  return new Promise((resolve) => {
    const root = $('#modal-root');
    root.innerHTML = `<div class="backdrop"><form class="modal ${wide ? 'wide' : ''} ${cls}" autocomplete="off" novalidate><h2>${esc(title)}</h2>${body}
      <div class="actions">${cancel ? `<button type="button" data-x>${esc(cancel)}</button>` : ''}${ok ? `<button class="${danger ? 'danger' : 'primary'}" type="submit">${esc(ok)}</button>` : ''}</div></form></div>`;
    renderIcons(root);
    const form = $('form', root);
    const close = (v) => { modal.cancel = null; root.innerHTML = ''; document.removeEventListener('keydown', onKey); resolve(v); };
    modal.cancel = () => close(null);
    const onKey = (e) => { if (e.key === 'Escape') close(null); };
    document.addEventListener('keydown', onKey);
    form.onsubmit = (e) => {
      e.preventDefault();
      if (!form.reportValidity()) return;
      const err = check?.(form);
      if (err) { toast(err, 'error'); return; }
      close(form);
    };
    form.querySelectorAll('[data-x]').forEach((b) => { b.onclick = () => close(null); });
    $('.backdrop', root).onmousedown = (e) => { if (!sticky && e.target.classList.contains('backdrop')) close(null); };
    onOpen?.(form, close);
    setTimeout(() => $('input:not([type=checkbox]):not([type=radio]), select, textarea, button.primary', form)?.focus(), 40);
  });
}

const confirmBox = (title, text, ok, danger = false) => modal({ title, body: `<p>${text}</p>`, ok, danger });

/** Runs an action with the button disabled; shows backend errors as toasts. */
async function busy(btn, label, fn) {
  if (state.busy) return undefined;
  state.busy = true; btn.disabled = true;
  const old = btn.innerHTML;
  if (label) btn.textContent = label;
  try { return await fn(); } catch (e) {
    toast(errText(e), 'error', 5000);
    const pane = btn.closest('.pane');
    pane?.classList.add('shake'); setTimeout(() => pane?.classList.remove('shake'), 350);
    return undefined;
  } finally { state.busy = false; btn.disabled = false; btn.innerHTML = old; }
}

/** Rough strength estimate for the meter only; the backend enforces the minimum length. */
function strength(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  return Math.min(1, (pw.length * Math.log2(pool || 1)) / 90);
}

/** The backend copies and clears: a page may only touch the clipboard while its window has the focus. */
async function copyText(text, what = 'Kopiert') {
  const secs = pref('clipboardSeconds');
  try { await invoke('clipboard_copy', { text, secs }); } catch (e) { toast(errText(e), 'error', 5000); return; }
  toast(secs > 0 ? `${what}. Die Zwischenablage wird in ${secs} s geleert.` : what);
}

async function saveText(defaultPath, text, label) {
  const ext = defaultPath.match(/\.(asc|pub|key)$/)?.[1];
  const p = await T.dialog.save({ defaultPath, filters: [...(ext ? [{ name: label, extensions: [ext] }] : []), { name: 'Alle Dateien', extensions: ['*'] }] });
  if (!p) return false;
  await invoke('write_text_file', { path: p, text });
  toast(`Gespeichert: ${baseName(p)}`);
  return true;
}

function persist() { invoke('set_settings', { settings: state.settings }).catch(() => {}); }

function applyTheme() {
  document.body.style.zoom = pref('zoom');
  const t = pref('theme');
  const dark = t === 'dark' || (t === 'system' && matchMedia('(prefers-color-scheme: dark)').matches);
  document.body.classList.toggle('dark', dark);
}

// ---------------------------------------------------------------------------
// Start: recent vaults
// ---------------------------------------------------------------------------

function renderRecent() {
  const list = state.settings.recent || [];
  $('#recent').innerHTML = list.map((p) => `<li data-p="${esc(p)}">${icon('lock-key')}<span class="p" title="${esc(p)}">${esc(p)}</span><button class="icon sm x" title="Aus der Liste entfernen">${icon('x')}</button></li>`).join('');
  $('#recent-empty').hidden = list.length > 0;
}

function remember(path) {
  state.settings.recent = [path, ...(state.settings.recent || []).filter((p) => p !== path)].slice(0, 8);
  state.settings.lastVault = path;
  persist();
}

$('#recent').onclick = (e) => {
  const li = e.target.closest('li'); if (!li) return;
  if (e.target.closest('.x')) {
    state.settings.recent = state.settings.recent.filter((p) => p !== li.dataset.p);
    persist(); renderRecent(); return;
  }
  openVault(li.dataset.p);
};

const pickFolder = (title) => T.dialog.open({ directory: true, title });

async function openVault(path) {
  if ((await invoke('vault_probe', { path })) !== 'vault') { toast('In diesem Ordner liegt kein PellKey-Tresor.', 'error'); return; }
  state.path = path;
  $('#lock-path').textContent = path;
  $('#unlock-pw').value = '';
  show('lock');
}

$('#btn-open').onclick = async () => { const p = await pickFolder('Tresor-Ordner wählen'); if (p) openVault(p); };

$('#btn-new').onclick = async () => {
  const p = await pickFolder('Leeren Ordner für den neuen Tresor wählen'); if (!p) return;
  const kind = await invoke('vault_probe', { path: p });
  if (kind === 'vault') { openVault(p); return; }
  if (kind === 'other') { toast('Der Ordner ist nicht leer. Wähle einen leeren Ordner oder ein frisches Git-Repository.', 'error', 5000); return; }
  state.path = p;
  $('#create-path').textContent = p;
  $('#create').reset(); $('#pw-meter').style.width = '0';
  show('create');
};

/** An empty folder for a vault that comes from a backup or from Git. */
async function pickEmptyFolder(title) {
  const p = await pickFolder(title); if (!p) return null;
  const kind = await invoke('vault_probe', { path: p });
  if (kind === 'empty' || kind === 'missing') return p;
  toast(kind === 'vault' ? 'In diesem Ordner liegt bereits ein Tresor. Wähle einen leeren Ordner.' : 'Der Ordner ist nicht leer. Wähle einen leeren Ordner.', 'error', 5000);
  return null;
}

$('#btn-restore').onclick = async () => {
  try {
    const file = await T.dialog.open({ title: 'Sicherung wählen', filters: [{ name: 'PellKey-Sicherung', extensions: ['zip'] }, { name: 'Alle Dateien', extensions: ['*'] }] });
    if (!file) return;
    const dir = await pickEmptyFolder('Leeren Ordner für den wiederhergestellten Tresor wählen'); if (!dir) return;
    await invoke('backup_restore', { file, dir });
    toast('Wiederhergestellt. Es gilt das Master-Passwort vom Zeitpunkt der Sicherung.', '', 7000);
    await openVault(dir);
  } catch (e) { toast(errText(e), 'error', 6000); }
};

const GIT_URL_FIELD = (value = '') => `<div class="field"><label for="g-url">Adresse des Repositorys</label><input id="g-url" name="url" type="text" spellcheck="false" autocomplete="off" required value="${esc(value)}" placeholder="https://github.com/verein/tresor.git">
  <p class="hint">Git muss installiert und bei diesem Server angemeldet sein. PellKey speichert keine Zugangsdaten.</p></div>`;

$('#btn-clone').onclick = async () => {
  try {
    const f = await modal({ title: 'Tresor aus Git holen', ok: 'Weiter', body: GIT_URL_FIELD() }); if (!f) return;
    const dir = await pickEmptyFolder('Leeren Ordner für den Tresor wählen'); if (!dir) return;
    toast('Hole Tresor ...');
    await invoke('git_clone', { url: f.url.value, dir });
    await openVault(dir);
  } catch (e) { toast(errText(e), 'error', 6000); }
};

document.querySelectorAll('[data-go]').forEach((b) => { b.onclick = () => show(b.dataset.go); });

// ---------------------------------------------------------------------------
// Create, recovery code, unlock, recover
// ---------------------------------------------------------------------------

$('#create-pw').oninput = (e) => {
  const s = strength(e.target.value);
  const m = $('#pw-meter');
  m.style.width = `${Math.max(4, s * 100)}%`;
  m.style.background = s < 0.5 ? 'var(--danger)' : s < 0.8 ? 'var(--warn)' : 'var(--ok)';
};

$('#create').onsubmit = (e) => {
  e.preventDefault();
  const pw = $('#create-pw').value;
  if (pw !== $('#create-pw2').value) { toast('Die Passwörter stimmen nicht überein.', 'error'); return; }
  busy($('#create-btn'), 'Lege Tresor an ...', async () => {
    const code = await invoke('vault_create', { path: state.path, password: pw });
    $('#create').reset();
    remember(state.path);
    showRecoveryCode(code, () => enterVault());
  });
};

function showRecoveryCode(code, then) {
  $('#recovery-code').textContent = code;
  $('#recovery-ok').checked = false;
  $('#recovery-done').disabled = true;
  state.lockedMeanwhile = false;
  // The code stays readable if the vault locks meanwhile: it is never shown again.
  $('#recovery-done').onclick = () => { $('#recovery-code').textContent = ''; if (state.lockedMeanwhile) lock('auto'); else then(); };
  show('recovery');
}
$('#recovery-ok').onchange = (e) => { $('#recovery-done').disabled = !e.target.checked; };

$('#lock').onsubmit = (e) => {
  e.preventDefault();
  busy($('#unlock-btn'), 'Entsperre ...', async () => {
    await invoke('vault_unlock', { path: state.path, password: $('#unlock-pw').value });
    $('#unlock-pw').value = '';
    remember(state.path);
    await enterVault();
  }).then(() => { if (document.body.dataset.screen === 'lock') $('#unlock-pw').select(); });
};

$('#btn-forgot').onclick = () => { $('#recover').reset(); show('recover'); };

$('#recover').onsubmit = (e) => {
  e.preventDefault();
  const pw = $('#recover-pw').value;
  if (pw !== $('#recover-pw2').value) { toast('Die Passwörter stimmen nicht überein.', 'error'); return; }
  busy($('#recover-btn'), 'Prüfe Code ...', async () => {
    await invoke('vault_recover', { path: state.path, code: $('#recover-code').value, password: pw });
    $('#recover').reset();
    remember(state.path);
    toast('Neues Master-Passwort gesetzt.');
    await enterVault();
  });
};

// ---------------------------------------------------------------------------
// Main: navigation
// ---------------------------------------------------------------------------

async function enterVault() {
  $('#vault-name').textContent = baseName(state.path);
  $('#vault-name').title = state.path;
  state.selected = null;
  $('#btn-sync').hidden = true;
  await refresh();
  show('main');
  updateSyncButton();
  offerOrphans();
}

/** Entries whose file is there but that are missing in the list, e.g. after a cloud folder brought back an old list. */
async function offerOrphans() {
  try {
    const n = await invoke('orphans_count'); if (!n) return;
    const ok = await modal({
      title: 'Einträge fehlen in der Liste', ok: 'Wieder aufnehmen', cancel: 'Nicht jetzt',
      body: `<p>Im Tresor ${n === 1 ? 'liegt ein Eintrag, der' : `liegen ${n} Einträge, die`} in der Liste ${n === 1 ? 'fehlt' : 'fehlen'}. Das passiert, wenn eine ältere PellKey-Version oder ein Cloud-Ordner die Liste überschrieben hat.</p>
        <p class="hint">Wieder aufgenommene Einträge heißen wie der Schlüssel selbst und stehen in keinem Ordner. Auch gelöschte Einträge können darunter sein, wenn ihre Datei zurückgekommen ist.</p>`,
    });
    if (!ok) return;
    const [added, bad] = await invoke('orphans_adopt');
    await refresh();
    toast(`${added === 1 ? '1 Eintrag' : `${added} Einträge`} wieder aufgenommen${bad ? `, ${bad} nicht lesbar` : ''}`, bad ? 'error' : '', 6000);
  } catch (e) { toast(errText(e), 'error', 5000); }
}

// Another window, Git or a cloud folder may have changed the vault meanwhile.
window.addEventListener('focus', async () => {
  if (document.body.dataset.screen !== 'main' || state.busy || $('#modal-root').children.length) return;
  try {
    const idx = await T.core.invoke('items_list');
    if (JSON.stringify([idx.items, idx.folders]) !== JSON.stringify([state.items, state.folders])) await refresh();
  } catch { /* the next action reports it */ }
});

async function refresh() {
  const idx = await invoke('items_list');
  state.items = idx.items;
  state.folders = idx.folders;
  if (state.filter.type === 'folder' && !state.folders.includes(state.filter.id)) state.filter = { type: 'kind', id: 'all' };
  if (state.selected && !state.items.some((i) => i.id === state.selected)) state.selected = null;
  renderNav(); renderList(); renderDetail();
}

function renderNav() {
  const f = state.filter;
  $('#nav-kinds').innerHTML = KINDS.map((k) => {
    const n = k.id === 'all' ? state.items.length : state.items.filter((i) => i.kind === k.id).length;
    const on = f.type === 'kind' && f.id === k.id;
    return `<button data-kind="${k.id}" class="${on ? 'on' : ''}">${icon(k.icon)}${esc(k.label)}<span class="n">${n || ''}</span></button>`;
  }).join('');
  $('#nav-folders').innerHTML = state.folders.length
    ? state.folders.map((name) => {
      const n = state.items.filter((i) => i.folder === name).length;
      const on = f.type === 'folder' && f.id === name;
      return `<button data-folder="${esc(name)}" class="${on ? 'on' : ''}">${icon('folder-simple')}<span class="f-label">${esc(name)}</span><span class="n">${n || ''}</span></button>`;
    }).join('')
    : '<p class="side-empty">Ordner sortieren Einträge, z. B. nach Kunde oder Projekt.</p>';
}

$('#nav-kinds').onclick = (e) => {
  const b = e.target.closest('[data-kind]'); if (!b) return;
  state.filter = { type: 'kind', id: b.dataset.kind }; afterFilter();
};
$('#nav-folders').onclick = (e) => {
  const b = e.target.closest('[data-folder]'); if (!b) return;
  state.filter = { type: 'folder', id: b.dataset.folder }; afterFilter();
};

function afterFilter() {
  if (state.selected && !visibleItems().some((i) => i.id === state.selected)) { state.selected = null; renderDetail(); }
  renderNav(); renderList();
}
$('#nav-folders').ondblclick = (e) => { const b = e.target.closest('[data-folder]'); if (b) renameFolder(b.dataset.folder); };

$('#btn-folder-new').onclick = async () => {
  const f = await modal({ title: 'Neuer Ordner', ok: 'Anlegen', body: `<div class="field"><label for="fn">Name</label><input id="fn" name="name" type="text" maxlength="60" required></div>` });
  if (!f) return;
  try {
    const name = await invoke('folder_create', { name: f.name.value });
    state.filter = { type: 'folder', id: name };
    await refresh();
  } catch (err) { toast(errText(err), 'error'); }
};

// Rename an entry. OpenPGP keys keep their user ID as name: the e-mail matching in
// "Text und E-Mail" reads the address from it.
const renameBtn = () => `<button type="button" class="icon sm rename" data-rename title="Umbenennen" aria-label="Umbenennen">${icon('pencil-simple')}</button>`;
$('#detail').addEventListener('click', async (e) => {
  if (!e.target.closest('[data-rename]')) return;
  const item = state.items.find((i) => i.id === state.selected); if (!item) return;
  const f = await modal({
    title: 'Umbenennen', ok: 'Umbenennen',
    body: `<div class="field"><label for="rn">Name</label><input id="rn" name="name" type="text" maxlength="200" required value="${esc(item.name)}"></div>`,
  });
  if (!f) return;
  try { await invoke('item_rename', { id: item.id, name: f.name.value }); await refresh(); toast('Umbenannt.'); }
  catch (err) { toast(errText(err), 'error'); }
});

async function renameFolder(old) {
  const f = await modal({
    title: 'Ordner umbenennen', ok: 'Umbenennen',
    body: `<div class="field"><label for="fn">Name</label><input id="fn" name="name" type="text" maxlength="60" required value="${esc(old)}"></div>`,
  });
  if (!f) return;
  try {
    const name = await invoke('folder_rename', { old, new: f.name.value });
    if (state.filter.type === 'folder') state.filter.id = name;
    await refresh();
  } catch (err) { toast(errText(err), 'error'); }
}

async function deleteFolder(name) {
  const n = state.items.filter((i) => i.folder === name).length;
  const ok = await confirmBox('Ordner löschen', `Der Ordner „${esc(name)}“ wird entfernt.${n ? ` Seine ${n} Einträge bleiben erhalten und stehen danach ohne Ordner unter „Alle“.` : ''}`, 'Ordner löschen', true);
  if (!ok) return;
  try { await invoke('folder_delete', { name }); await refresh(); } catch (err) { toast(errText(err), 'error'); }
}

// ---------------------------------------------------------------------------
// Main: list
// ---------------------------------------------------------------------------

const fprTag = (item) => (item.tags.find((t) => t.startsWith('fpr:')) || '').slice(4);
const keyId = (item) => (item.kind === 'ssh' ? fprTag(item).slice(7, 23) : fprTag(item).slice(-16));
const isCa = (item) => item.tags.includes('ca');
const isSecret = (item) => item.tags.includes('secret');

function visibleItems() {
  const f = state.filter;
  const q = state.query.trim().toLowerCase();
  return state.items
    .filter((i) => (f.type === 'folder' ? i.folder === f.id : f.id === 'all' || i.kind === f.id))
    .filter((i) => !q || i.name.toLowerCase().includes(q) || keyId(i).toLowerCase().includes(q))
    .sort((a, b) => a.name.localeCompare(b.name, 'de'));
}

function renderList() {
  const f = state.filter;
  const kind = f.type === 'kind' ? KINDS.find((k) => k.id === f.id) : null;
  const head = $('.list-head');
  head.querySelector('h1').textContent = kind ? kind.label : f.id;
  head.querySelectorAll('.folder-tools').forEach((x) => x.remove());
  if (f.type === 'folder') {
    const tools = document.createElement('span');
    tools.className = 'folder-tools row';
    tools.style.cssText = 'margin-left:auto;margin-right:8px;gap:2px';
    tools.innerHTML = `<button class="icon" data-ft="rename" title="Ordner umbenennen">${icon('pencil-simple')}</button><button class="icon" data-ft="delete" title="Ordner löschen">${icon('trash')}</button>`;
    tools.onclick = (e) => {
      const b = e.target.closest('[data-ft]'); if (!b) return;
      if (b.dataset.ft === 'rename') renameFolder(f.id); else deleteFolder(f.id);
    };
    head.insertBefore(tools, $('#btn-add'));
  }

  const list = visibleItems();
  $('#items').innerHTML = list.map((i) => {
    const k = kindOf(i);
    const sub = i.kind === 'pgp' || i.kind === 'minisign'
      ? `<span>${isSecret(i) ? 'Schlüsselpaar' : 'Öffentlich'}</span><code>${esc(keyId(i))}</code>`
      : i.kind === 'ssh'
        ? `<span>${isCa(i) ? 'Zertifizierungsstelle' : 'Schlüsselpaar'}</span><code>${esc(keyId(i))}</code>`
        : `<span>${esc(k.label)}</span><span>${fmtDate(i.updated)}</span>`;
    return `<li data-id="${i.id}" role="button" tabindex="0" aria-label="${esc(i.name)}" class="${i.id === state.selected ? 'on' : ''}"><span class="ico">${icon(k.icon)}</span><span class="t">${esc(i.name)}</span><span class="s">${sub}</span></li>`;
  }).join('');

  const empty = $('#items-empty');
  empty.hidden = list.length > 0;
  if (state.query) {
    empty.innerHTML = `<b>Nichts gefunden</b><p>Kein Eintrag passt zu „${esc(state.query)}“.</p>`;
  } else if (kind?.soon) {
    empty.innerHTML = `<b>Kommt bald</b><p>${esc(kind.soon)}</p>`;
  } else if (f.type === 'folder') {
    empty.innerHTML = '<b>Ordner ist leer</b><p>Öffne einen Eintrag und wähle in den Details diesen Ordner aus.</p>';
  } else {
    empty.innerHTML = '<b>Noch keine Schlüssel</b><p>Erzeuge einen neuen Schlüssel oder importiere einen vorhandenen.</p><button class="primary sm" id="empty-add">Schlüssel hinzufügen</button>';
    $('#empty-add').onclick = addItem;
  }
}

$('#items').onclick = (e) => {
  const li = e.target.closest('li[data-id]'); if (!li) return;
  state.selected = li.dataset.id;
  document.querySelectorAll('#items li').forEach((x) => x.classList.toggle('on', x === li));
  renderDetail();
};
$('#items').onkeydown = (e) => {
  const li = e.target.closest('li[data-id]'); if (!li) return;
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); li.click(); }
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault();
    (e.key === 'ArrowDown' ? li.nextElementSibling : li.previousElementSibling)?.focus();
  }
};
$('#search').oninput = (e) => { state.query = e.target.value; renderList(); };

// ---------------------------------------------------------------------------
// Main: details
// ---------------------------------------------------------------------------

let detailToken = 0;

async function renderDetail() {
  const el = $('#detail');
  const item = state.items.find((i) => i.id === state.selected);
  if (!item) {
    el.innerHTML = `<div class="detail-empty"><div>${icon('key')}Wähle links einen Eintrag aus.</div></div>`;
    return;
  }
  const token = ++detailToken;
  if (!['pgp', 'ssh', 'minisign'].includes(item.kind)) { el.innerHTML = genericDetail(item); bindDetail(item); return; }
  let info;
  try { info = await invoke({ ssh: 'ssh_info', minisign: 'ms_info', pgp: 'pgp_info' }[item.kind], { id: item.id }); } catch (e) { el.innerHTML = `<div class="detail-empty"><div>${esc(errText(e))}</div></div>`; return; }
  if (token !== detailToken) return; // a newer selection won
  if (item.kind === 'ssh') { el.innerHTML = sshDetail(item, info); bindSshDetail(item, info); return; }
  if (item.kind === 'minisign') { el.innerHTML = msDetail(item, info); bindMsDetail(item, info); return; }
  el.innerHTML = pgpDetail(item, info);
  bindDetail(item, info);
}

function folderSelect(item) {
  return `<select id="d-folder"><option value="">Kein Ordner</option>${state.folders.map((f) => `<option ${item.folder === f ? 'selected' : ''}>${esc(f)}</option>`).join('')}</select>`;
}

function genericDetail(item) {
  const k = kindOf(item);
  return `<div class="d-head"><span class="big-ico">${icon(k.icon)}</span><div><h1>${esc(item.name)}</h1><div class="sub"><span class="badge">${esc(k.label)}</span></div></div></div>
    <dl class="facts"><dt>Angelegt</dt><dd>${fmtDate(item.created)}</dd><dt>Geändert</dt><dd>${fmtDate(item.updated)}</dd><dt>Ordner</dt><dd>${folderSelect(item)}</dd></dl>
    ${dangerZone()}`;
}

const STATUS = { ok: ['ok', 'Gültig'], expired: ['warn', 'Abgelaufen'], revoked: ['danger', 'Widerrufen'], invalid: ['danger', 'Ungültig'] };

function pgpDetail(item, i) {
  const [cls, label] = STATUS[i.status] || STATUS.invalid;
  const soon = i.expires && i.status === 'ok' && i.expires * 1000 - Date.now() < 60 * 864e5;
  const subkeys = i.subkeys.map((s) => `<div class="subkey"><span class="fpr">${esc(s.fingerprint)}</span><span class="meta">${s.secret ? 'geheim vorhanden' : 'nur öffentlich'}</span>
      <span class="meta">${esc(s.algo)}, ${esc(s.usage.join(', ') || 'keine Nutzung')}</span><span class="meta">${s.expires ? `bis ${fmtDate(s.expires)}` : 'unbegrenzt'}</span></div>`).join('');
  return `<div class="d-head"><span class="big-ico">${icon('certificate')}</span><div><h1>${esc(i.name)}</h1>
      <div class="sub"><span class="badge ${cls}">${label}</span>${soon ? '<span class="badge warn">Läuft bald ab</span>' : ''}<span class="badge ${i.secret ? 'accent' : ''}">${i.secret ? 'Schlüsselpaar' : 'Nur öffentlich'}</span></div></div></div>
    <div class="d-actions">
      <button class="primary sm" data-a="copy">${icon('copy')}Öffentlichen Schlüssel kopieren</button>
      <button class="sm" data-a="export">${icon('download-simple')}Exportieren</button>
      ${i.secret ? `<button class="sm" data-a="export-secret">${icon('key')}Geheimen Schlüssel exportieren</button>` : ''}
      ${i.secret && i.status !== 'revoked' && i.status !== 'invalid' ? `<button class="sm" data-a="validity">${icon('arrows-clockwise')}Gültigkeit ändern</button>` : ''}
      ${i.has_revocation ? `<button class="sm" data-a="revocation">${icon('prohibit')}Widerrufszertifikat</button>` : ''}
    </div>
    <dl class="facts">
      <dt>Fingerabdruck</dt><dd class="fpr">${esc(i.fingerprint)}<button class="icon sm" data-a="copy-fpr" title="Fingerabdruck kopieren">${icon('copy')}</button></dd>
      <dt>Schlüssel-ID</dt><dd class="mono">${esc(i.keyid)}</dd>
      <dt>Verfahren</dt><dd>${esc(i.algo)}</dd>
      <dt>Erstellt</dt><dd>${fmtDate(i.created)}</dd>
      <dt>Gültig bis</dt><dd>${i.expires ? fmtDate(i.expires) : 'unbegrenzt'}</dd>
      <dt>Identitäten</dt><dd>${i.userids.map(esc).join('<br>') || '<span class="muted">keine</span>'}</dd>
      <dt>Ordner</dt><dd>${folderSelect(item)}</dd>
    </dl>
    <div class="d-section"><h3>Unterschlüssel</h3><div class="subkeys">${subkeys || '<p class="muted">Keine Unterschlüssel.</p>'}</div></div>
    ${dangerZone()}`;
}

function dangerZone() {
  return `<div class="d-section danger-zone"><p class="muted">Entfernt den Eintrag aus dem Tresor. In Git bleibt er in der Historie.</p><button class="sm danger" data-a="delete">${icon('trash')}Löschen</button></div>`;
}

function bindDetail(item, info) {
  const el = $('#detail');
  bindFolderSelect(item);
  el.onclick = async (e) => {
    const b = e.target.closest('[data-a]'); if (!b) return;
    const safe = (info?.name || item.name).replace(/[<>:"/\\|?*]+/g, '').trim().replace(/\s+/g, '_');
    try {
      switch (b.dataset.a) {
        case 'copy': await copyText(await invoke('pgp_export_public', { id: item.id }), 'Öffentlicher Schlüssel kopiert'); break;
        case 'copy-fpr': await copyText(info.fingerprint.replace(/\s/g, ''), 'Fingerabdruck kopiert'); break;
        case 'export': await saveText(`${safe}_${info.keyid}.asc`, await invoke('pgp_export_public', { id: item.id }), 'Öffentlicher Schlüssel'); break;
        case 'validity': await changeValidity(item, info); break;
        case 'export-secret': await exportSecret(item, `${safe}_${info.keyid}_geheim.asc`); break;
        case 'revocation': await saveText(`${safe}_${info.keyid}_widerruf.asc`, await invoke('pgp_revocation', { id: item.id }), 'Widerrufszertifikat'); break;
        case 'delete': await deleteItem(item, isSecret(item) ? ' Ohne Sicherung kannst du damit verschlüsselte Dateien danach nicht mehr öffnen.' : ''); break;
        default:
      }
    } catch (err) { toast(errText(err), 'error', 5000); }
  };
}

async function changeValidity(item, info) {
  const f = await modal({
    title: 'Gültigkeit ändern', ok: 'Ändern',
    body: `<p>Bisher gültig bis: <b>${info.expires ? fmtDate(info.expires) : 'unbegrenzt'}</b></p>
      <div class="field"><label for="v-years">Ab heute gültig für</label><select id="v-years" name="years">${YEARS.map(([v, l]) => opt(v, l, pref('pgpYears'))).join('')}</select></div>
      <p class="hint">Schlüssel und Fingerabdruck bleiben gleich. Gib danach den öffentlichen Schlüssel neu weiter, sonst sehen andere weiter das alte Datum.</p>`,
  });
  if (!f) return;
  await invoke('pgp_set_validity', { id: item.id, years: Number(f.years.value) });
  await refresh();
  toast('Gültigkeit geändert. Jetzt den öffentlichen Schlüssel neu verteilen.', '', 6000);
}

async function deleteItem(item, warning = '') {
  const ok = await confirmBox('Eintrag löschen', `„${esc(item.name)}“ wird aus dem Tresor entfernt.${warning}`, 'Löschen', true);
  if (!ok) return;
  await invoke('item_delete', { id: item.id });
  state.selected = null; await refresh(); toast('Gelöscht');
}

function bindFolderSelect(item) {
  $('#d-folder', $('#detail'))?.addEventListener('change', async (e) => {
    try { await invoke('item_move', { id: item.id, folder: e.target.value || null }); await refresh(); toast(e.target.value ? `In „${e.target.value}“ verschoben` : 'Aus dem Ordner genommen'); } catch (err) { toast(errText(err), 'error'); }
  });
}

const safeName = (s) => s.replace(/[<>:"/\\|?*@]+/g, '').trim().replace(/\s+/g, '_') || 'schluessel';

// ---------------------------------------------------------------------------
// SSH
// ---------------------------------------------------------------------------

const SSH_ALGOS = [['ed25519', 'Ed25519 (empfohlen)'], ['ecdsa', 'ECDSA P-256'], ['rsa4096', 'RSA 4096'], ['rsa3072', 'RSA 3072']];

function sshDetail(item, i) {
  const ca = i.ca;
  return `<div class="d-head"><span class="big-ico">${icon('terminal-window')}</span><div><h1>${esc(item.name)}${renameBtn()}</h1>
      <div class="sub"><span class="badge accent">Schlüsselpaar</span>${ca ? '<span class="badge ok">Zertifizierungsstelle</span>' : ''}</div></div></div>
    <div class="d-actions">
      <button class="primary sm" data-a="connect">${icon('terminal-window')}Verbinden</button>
      <button class="sm" data-a="copy">${icon('copy')}Öffentlichen Schlüssel kopieren</button>
      ${ca ? `<button class="sm" data-a="cert">${icon('seal-check')}Zertifikat ausstellen</button>` : ''}
      <button class="sm" data-a="export">${icon('download-simple')}Exportieren</button>
      <button class="sm" data-a="export-secret">${icon('key')}Privaten Schlüssel exportieren</button>
    </div>
    <dl class="facts">
      <dt>Fingerabdruck</dt><dd class="fpr">${esc(i.fingerprint)}<button class="icon sm" data-a="copy-fpr" title="Fingerabdruck kopieren">${icon('copy')}</button></dd>
      <dt>Verfahren</dt><dd>${esc(i.algo)}</dd>
      <dt>Kommentar</dt><dd>${i.comment ? esc(i.comment) : '<span class="muted">keiner</span>'}</dd>
      <dt>Angelegt</dt><dd>${fmtDate(item.created)}</dd>
      <dt>Ordner</dt><dd>${folderSelect(item)}</dd>
    </dl>
    <div class="d-section"><h3>Gespeicherte Ziele</h3>
      ${i.targets.length ? `<div class="targets">${i.targets.map((t, n) => `<div class="target"><span class="fpr">${esc(targetLabel(t))}</span><button class="sm" data-a="target" data-n="${n}">${icon('terminal-window')}Verbinden</button><button class="icon sm" data-a="target-del" data-n="${n}" title="Ziel entfernen" aria-label="Ziel entfernen">${icon('x')}</button></div>`).join('')}</div>`
    : '<p class="hint">Beim Verbinden lässt sich das Ziel merken. Es liegt verschlüsselt im Tresor.</p>'}</div>
    <div class="d-section"><h3>Öffentlicher Schlüssel</h3><div class="keyline">${esc(i.public)}</div>
      <p class="hint">Für <code>~/.ssh/authorized_keys</code> auf dem Server, oder bei GitHub und GitLab unter SSH-Schlüssel.</p></div>
    <div class="d-section"><h3>Zertifizierungsstelle</h3>
      <label class="check"><input type="checkbox" data-a="ca" ${ca ? 'checked' : ''}><span>Diesen Schlüssel als SSH-CA verwenden<small>Damit stellst du Zertifikate für Benutzer- und Host-Schlüssel aus. Server vertrauen dann der CA statt jedem einzelnen Schlüssel.</small></span></label>
      ${ca ? `<p class="hint" style="margin-top:10px">Auf dem Server den öffentlichen Schlüssel als Datei ablegen und in <code>/etc/ssh/sshd_config</code> eintragen: <code>TrustedUserCAKeys /etc/ssh/pellkey_ca.pub</code></p>` : ''}
    </div>
    ${dangerZone()}`;
}

function bindSshDetail(item, info) {
  const el = $('#detail');
  bindFolderSelect(item);
  el.onclick = null;
  el.onclick = async (e) => {
    const b = e.target.closest('[data-a]'); if (!b || b.dataset.a === 'ca') return;
    const base = safeName(item.name);
    try {
      switch (b.dataset.a) {
        case 'copy': await copyText(info.public, 'Öffentlicher Schlüssel kopiert'); break;
        case 'copy-fpr': await copyText(info.fingerprint, 'Fingerabdruck kopiert'); break;
        case 'export': await saveText(`${base}.pub`, `${info.public}\n`, 'Öffentlicher Schlüssel'); break;
        case 'export-secret': await exportSshPrivate(item, base); break;
        case 'cert': await issueCert(item); break;
        case 'connect': await sshConnect(item); break;
        case 'target': await sshOpen(item, info.targets[b.dataset.n]); break;
        case 'target-del': await invoke('ssh_target_set', { id: item.id, target: info.targets[b.dataset.n], keep: false }); await refresh(); toast('Ziel entfernt'); break;
        case 'delete': await deleteItem(item, ' Server, die nur diesen Schlüssel kennen, kannst du danach nicht mehr erreichen.'); break;
        default:
      }
    } catch (err) { toast(errText(err), 'error', 5000); }
  };
  $('[data-a="ca"]', el).onchange = async (e) => {
    try { await invoke('ssh_set_ca', { id: item.id, ca: e.target.checked }); await refresh(); } catch (err) { toast(errText(err), 'error'); }
  };
}

const targetLabel = (t) => `${t.user}@${t.host}${t.port === 22 ? '' : `, Port ${t.port}`}`;

async function sshOpen(item, t) {
  await invoke('ssh_connect', { id: item.id, host: t.host, user: t.user, port: t.port });
  toast(`Terminal geöffnet: ${targetLabel(t)}`);
}

async function sshConnect(item) {
  const f = await modal({
    title: 'SSH-Verbindung öffnen', ok: 'Verbinden',
    body: `<p class="muted">Mit Schlüssel <b>${esc(item.name)}</b></p>
      <div class="field"><label for="x-host">Server</label><input id="x-host" name="host" type="text" spellcheck="false" autocomplete="off" placeholder="z. B. server.example.org oder 192.168.1.20" required></div>
      <div class="grid2">
        <div class="field"><label for="x-user">Benutzername</label><input id="x-user" name="user" type="text" spellcheck="false" autocomplete="off" required></div>
        <div class="field"><label for="x-port">Port</label><input id="x-port" name="port" type="number" min="1" max="65535" value="22" required></div>
      </div>
      <label class="check"><input type="checkbox" name="keep" checked><span>Ziel bei diesem Schlüssel merken</span></label>
      <p class="hint">Öffnet ein Terminal mit <code>ssh</code>. Der Schlüssel liegt dafür kurz in einem privaten Ordner und wird gelöscht, sobald du das Terminal schließt oder den Tresor sperrst.</p>`,
    check: (form) => {
      const n = Number(form.port.value);
      return !form.host.value.trim() ? 'Server angeben.' : !form.user.value.trim() ? 'Benutzername angeben.'
        : !(Number.isInteger(n) && n >= 1 && n <= 65535) ? 'Port zwischen 1 und 65535 angeben.' : null;
    },
  });
  if (!f) return;
  const t = { user: f.user.value.trim(), host: f.host.value.trim(), port: Number(f.port.value) };
  await sshOpen(item, t);
  if (f.keep.checked) { await invoke('ssh_target_set', { id: item.id, target: t, keep: true }); await refresh(); }
}

async function exportSshPrivate(item, base) {
  const f = await modal({
    title: 'Privaten Schlüssel exportieren', ok: 'Weiter',
    body: `<p>Für die Verwendung mit <code>ssh</code> oder anderen Programmen. Eine Passphrase schützt die Datei, falls sie in falsche Hände gerät.</p>
      <div class="field"><label for="p1">Passphrase (empfohlen)</label><input id="p1" name="p1" type="password"></div>
      <div class="field"><label for="p2">Wiederholen</label><input id="p2" name="p2" type="password"></div>
      <p class="hint">Leer lassen für eine Datei ohne Passphrase. Dann kann jeder mit Zugriff auf die Datei den Schlüssel benutzen.</p>`,
    check: (form) => (form.p1.value !== form.p2.value ? 'Die Passphrasen stimmen nicht überein.'
      : form.p1.value && form.p1.value.length < 8 ? 'Die Passphrase braucht mindestens 8 Zeichen.' : null),
  });
  if (!f) return;
  const text = await invoke('ssh_export_private', { id: item.id, passphrase: f.p1.value || null });
  await saveText(base, text, 'Privater Schlüssel');
}

async function sshGenerate() {
  const f = await modal({
    title: 'SSH-Schlüssel erzeugen', ok: 'Erzeugen',
    body: `<div class="field"><label for="s-name">Name im Tresor</label><input id="s-name" name="name" type="text" placeholder="z. B. Laptop, GitHub, Server Büro"></div>
      <div class="field"><label for="s-comment">Kommentar im Schlüssel</label><input id="s-comment" name="comment" type="text" spellcheck="false" placeholder="z. B. name@laptop">
        <p class="hint">Steht am Ende des öffentlichen Schlüssels und hilft, ihn auf Servern wiederzuerkennen.</p></div>
      <div class="field"><label for="s-algo">Verfahren</label><select id="s-algo" name="algo">${SSH_ALGOS.map(([v, l]) => opt(v, l, pref('sshAlgo'))).join('')}</select></div>
      <label class="check"><input type="checkbox" name="ca"><span>Als Zertifizierungsstelle (CA) verwenden<small>Für eigene SSH-Zertifikate. Lässt sich später in den Details ändern.</small></span></label>`,
    check: (form) => (!form.name.value.trim() && !form.comment.value.trim() ? 'Name oder Kommentar angeben.' : null),
  });
  if (!f) return;
  toast(f.algo.value.startsWith('rsa') ? 'Erzeuge RSA-Schlüssel, das dauert einen Moment ...' : 'Erzeuge Schlüssel ...');
  try {
    let meta = await invoke('ssh_generate', { name: f.name.value, comment: f.comment.value, algo: f.algo.value });
    if (f.ca.checked) meta = await invoke('ssh_set_ca', { id: meta.id, ca: true });
    await intoCurrentFolder([meta]);
    state.selected = meta.id;
    await refresh();
    toast('Schlüssel erzeugt');
  } catch (err) { toast(errText(err), 'error', 5000); }
}

/** A wrong passphrase asks again instead of ending the import. */
const isWrongPassphrase = (msg, given) => given !== null && /falsche passphrase/i.test(msg);
const WRONG_PASSPHRASE = '<p class="error-text">Die Passphrase war falsch.</p>';

async function sshImport(prefillPath) {
  let source = prefillPath ? { path: prefillPath } : null;
  let name = null;
  if (!source) {
    const f = await modal({
      title: 'SSH-Schlüssel importieren', ok: 'Importieren', wide: true,
      body: `<div class="field"><label for="si-text">Privaten Schlüssel einfügen</label><textarea id="si-text" name="text" spellcheck="false" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
        <p class="hint">OpenSSH (id_ed25519, id_rsa, id_ecdsa) oder PuTTY (.ppk). Eine Passphrase wird beim Import entfernt, danach schützt der Tresor den Schlüssel.</p></div>
        <div class="field"><label for="si-name">Name im Tresor (optional)</label><input id="si-name" name="name" type="text"></div>
        <button type="button" id="si-file">${icon('folder-open')}Aus Datei importieren</button>`,
      onOpen: (form, close) => {
        $('#si-file', form).onclick = async () => {
          const p = await T.dialog.open({ title: 'Privaten SSH-Schlüssel wählen', filters: [{ name: 'Alle Dateien', extensions: ['*'] }, { name: 'PuTTY', extensions: ['ppk'] }] });
          if (p) close({ path: p, name: { value: form.name.value } });
        };
      },
      check: (form) => (!form.text.value.trim() ? 'Füge einen Schlüssel ein oder wähle eine Datei.' : null),
    });
    if (!f) return;
    source = f.path ? { path: f.path } : { text: f.text.value };
    name = f.name.value || null;
  }
  let passphrase = null;
  for (;;) {
    try {
      const meta = await invoke('ssh_import', { ...source, name, passphrase });
      await intoCurrentFolder([meta]);
      state.selected = meta.id;
      await refresh();
      toast(`Importiert: ${meta.name}`);
      return;
    } catch (err) {
      const msg = errText(err);
      const wrong = isWrongPassphrase(msg, passphrase);
      if (!msg.startsWith('NEEDS_PASSPHRASE:') && !wrong) { toast(msg, 'error', 6000); return; }
      const p = await modal({
        title: 'Passphrase eingeben', ok: 'Entsperren',
        body: `${wrong ? WRONG_PASSPHRASE : ''}<p>Dieser SSH-Schlüssel ist mit einer Passphrase geschützt. PellKey entfernt sie beim Import, der Tresor schützt den Schlüssel danach.</p>
          <div class="field"><label for="pp">Passphrase</label><input id="pp" name="pp" type="password" required></div>`,
      });
      if (!p) return;
      passphrase = p.pp.value;
    }
  }
}

const CERT_DAYS = [[1, '1 Tag'], [7, '1 Woche'], [30, '30 Tage'], [90, '90 Tage'], [365, '1 Jahr'], [1825, '5 Jahre']];

async function issueCert(ca) {
  const others = state.items.filter((i) => i.kind === 'ssh' && i.id !== ca.id).sort((a, b) => a.name.localeCompare(b.name, 'de'));
  const f = await modal({
    title: 'SSH-Zertifikat ausstellen', ok: 'Ausstellen', wide: true,
    body: `<p class="muted">Signiert von <b>${esc(ca.name)}</b></p>
      <div class="seg" role="radiogroup">
        <label><input type="radio" name="type" value="user" checked><span>Benutzer</span></label>
        <label><input type="radio" name="type" value="host"><span>Host (Server)</span></label>
      </div>
      <div class="field"><label for="c-pub">Öffentlicher Schlüssel, der zertifiziert wird</label>
        <textarea id="c-pub" name="pub" spellcheck="false" style="height:84px" placeholder="ssh-ed25519 AAAA... name@rechner"></textarea>
        ${others.length ? `<div class="row" style="margin-top:8px"><select id="c-from" aria-label="Schlüssel aus dem Tresor"><option value="">Aus dem Tresor übernehmen ...</option>${others.map((i) => `<option value="${i.id}">${esc(i.name)}</option>`).join('')}</select></div>` : ''}</div>
      <div class="grid2">
        <div class="field"><label for="c-id">Kennung (Key-ID)</label><input id="c-id" name="keyid" type="text" spellcheck="false"><p class="hint">Steht im Server-Log, z. B. der Name der Person.</p></div>
        <div class="field"><label for="c-days">Gültigkeit</label><select id="c-days" name="days">${CERT_DAYS.map(([v, l]) => opt(v, l, 30)).join('')}</select></div>
      </div>
      <div class="field"><label for="c-princ" id="c-princ-label">Erlaubte Benutzernamen</label><input id="c-princ" name="principals" type="text" spellcheck="false" placeholder="z. B. anna, deploy">
        <p class="hint" id="c-princ-hint">Mit Komma trennen. Nur unter diesen Namen darf sich der Schlüssel anmelden.</p></div>`,
    onOpen: (form) => {
      const from = $('#c-from', form);
      if (from) from.onchange = async () => {
        if (!from.value) return;
        form.pub.value = await invoke('ssh_public', { id: from.value });
        if (!form.keyid.value) form.keyid.value = state.items.find((i) => i.id === from.value)?.name || '';
      };
      form.querySelectorAll('[name="type"]').forEach((r) => {
        r.onchange = () => {
          const host = form.type.value === 'host';
          $('#c-princ-label', form).textContent = host ? 'Hostnamen' : 'Erlaubte Benutzernamen';
          $('#c-princ-hint', form).textContent = host ? 'Mit Komma trennen, so wie Clients den Server ansprechen, z. B. server.example.org, 10.0.0.5.' : 'Mit Komma trennen. Nur unter diesen Namen darf sich der Schlüssel anmelden.';
          form.principals.placeholder = host ? 'z. B. server.example.org' : 'z. B. anna, deploy';
        };
      });
    },
    check: (form) => (!form.pub.value.trim() ? 'Öffentlichen Schlüssel einfügen oder aus dem Tresor wählen.'
      : !form.keyid.value.trim() ? 'Eine Kennung angeben.'
        : !form.principals.value.trim() ? 'Mindestens einen Namen angeben.' : null),
  });
  if (!f) return;
  const host = f.type.value === 'host';
  const cert = await invoke('ssh_sign_cert', {
    ca: ca.id, publicKey: f.pub.value, host, keyId: f.keyid.value,
    principals: f.principals.value.split(','), validDays: Number(f.days.value),
  });
  await modal({
    title: 'Zertifikat ausgestellt', ok: 'Fertig', cancel: null, wide: true,
    body: `<div class="keyline">${esc(cert)}</div>
      <p class="hint">${host
        ? 'Auf dem Server neben den Host-Schlüssel legen und in <code>sshd_config</code> eintragen: <code>HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub</code>'
        : 'Neben den privaten Schlüssel legen, mit gleichem Namen plus <code>-cert.pub</code>, z. B. <code>~/.ssh/id_ed25519-cert.pub</code>. ssh nimmt es dann automatisch mit.'}</p>
      <div class="row"><button type="button" class="sm" data-c="copy">${icon('copy')}Kopieren</button><button type="button" class="sm" data-c="save">${icon('download-simple')}Speichern</button></div>`,
    onOpen: (form) => {
      form.querySelector('[data-c="copy"]').onclick = () => copyText(cert, 'Zertifikat kopiert');
      form.querySelector('[data-c="save"]').onclick = () => saveText(`${safeName(f.keyid.value)}-cert.pub`, `${cert}\n`, 'Zertifikat').catch((err) => toast(errText(err), 'error'));
    },
  });
}

// ---------------------------------------------------------------------------
// minisign (Tauri updater keys)
// ---------------------------------------------------------------------------

function msDetail(item, i) {
  return `<div class="d-head"><span class="big-ico">${icon('seal-check')}</span><div><h1>${esc(item.name)}${renameBtn()}</h1>
      <div class="sub"><span class="badge ${i.secret ? 'accent' : ''}">${i.secret ? 'Schlüsselpaar' : 'Nur öffentlich'}</span></div></div></div>
    <div class="d-actions">
      ${i.secret ? `<button class="primary sm" data-a="sign">${icon('pen-nib')}Datei signieren</button>` : ''}
      <button class="${i.secret ? '' : 'primary '}sm" data-a="copy">${icon('copy')}Öffentlichen Schlüssel kopieren</button>
      <button class="sm" data-a="export">${icon('download-simple')}Exportieren</button>
      ${i.secret ? `<button class="sm" data-a="export-secret">${icon('key')}Privaten Schlüssel exportieren</button>` : ''}
    </div>
    <dl class="facts">
      <dt>Schlüssel-ID</dt><dd class="fpr">${esc(i.keyid)}<button class="icon sm" data-a="copy-id" title="Schlüssel-ID kopieren">${icon('copy')}</button></dd>
      <dt>Verfahren</dt><dd>Ed25519</dd>
      <dt>Angelegt</dt><dd>${fmtDate(item.created)}</dd>
      <dt>Ordner</dt><dd>${folderSelect(item)}</dd>
    </dl>
    <div class="d-section"><h3>Öffentlicher Schlüssel</h3><div class="keyline">${esc(i.public_line)}</div>
      <p class="hint">Damit prüft jeder deine Signaturen, z. B. mit <code>minisign -Vm datei -P ${esc(i.public_line.slice(0, 8))}…</code></p></div>
    <div class="d-section"><h3>Tauri-Updater</h3>
      <p class="hint" style="margin-bottom:10px">Derselbe öffentliche Schlüssel wie oben, nur im Format, das Tauri erwartet. Steht dieser Wert in der <code>tauri.conf.json</code> einer App, nimmt sie nur Updates an, die mit diesem Schlüssel signiert sind. So erkennst du auch, zu welcher App der Schlüssel gehört.</p>
      <div class="keyline">${esc(i.tauri_pubkey)}</div>
      <div class="row" style="gap:8px;flex-wrap:wrap"><button class="sm" data-a="copy-tauri">${icon('copy')}Für tauri.conf.json kopieren</button>
        ${i.secret ? `<button class="sm" data-a="sign-tauri">${icon('pen-nib')}Updater-Signatur (.sig) erstellen</button><button class="sm" data-a="export-tauri">${icon('download-simple')}Als Tauri-Schlüsseldatei exportieren</button>` : ''}</div>
      <p class="hint" style="margin-top:10px">Der Wert gehört in <code>tauri.conf.json</code> unter <code>plugins.updater.pubkey</code>. Mit dem privaten Schlüssel werden die Installer signiert.</p>
    </div>
    ${dangerZone()}`;
}

function bindMsDetail(item, info) {
  const el = $('#detail');
  bindFolderSelect(item);
  el.onclick = async (e) => {
    const b = e.target.closest('[data-a]'); if (!b) return;
    const base = safeName(item.name);
    try {
      switch (b.dataset.a) {
        case 'copy': await copyText(info.public_line, 'Öffentlicher Schlüssel kopiert'); break;
        case 'copy-id': await copyText(info.keyid, 'Schlüssel-ID kopiert'); break;
        case 'copy-tauri': await copyText(info.tauri_pubkey, 'pubkey für tauri.conf.json kopiert'); break;
        case 'export': await saveText(`${base}.pub`, info.public_file, 'Öffentlicher Schlüssel'); break;
        case 'export-secret': await exportMsSecret(item, base, false); break;
        case 'export-tauri': await exportMsSecret(item, base, true); break;
        case 'sign': await msSignFile(item, false); break;
        case 'sign-tauri': await msSignFile(item, true); break;
        case 'delete': await deleteItem(item, info.secret ? ' Ohne Sicherung kannst du danach keine Updates mehr signieren, die installierte Apps annehmen.' : ''); break;
        default:
      }
    } catch (err) { toast(errText(err), 'error', 6000); }
  };
}

async function msSignFile(item, tauri, path) {
  path = path || await T.dialog.open({ title: tauri ? 'Installer oder Update-Paket wählen' : 'Datei zum Signieren wählen' });
  if (!path) return;
  const out = await invoke('ms_sign_file', { path, id: item.id, tauriFormat: tauri });
  toast(`Signatur gespeichert: ${baseName(out)}`, '', 5000);
}

async function exportMsSecret(item, base, tauri) {
  const f = await modal({
    title: tauri ? 'Als Tauri-Schlüsseldatei exportieren' : 'Privaten Schlüssel exportieren', ok: 'Weiter',
    body: `<p>${tauri
      ? 'Erzeugt eine Schlüsseldatei im Format von <code>tauri signer</code>, mit eigenem Passwort.'
      : 'Erzeugt eine Schlüsseldatei für das Programm <code>minisign</code>.'}</p>
      <div class="field"><label for="p1">Passwort für die Datei</label><input id="p1" name="p1" type="password" minlength="8" required></div>
      <div class="field"><label for="p2">Wiederholen</label><input id="p2" name="p2" type="password" required></div>`,
    check: (form) => (form.p1.value !== form.p2.value ? 'Die Passwörter stimmen nicht überein.' : null),
  });
  if (!f) return;
  toast('Verschlüssele Schlüssel ...');
  const text = await invoke('ms_export_secret', { id: item.id, password: f.p1.value, tauriFormat: tauri });
  await saveText(`${base}.key`, text, 'Privater Schlüssel');
}

async function msGenerate() {
  const f = await modal({
    title: 'minisign-Schlüssel erzeugen', ok: 'Erzeugen',
    body: `<div class="field"><label for="m-name">Name im Tresor</label><input id="m-name" name="name" type="text" placeholder="z. B. Updates GitMark"></div>
      <p class="hint">Ein minisign-Schlüssel (Ed25519) signiert Dateien und Updates für den Tauri-Updater. Pro App ein eigener Schlüssel ist sinnvoll.</p>`,
    check: (form) => (!form.name.value.trim() ? 'Einen Namen angeben.' : null),
  });
  if (!f) return;
  try {
    const meta = await invoke('ms_generate', { name: f.name.value });
    await intoCurrentFolder([meta]);
    state.selected = meta.id;
    await refresh();
    toast('Schlüssel erzeugt');
  } catch (err) { toast(errText(err), 'error', 5000); }
}

async function msImport(prefillPath) {
  let source = prefillPath ? { path: prefillPath } : null;
  let name = null;
  if (!source) {
    const f = await modal({
      title: 'minisign-Schlüssel importieren', ok: 'Importieren', wide: true,
      body: `<div class="field"><label for="mi-text">Schlüssel einfügen</label><textarea id="mi-text" name="text" spellcheck="false" style="height:110px" placeholder="untrusted comment: ..."></textarea>
        <p class="hint">Private Schlüssel von minisign oder <code>tauri signer generate</code> (die .key-Datei), oder öffentliche Schlüssel: .pub-Datei, die Zeile „RW…“ oder der pubkey-Wert aus tauri.conf.json.</p></div>
        <div class="field"><label for="mi-name">Name im Tresor</label><input id="mi-name" name="name" type="text" placeholder="z. B. Updates PellKey"></div>
        <button type="button" id="mi-file">${icon('folder-open')}Aus Datei importieren</button>`,
      onOpen: (form, close) => {
        $('#mi-file', form).onclick = async () => {
          const p = await T.dialog.open({ title: 'minisign- oder Tauri-Schlüssel wählen', filters: [{ name: 'Schlüssel', extensions: ['key', 'pub'] }, { name: 'Alle Dateien', extensions: ['*'] }] });
          if (p) close({ path: p, name: { value: form.name.value } });
        };
      },
      check: (form) => (!form.text.value.trim() ? 'Füge einen Schlüssel ein oder wähle eine Datei.' : null),
    });
    if (!f) return;
    source = f.path ? { path: f.path } : { text: f.text.value };
    name = f.name.value || null;
  }
  let passphrase = null;
  for (;;) {
    try {
      const meta = await invoke('ms_import', { ...source, name, passphrase });
      await intoCurrentFolder([meta]);
      state.selected = meta.id;
      await refresh();
      toast(`Importiert: ${meta.name}`);
      return;
    } catch (err) {
      const msg = errText(err);
      if (!msg.startsWith('NEEDS_PASSPHRASE:') && !msg.startsWith('Falsches')) { toast(msg, 'error', 6000); return; }
      const p = await modal({
        title: 'Passwort eingeben', ok: 'Entsperren',
        body: `${msg.startsWith('Falsches') ? '<p class="error-text">Das Passwort war falsch.</p>' : ''}<p>Dieser Schlüssel ist mit einem Passwort geschützt, bei Tauri ist es das aus <code>TAURI_SIGNING_PRIVATE_KEY_PASSWORD</code>. PellKey entfernt es beim Import, der Tresor schützt den Schlüssel danach.</p>
          <div class="field"><label for="pp">Passwort</label><input id="pp" name="pp" type="password" required></div>`,
      });
      if (!p) return;
      passphrase = p.pp.value;
    }
  }
}

async function exportSecret(item, defaultPath) {
  const f = await modal({
    title: 'Geheimen Schlüssel exportieren', ok: 'Weiter',
    body: `<p>Die Exportdatei wird mit einer eigenen Passphrase geschützt. Du brauchst sie beim Import in ein anderes Programm.</p>
      <div class="field"><label for="p1">Passphrase</label><input id="p1" name="p1" type="password" minlength="8" required></div>
      <div class="field"><label for="p2">Wiederholen</label><input id="p2" name="p2" type="password" required></div>`,
    check: (form) => (form.p1.value !== form.p2.value ? 'Die Passphrasen stimmen nicht überein.' : null),
  });
  if (!f) return;
  const text = await invoke('pgp_export_secret', { id: item.id, passphrase: f.p1.value });
  await saveText(defaultPath, text, 'Geheimer Schlüssel');
}

// ---------------------------------------------------------------------------
// New: generate or import
// ---------------------------------------------------------------------------

async function intoCurrentFolder(metas) {
  if (state.filter.type !== 'folder') return;
  for (const m of metas) await invoke('item_move', { id: m.id, folder: state.filter.id });
}

async function addItem() {
  const f = await modal({
    title: 'Neuer Eintrag', ok: null, wide: true,
    body: `<div class="tool-pick">
      <button type="button" data-n="gen">${icon('plus')}OpenPGP-Schlüssel erzeugen</button>
      <button type="button" data-n="imp">${icon('upload-simple')}OpenPGP importieren</button>
      <button type="button" data-n="ssh-gen">${icon('terminal-window')}SSH-Schlüssel erzeugen</button>
      <button type="button" data-n="ssh-imp">${icon('upload-simple')}SSH importieren</button>
      <button type="button" data-n="ms-gen">${icon('seal-check')}minisign-Schlüssel erzeugen</button>
      <button type="button" data-n="ms-imp">${icon('upload-simple')}minisign / Tauri importieren</button></div>`,
    onOpen: (form, close) => { form.querySelectorAll('[data-n]').forEach((b) => { b.onclick = () => close(b.dataset.n); }); },
  });
  if (f === 'gen') generateKey();
  if (f === 'imp') importKeys();
  if (f === 'ssh-gen') sshGenerate();
  if (f === 'ssh-imp') sshImport();
  if (f === 'ms-gen') msGenerate();
  if (f === 'ms-imp') msImport();
}
$('#btn-add').onclick = addItem;

const opt = (v, l, cur) => `<option value="${v}" ${String(cur) === String(v) ? 'selected' : ''}>${l}</option>`;
const SUITES = [['cv25519', 'Ed25519 / Cv25519 (empfohlen)'], ['rsa4096', 'RSA 4096'], ['rsa3072', 'RSA 3072']];
const YEARS = [[1, '1 Jahr'], [2, '2 Jahre'], [3, '3 Jahre'], [5, '5 Jahre'], [0, 'Unbegrenzt']];

async function generateKey() {
  const f = await modal({
    title: 'OpenPGP-Schlüssel erzeugen', ok: 'Erzeugen',
    body: `<div class="field"><label for="g-name">Name</label><input id="g-name" name="name" type="text"></div>
      <div class="field"><label for="g-mail">E-Mail-Adresse</label><input id="g-mail" name="email" type="text" spellcheck="false"></div>
      <div class="grid2">
        <div class="field"><label for="g-suite">Verfahren</label><select id="g-suite" name="suite">${SUITES.map(([v, l]) => opt(v, l, pref('pgpSuite'))).join('')}</select></div>
        <div class="field"><label for="g-years">Gültigkeit</label><select id="g-years" name="years">${YEARS.map(([v, l]) => opt(v, l, pref('pgpYears'))).join('')}</select></div>
      </div>
      <p class="hint">Die Gültigkeit lässt sich später in den Details ändern. Ein Widerrufszertifikat wird automatisch mit abgelegt.</p>`,
    check: (form) => (!form.name.value.trim() && !form.email.value.trim() ? 'Name oder E-Mail-Adresse angeben.' : null),
  });
  if (!f) return;
  toast('Erzeuge Schlüssel ...');
  try {
    const meta = await invoke('pgp_generate', { name: f.name.value, email: f.email.value, suite: f.suite.value, years: Number(f.years.value) });
    await intoCurrentFolder([meta]);
    state.selected = meta.id;
    await refresh();
    toast('Schlüssel erzeugt');
  } catch (err) { toast(errText(err), 'error', 5000); }
}

async function importKeys(prefillPath) {
  let source = prefillPath ? { path: prefillPath } : null;
  if (!source) {
    const f = await modal({
      title: 'OpenPGP-Schlüssel importieren', ok: 'Importieren', wide: true,
      body: `<div class="field"><label for="imp-text">Schlüssel einfügen</label><textarea id="imp-text" name="text" spellcheck="false" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"></textarea>
        <p class="hint">Öffentliche und geheime Schlüssel, auch mehrere auf einmal. Gleiche Schlüssel werden zusammengeführt.</p></div>
        <button type="button" id="imp-file">${icon('folder-open')}Aus Datei importieren</button>`,
      onOpen: (form, close) => {
        $('#imp-file', form).onclick = async () => {
          const p = await T.dialog.open({ title: 'Schlüsseldatei wählen', filters: [{ name: 'OpenPGP', extensions: ['asc', 'gpg', 'pgp', 'key', 'pub', 'sec'] }, { name: 'Alle Dateien', extensions: ['*'] }] });
          if (p) close({ path: p });
        };
      },
      check: (form) => (!form.text.value.trim() ? 'Füge einen Schlüssel ein oder wähle eine Datei.' : null),
    });
    if (!f) return;
    source = f.path ? { path: f.path } : { text: f.text.value };
  }
  let passphrase = null;
  let owner = '';
  for (;;) {
    try {
      const metas = await invoke('pgp_import', { ...source, passphrase });
      await intoCurrentFolder(metas);
      if (metas.length === 1) state.selected = metas[0].id;
      await refresh();
      toast(metas.length === 1 ? `Importiert: ${metas[0].name}` : `${metas.length} Schlüssel importiert`);
      return;
    } catch (err) {
      const msg = errText(err);
      const wrong = isWrongPassphrase(msg, passphrase);
      if (!msg.startsWith('NEEDS_PASSPHRASE:') && !wrong) { toast(msg, 'error', 5000); return; }
      if (!wrong) owner = msg.slice(17);
      const p = await modal({
        title: 'Passphrase eingeben', ok: 'Entsperren',
        body: `${wrong ? WRONG_PASSPHRASE : ''}<p>Der geheime Schlüssel von <b>${esc(owner)}</b> ist mit einer Passphrase geschützt. PellKey entfernt sie beim Import, der Tresor schützt den Schlüssel danach.</p>
          <div class="field"><label for="pp">Passphrase</label><input id="pp" name="pp" type="password" required></div>`,
      });
      if (!p) return;
      passphrase = p.pp.value;
    }
  }
}

// ---------------------------------------------------------------------------
// File tools: encrypt, decrypt, sign, verify (sidebar buttons and drag & drop)
// ---------------------------------------------------------------------------

const pgpItems = () => state.items.filter((i) => i.kind === 'pgp').sort((a, b) => a.name.localeCompare(b.name, 'de'));

function choiceList(items, type, name, checked) {
  return `<div class="choices">${items.map((i) => `<label class="choice"><input type="${type}" name="${name}" value="${i.id}" ${checked(i) ? 'checked' : ''}><span>${esc(i.name)}<small>${esc(keyId(i))}</small></span></label>`).join('')}</div>`;
}

function resultCard(r) {
  if (r.good) return `<div class="result good">${icon('seal-check')}<div><b>Gültige Signatur</b><span>${esc(r.signer)}${r.created ? `, signiert am ${fmtDate(r.created)}` : ''}<br>${esc(r.fingerprint)}</span></div></div>`;
  return `<div class="result bad">${icon('warning')}<div><b>Signatur nicht bestätigt</b><span>${esc(r.problem || 'Unbekannter Fehler')}${r.fingerprint ? `<br>${esc(r.fingerprint)}` : ''}</span></div></div>`;
}

async function fileTool(tool, path) {
  const titles = { encrypt: 'Datei zum Verschlüsseln wählen', decrypt: 'Verschlüsselte Datei wählen', sign: 'Datei zum Signieren wählen', verify: 'Signierte Datei oder Signatur wählen' };
  path = path || await T.dialog.open({ title: titles[tool] });
  if (!path) return;
  const file = baseName(path);
  const keys = pgpItems();
  try {
    if (tool === 'encrypt') {
      if (!keys.length) { toast('Lege zuerst einen OpenPGP-Schlüssel an oder importiere den des Empfängers.', 'error', 5000); return; }
      const f = await modal({
        title: 'Verschlüsseln', ok: 'Verschlüsseln', wide: true,
        body: `<p class="path">${esc(file)}</p><p class="label">Empfänger</p>${choiceList(keys, 'checkbox', 'r', (i) => pref('pgpEncryptToSelf') && isSecret(i))}
          <label class="check"><input type="checkbox" name="armor" ${pref('pgpEncryptArmor') ? 'checked' : ''}>Als Text (.asc) statt binär (.gpg)</label>`,
        check: (form) => (![...form.querySelectorAll('[name=r]')].some((c) => c.checked) ? 'Mindestens einen Empfänger auswählen.' : null),
      });
      if (!f) return;
      const recipients = [...f.querySelectorAll('[name=r]:checked')].map((c) => c.value);
      const out = await invoke('pgp_encrypt_file', { path, recipients, armor: f.armor.checked });
      toast(`Verschlüsselt: ${baseName(out)}`, '', 5000);
    } else if (tool === 'sign') {
      const ms = state.items.filter((i) => i.kind === 'minisign' && isSecret(i)).sort((a, b) => a.name.localeCompare(b.name, 'de'));
      const own = [...keys.filter(isSecret), ...ms];
      if (!own.length) { toast('Zum Signieren brauchst du einen eigenen Schlüssel (OpenPGP oder minisign).', 'error', 5000); return; }
      const f = await modal({
        title: 'Signieren', ok: 'Signieren',
        body: `<p class="path">${esc(file)}</p><p class="label">Signieren mit</p>${choiceList(own, 'radio', 's', (i) => i === own[0])}
          <label class="check" data-for="pgp"><input type="checkbox" name="armor" ${pref('pgpSignArmor') ? 'checked' : ''}>Als Text (.asc) statt binär (.sig)</label>
          <label class="check" data-for="minisign" hidden><input type="checkbox" name="tauri">Für den Tauri-Updater (.sig statt .minisig)</label>
          <p class="hint">Die Signatur wird als eigene Datei neben der Datei abgelegt. Die Datei selbst bleibt unverändert.</p>`,
        onOpen: (form) => {
          const sync = () => {
            const kind = state.items.find((i) => i.id === form.querySelector('[name=s]:checked')?.value)?.kind;
            form.querySelectorAll('[data-for]').forEach((l) => { l.hidden = l.dataset.for !== kind; });
          };
          form.querySelectorAll('[name=s]').forEach((r) => { r.onchange = sync; });
          sync();
        },
      });
      if (!f) return;
      const signer = f.querySelector('[name=s]:checked').value;
      const out = state.items.find((i) => i.id === signer)?.kind === 'minisign'
        ? await invoke('ms_sign_file', { path, id: signer, tauriFormat: f.tauri.checked })
        : await invoke('pgp_sign_file', { path, signer, armor: f.armor.checked });
      toast(`Signatur gespeichert: ${baseName(out)}`, '', 5000);
    } else if (tool === 'decrypt') {
      toast('Entschlüssele ...');
      const r = await invoke('pgp_decrypt_file', { path });
      await modal({
        title: 'Entschlüsselt', ok: 'Fertig', cancel: null, wide: true,
        body: `<div class="result neutral">${icon('lock-simple-open')}<div><b>${esc(baseName(r.out))}</b><span>${esc(r.out)}<br>Entschlüsselt mit ${esc(r.recipient || 'unbekannt')}</span></div></div>
          ${r.signatures.length ? r.signatures.map(resultCard).join('') : '<p class="hint">Die Datei war nicht signiert.</p>'}`,
      });
    } else if (tool === 'verify') {
      const r = await invoke('pgp_verify_file', { path });
      await modal({
        title: 'Signatur prüfen', ok: 'Fertig', cancel: null, wide: true,
        body: `<p class="path">${esc(baseName(r.data))}<br>${esc(baseName(r.signature))}</p>${r.results.map(resultCard).join('') || '<p>Keine Signatur gefunden.</p>'}`,
      });
    }
  } catch (err) { toast(errText(err), 'error', 6000); }
}

$('#nav-files').onclick = (e) => { const b = e.target.closest('[data-file]'); if (b) fileTool(b.dataset.file); };

// ---------------------------------------------------------------------------
// Text and e-mail: encrypt, sign, decrypt/verify (copy & paste, e.g. with SOGo)
// ---------------------------------------------------------------------------

const TEXT_MODES = [['encrypt', 'Verschlüsseln'], ['sign', 'Signieren'], ['read', 'Entschlüsseln, prüfen']];
const mailOf = (item) => (item.name.match(/<([^>]+)>/)?.[1] || '').toLowerCase();

function textModeBody(mode) {
  const keys = pgpItems();
  const own = keys.filter(isSecret);
  const signerSelect = (none) => `<select name="signer" id="t-signer">${none ? '<option value="">Nicht signieren</option>' : ''}${own.map((i, n) => `<option value="${i.id}" ${n === 0 ? 'selected' : ''}>${esc(i.name)}</option>`).join('')}</select>`;
  if (mode === 'encrypt') {
    return `<div class="field"><label for="t-in">Nachricht</label><textarea id="t-in" name="input" class="t-in" spellcheck="true"></textarea></div>
      <div class="field"><label for="t-to">An (E-Mail-Adressen)</label><input id="t-to" name="to" type="text" spellcheck="false" autocomplete="off" placeholder="Adressen einfügen, z. B. aus dem An-Feld in SOGo">
        <p class="hint" id="t-to-hint">Passende Schlüssel werden unten automatisch angehakt.</p></div>
      <p class="label">Empfänger</p>${choiceList(keys, 'checkbox', 'r', (i) => pref('pgpEncryptToSelf') && isSecret(i))}
      ${own.length ? `<div class="field" style="margin-top:12px"><label for="t-signer">Signieren mit</label>${signerSelect(true)}</div>` : ''}
      <p class="hint">Das Ergebnis in SOGo als Nachrichtentext einfügen. Am besten als reinen Text schreiben (SOGo: Einstellungen, E-Mail, Nachrichten verfassen im Format Text), HTML kann den Block zerstören.</p>`;
  }
  if (mode === 'sign') {
    return `<div class="field"><label for="t-in">Nachricht</label><textarea id="t-in" name="input" class="t-in" spellcheck="true"></textarea></div>
      <div class="field"><label for="t-signer">Signieren mit</label>${signerSelect(false)}</div>
      <p class="hint">Der Text bleibt lesbar, darunter steht die Signatur. Empfänger mit OpenPGP sehen, dass die Nachricht von dir ist und nicht verändert wurde.</p>`;
  }
  return `<div class="field"><label for="t-in">Verschlüsselte oder signierte Nachricht</label><textarea id="t-in" name="input" class="t-in" spellcheck="false" placeholder="-----BEGIN PGP MESSAGE-----"></textarea>
      <p class="hint">Die ganze E-Mail einfügen geht auch, auch als zitierte Antwort. In SOGo: Mail öffnen, in den Text klicken, Strg+A, Strg+C.</p></div>`;
}

async function textTool(mode = 'encrypt') {
  if (!pgpItems().length) { toast('Lege zuerst einen OpenPGP-Schlüssel an oder importiere einen.', 'error', 5000); return; }
  await modal({
    title: 'Text und E-Mail', ok: null, cancel: 'Schließen', cls: 'text-modal', sticky: true,
    body: `<div class="seg" role="radiogroup">${TEXT_MODES.map(([v, l]) => `<label><input type="radio" name="mode" value="${v}" ${v === mode ? 'checked' : ''}><span>${l}</span></label>`).join('')}</div>
      <div class="text-grid"><div id="t-form"></div>
        <div class="t-out"><div class="row t-out-head"><b id="t-out-title">Ergebnis</b>
          <button type="button" class="sm" id="t-paste" title="Text aus der Zwischenablage links einfügen">${icon('download-simple')}Nachricht einfügen</button>
          <button type="button" class="sm primary" id="t-run">${icon('check')}Ausführen</button></div>
          <div id="t-results"></div>
          <textarea id="t-out" readonly spellcheck="false" placeholder="Hier erscheint das Ergebnis."></textarea>
          <button type="button" class="sm" id="t-copy" disabled>${icon('copy')}Kopieren</button></div></div>`,
    onOpen: (form) => {
      const out = $('#t-out', form);
      const setMode = (m) => {
        mode = m;
        $('#t-form', form).innerHTML = textModeBody(m);
        $('#t-run', form).innerHTML = `${icon(m === 'read' ? 'lock-simple-open' : m === 'sign' ? 'pen-nib' : 'lock-key')}${m === 'read' ? 'Entschlüsseln' : m === 'sign' ? 'Signieren' : 'Verschlüsseln'}`;
        out.value = ''; $('#t-results', form).innerHTML = ''; $('#t-copy', form).disabled = true;
        const to = $('#t-to', form);
        if (to) to.oninput = () => matchRecipients(form);
        $('#t-in', form).focus();
      };
      form.querySelectorAll('[name="mode"]').forEach((r) => { r.onchange = () => setMode(r.value); });
      setMode(mode);
      $('#t-paste', form).onclick = async () => {
        try { $('#t-in', form).value = await navigator.clipboard.readText(); } catch { toast('Zwischenablage nicht lesbar. Mit Strg+V einfügen.', 'error'); }
      };
      $('#t-copy', form).onclick = () => copyText(out.value, mode === 'read' ? 'Klartext kopiert' : 'Kopiert, jetzt in SOGo einfügen');
      $('#t-run', form).onclick = (e) => busy(e.currentTarget, 'Arbeite ...', async () => {
        const text = $('#t-in', form).value;
        if (!text.trim()) { toast('Erst einen Text eingeben oder einfügen.', 'error'); return; }
        try {
          let result = '';
          let cards = '';
          if (mode === 'encrypt') {
            const recipients = [...form.querySelectorAll('[name=r]:checked')].map((c) => c.value);
            if (!recipients.length) { toast('Mindestens einen Empfänger auswählen.', 'error'); return; }
            result = await invoke('pgp_encrypt_text', { text, recipients, signer: form.signer?.value || null });
          } else if (mode === 'sign') {
            result = await invoke('pgp_sign_text', { text, signer: form.signer.value });
          } else {
            const r = await invoke('pgp_read_text', { text });
            result = r.text;
            cards = (r.encrypted ? `<div class="result neutral">${icon('lock-simple-open')}<div><b>Entschlüsselt</b><span>mit ${esc(r.recipient || 'unbekanntem Schlüssel')}</span></div></div>` : '')
              + (r.signatures.length ? r.signatures.map(resultCard).join('') : `<p class="hint">${r.encrypted ? 'Die Nachricht war nicht signiert.' : ''}</p>`);
          }
          out.value = result;
          $('#t-results', form).innerHTML = cards;
          $('#t-copy', form).disabled = false;
          if (mode !== 'read') await copyText(result, 'Fertig und kopiert, jetzt in SOGo einfügen');
        } catch (err) { toast(errText(err), 'error', 6000); }
      });
    },
  });
}

/** Ticks the keys whose e-mail address appears in the "An" field. */
function matchRecipients(form) {
  const mails = [...new Set(($('#t-to', form).value.toLowerCase().match(/[^\s<>,;"']+@[^\s<>,;"']+/g) || []))];
  const missing = [];
  for (const m of mails) {
    const hit = pgpItems().filter((i) => mailOf(i) === m);
    if (!hit.length) missing.push(m);
    hit.forEach((i) => { const c = form.querySelector(`[name=r][value="${i.id}"]`); if (c) c.checked = true; });
  }
  const hint = $('#t-to-hint', form);
  hint.classList.toggle('error-text', missing.length > 0);
  hint.textContent = missing.length ? `Kein Schlüssel für: ${missing.join(', ')}. Importiere ihn zuerst, sonst kann diese Person nicht lesen.` : mails.length ? `${mails.length} Adresse${mails.length > 1 ? 'n' : ''} zugeordnet.` : 'Passende Schlüssel werden unten automatisch angehakt.';
}

$('#nav-text').onclick = (e) => { const b = e.target.closest('[data-text]'); if (b) textTool(b.dataset.text); };

async function pickToolFor(path) {
  const ext = (path.split('.').pop() || '').toLowerCase();
  // Private SSH keys (id_ed25519, id_rsa, *.ppk) go straight to the SSH import.
  if (ext === 'ppk' || /^id_(ed25519|rsa|ecdsa)(_sk)?$/i.test(baseName(path))) { sshImport(path); return; }
  const guess = ['gpg', 'pgp'].includes(ext) ? 'decrypt' : ['sig', 'minisig'].includes(ext) ? 'verify' : ext === 'asc' ? 'verify-or-decrypt' : 'encrypt';
  const tool = await modal({
    title: baseName(path), ok: null, wide: true,
    body: `<p class="hint" style="margin-bottom:12px">Was soll mit der Datei passieren?</p><div class="tool-pick">
      <button type="button" data-t="encrypt" class="${guess === 'encrypt' ? 'primary' : ''}">${icon('lock-key')}Verschlüsseln</button>
      <button type="button" data-t="decrypt" class="${guess.includes('decrypt') ? 'primary' : ''}">${icon('lock-simple-open')}Entschlüsseln</button>
      <button type="button" data-t="sign">${icon('pen-nib')}Signieren</button>
      <button type="button" data-t="verify" class="${guess === 'verify' ? 'primary' : ''}">${icon('seal-check')}Signatur prüfen</button>
      <button type="button" data-t="import">${icon('upload-simple')}Als Schlüssel importieren</button></div>`,
    onOpen: (form, close) => { form.querySelectorAll('[data-t]').forEach((b) => { b.onclick = () => close(b.dataset.t); }); },
  });
  if (tool === 'import') importKeys(path);
  else if (tool) fileTool(tool, path);
}

T.webview.getCurrentWebview().onDragDropEvent((e) => {
  const main = document.body.dataset.screen === 'main' && !$('#modal-root').children.length;
  const t = e.payload.type;
  document.body.classList.toggle('dropping', main && (t === 'enter' || t === 'over'));
  if (main && t === 'drop' && e.payload.paths?.length) pickToolFor(e.payload.paths[0]);
});

// ---------------------------------------------------------------------------
// Lock, auto-lock, activity
// ---------------------------------------------------------------------------

async function lock(reason) {
  await invoke('vault_lock').catch(() => {});
  state.items = []; state.folders = []; state.selected = null;
  $('#items').innerHTML = ''; $('#detail').innerHTML = '';
  modal.cancel?.();
  $('#lock-path').textContent = state.path;
  show('lock');
  if (reason === 'auto') toast('Automatisch gesperrt');
}

$('#btn-lock').onclick = () => lock();
document.addEventListener('visibilitychange', () => {
  if (document.hidden && pref('lockOnMinimize') && document.body.dataset.screen === 'main') lock();
});
T.event.listen('vault-locked', (e) => {
  if (document.body.dataset.screen === 'recovery') state.lockedMeanwhile = true;
  else if (document.body.dataset.screen === 'main') lock(e.payload);
});
document.addEventListener('keydown', (e) => {
  if (document.body.dataset.screen !== 'main' || !e.ctrlKey) return;
  const k = e.key.toLowerCase();
  if (k === 'l') { e.preventDefault(); lock(); }
  if (k === 'f') { e.preventDefault(); $('#search').focus(); }
  if (k === 'n') { e.preventDefault(); addItem(); }
});

// Tell the backend about activity at most every 20 s, only while unlocked.
let lastTouch = 0;
for (const ev of ['mousemove', 'keydown', 'mousedown', 'wheel']) {
  document.addEventListener(ev, () => {
    if (!['main', 'recovery'].includes(document.body.dataset.screen) || state.lockedMeanwhile || Date.now() - lastTouch < 20000) return;
    lastTouch = Date.now(); invoke('vault_touch').catch(() => {});
  }, { passive: true });
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

const SETTING_TABS = [
  ['general', 'Allgemein', 'gear-six'], ['security', 'Sicherheit', 'shield-check'], ['look', 'Darstellung', 'sun'],
  ['pgp', 'OpenPGP', 'certificate'], ['ssh', 'SSH', 'terminal-window'], ['backup', 'Sicherung und Git', 'git-branch'], ['updates', 'Updates', 'arrows-clockwise'],
  ['about', 'Über PellKey', 'info'],
];

function settingsBody() {
  const check = (k, label, hint = '') => `<label class="check"><input type="checkbox" data-k="${k}" ${pref(k) ? 'checked' : ''}><span>${label}${hint ? `<small>${hint}</small>` : ''}</span></label>`;
  const select = (k, label, options, hint = '') => `<div class="field"><label for="s-${k}">${label}</label><select id="s-${k}" data-k="${k}" data-num="${typeof DEFAULTS[k] === 'number'}">${options.map(([v, l]) => opt(v, l, pref(k))).join('')}</select>${hint ? `<p class="hint">${hint}</p>` : ''}</div>`;
  const vault = state.path ? esc(state.path) : '<span class="muted">Kein Tresor geöffnet</span>';
  return `<div class="settings">
    <nav class="settings-nav">${SETTING_TABS.map(([id, l, ic], n) => `<button type="button" data-tab="${id}" class="${n ? '' : 'on'}">${icon(ic)}${l}</button>`).join('')}</nav>
    <div class="settings-panels">
      <section data-panel="general">
        <h3>Tresor</h3>
        <div class="setting-row"><div><b>Geöffneter Tresor</b><p class="path">${vault}</p></div>
          ${state.path ? `<button type="button" class="sm" data-do="reveal">${icon('folder-open')}Im Explorer zeigen</button>` : ''}</div>
        ${check('openLastVault', 'Beim Start den zuletzt geöffneten Tresor anzeigen', 'Es erscheint direkt das Entsperren, nicht die Tresor-Auswahl.')}
        <h3>Liste „Zuletzt geöffnet“</h3>
        <div class="setting-row"><p>${(state.settings.recent || []).length === 1 ? '1 Tresor' : `${(state.settings.recent || []).length} Tresore`} gemerkt. Die Liste enthält nur Ordnerpfade, keine Inhalte.</p>
          <button type="button" class="sm" data-do="clear-recent">Liste leeren</button></div>
        <h3>Protokoll</h3>
        <div class="setting-row"><p>PellKey protokolliert Ereignisse und Fehler für die Fehlersuche. Passwörter, Schlüssel und Inhalte stehen nie darin.</p>
          <button type="button" class="sm" data-do="log">${icon('folder-open')}Im Explorer zeigen</button></div>
      </section>
      <section data-panel="security" hidden>
        <h3>Sperren</h3>
        ${select('autoLockMinutes', 'Automatisch sperren', [[1, 'nach 1 Minute ohne Aktivität'], [5, 'nach 5 Minuten ohne Aktivität'], [15, 'nach 15 Minuten ohne Aktivität'], [30, 'nach 30 Minuten ohne Aktivität'], [60, 'nach 60 Minuten ohne Aktivität'], [0, 'nie']], 'Die Sperre läuft im Hintergrund weiter, auch wenn das Fenster hängt.')}
        ${check('lockOnMinimize', 'Sperren, sobald das Fenster minimiert wird')}
        <h3>Zwischenablage</h3>
        ${select('clipboardSeconds', 'Kopiertes wieder löschen', [[15, 'nach 15 Sekunden'], [30, 'nach 30 Sekunden'], [60, 'nach 1 Minute'], [120, 'nach 2 Minuten'], [0, 'nie']], 'Gilt für alles, was PellKey kopiert, etwa öffentliche Schlüssel und Fingerabdrücke.')}
        <h3>Master-Passwort</h3>
        <div class="row">
          <button type="button" class="sm" data-do="password">Master-Passwort ändern</button>
          <button type="button" class="sm" data-do="recovery">Neuer Wiederherstellungscode</button>
        </div>
        <p class="hint" style="margin-top:10px">Ein neuer Wiederherstellungscode macht den bisherigen ungültig.</p>
      </section>
      <section data-panel="look" hidden>
        <h3>Farbschema</h3>
        ${select('theme', 'Darstellung', [['system', 'Wie Windows'], ['light', 'Hell'], ['dark', 'Dunkel']])}
        <h3>Größe</h3>
        ${select('zoom', 'Schrift- und Elementgröße', [[0.9, 'Klein (90 %)'], [1, 'Normal (100 %)'], [1.1, 'Groß (110 %)'], [1.25, 'Sehr groß (125 %)']])}
      </section>
      <section data-panel="pgp" hidden>
        <h3>Neue Schlüssel</h3>
        <div class="grid2">${select('pgpSuite', 'Verfahren', SUITES)}${select('pgpYears', 'Gültigkeit', YEARS)}</div>
        <h3>Verschlüsseln</h3>
        ${check('pgpEncryptToSelf', 'Eigene Schlüssel als Empfänger vorauswählen', 'So kannst du selbst verschlüsselte Dateien später wieder öffnen.')}
        ${check('pgpEncryptArmor', 'Standardmäßig als Text (.asc) statt binär (.gpg) speichern')}
        <h3>Signieren</h3>
        ${check('pgpSignArmor', 'Signaturen standardmäßig als Text (.asc) statt binär (.sig) speichern')}
      </section>
      <section data-panel="ssh" hidden>
        <h3>Neue Schlüssel</h3>
        ${select('sshAlgo', 'Verfahren', SSH_ALGOS, 'Ed25519 ist kurz, schnell und wird von allen aktuellen Servern unterstützt. RSA nur für sehr alte Systeme.')}
      </section>
      <section data-panel="backup" hidden>
        <h3>Sicherung</h3>
        <div class="setting-row"><div><b>Alles in einer Datei</b><p class="hint" id="s-backup-state">${lastBackup()}</p></div>
          <button type="button" class="sm" data-do="backup">${icon('archive')}Sicherung erstellen</button></div>
        <p class="hint">Die Datei bleibt verschlüsselt. Zum Öffnen brauchst du das Master-Passwort oder den Wiederherstellungscode, die beim Erstellen galten. Wiederherstellen geht auf dem Startbildschirm in einen leeren Ordner.</p>
        <h3>Abgleich mit Git</h3>
        <div class="setting-row"><div><b>Repository</b><p class="path" id="s-git-state">Prüfe ...</p></div>
          <div class="row" style="gap:8px"><button type="button" class="sm" data-do="git-setup" disabled>Einrichten</button>
          <button type="button" class="sm" data-do="git-sync" hidden>${icon('git-branch')}Jetzt abgleichen</button></div></div>
        <p class="hint">Abgeglichen wird nur, wenn du auf „Abgleichen“ klickst. Änderungen von mehreren Rechnern führt PellKey zusammen. Nimm ein privates Repository: Der Inhalt ist verschlüsselt, aber alte Stände bleiben in der Historie und lassen sich mit dem damaligen Master-Passwort öffnen.</p>
      </section>
      <section data-panel="updates" hidden>
        <h3>Version</h3>
        <div class="setting-row"><div><b id="s-version">PellKey</b><p class="hint" id="s-update-state">${state.settings.lastUpdateCheck ? `Zuletzt gesucht am ${new Date(state.settings.lastUpdateCheck).toLocaleString('de-DE')}` : 'Noch nicht nach Updates gesucht.'}</p></div>
          <button type="button" class="sm" data-do="check-update">${icon('arrows-clockwise')}Jetzt suchen</button></div>
        ${check('autoUpdate', 'Täglich automatisch nach Updates suchen', 'Updates werden vor der Installation gegen die Signatur geprüft.')}
        <h3>Änderungen</h3>
        <div class="setting-row"><p>Was sich in dieser und in früheren Versionen geändert hat.</p>
          <div class="row" style="gap:8px"><button type="button" class="sm" data-do="whats-new">Was ist neu</button>
          <button type="button" class="sm" data-do="changelog">${icon('arrow-square-out')}Vollständiger Changelog</button></div></div>
      </section>
      <section data-panel="about" hidden>
        <div class="about-head"><img src="logo.svg" alt="" width="48" height="48"><div><b>PellKey</b><p id="s-about-version"></p></div></div>
        <p>Schlüssel- und Zertifikatsverwaltung mit Master-Passwort.</p>
        <h3>Copyright und Lizenz</h3>
        <p>${COPYRIGHT}<br>PellKey ist freie Software unter der MIT-Lizenz und wird ohne Gewährleistung bereitgestellt.</p>
        <div class="row"><button type="button" class="sm" data-do="license">${icon('file-text')}Lizenztext</button>
          <button type="button" class="sm" data-do="source">${icon('arrow-square-out')}Quellcode auf GitHub</button></div>
        <h3>Verwendete Software</h3>
        <p>Sequoia-PGP (LGPL 2.0 oder neuer), RustCrypto und Tauri (MIT oder Apache 2.0), rust-minisign (MIT), Phosphor Icons (MIT), Schrift Geist (SIL OFL 1.1) und weitere.</p>
        <button type="button" class="sm" data-do="licenses">${icon('file-text')}Alle Lizenztexte</button>
      </section>
    </div></div>`;
}

$('#btn-settings').onclick = openSettings;

async function openSettings() {
  await modal({
    title: 'Einstellungen', ok: 'Fertig', cancel: null, cls: 'settings-modal', body: settingsBody(),
    onOpen: (form, close) => {
      invoke('app_version').then((v) => { $('#s-version', form).textContent = `PellKey ${v}`; $('#s-about-version', form).textContent = `Version ${v}`; });
      showGitState(form);
      const tabs = form.querySelectorAll('[data-tab]');
      tabs.forEach((b) => {
        b.onclick = () => {
          tabs.forEach((x) => x.classList.toggle('on', x === b));
          form.querySelectorAll('[data-panel]').forEach((p) => { p.hidden = p.dataset.panel !== b.dataset.tab; });
        };
      });
      // Every change applies and saves at once.
      form.addEventListener('change', (e) => {
        const k = e.target.dataset.k; if (!k) return;
        state.settings[k] = e.target.type === 'checkbox' ? e.target.checked : e.target.dataset.num === 'true' ? Number(e.target.value) : e.target.value;
        persist(); applyTheme();
      });
      form.addEventListener('click', async (e) => {
        const b = e.target.closest('[data-do]'); if (!b) return;
        switch (b.dataset.do) {
          case 'reveal': T.opener.revealItemInDir(`${state.path}\\pellkey.json`).catch((err) => toast(errText(err), 'error')); break;
          case 'clear-recent':
            state.settings.recent = state.path ? [state.path] : []; persist(); renderRecent();
            b.closest('.setting-row').querySelector('p').textContent = state.path ? 'Nur der geöffnete Tresor ist noch gemerkt.' : 'Liste geleert.';
            break;
          case 'password': close(null); changePassword(); break;
          case 'log': {
            const f = await invoke('log_file');
            if (f) T.opener.revealItemInDir(f).catch((err) => toast(errText(err), 'error'));
            else toast('Kein Protokollordner verfügbar.', 'error');
            break;
          }
          case 'whats-new': { close(null); const v = await invoke('app_version'); if (!(await showWhatsNew(v))) toast(`Für Version ${v} gibt es keine Notizen.`); break; }
          case 'changelog': openChangelog(); break;
          case 'license': openLink(`${REPO_URL}/blob/main/LICENSE`); break;
          case 'source': openLink(REPO_URL); break;
          case 'licenses': close(null); showLicenses(); break;
          case 'backup': if (await createBackup()) $('#s-backup-state', form).textContent = lastBackup(); break;
          case 'git-setup': close(null); setupGit(); break;
          case 'git-sync': close(null); syncVault(); break;
          case 'recovery': close(null); newRecoveryCode(); break;
          case 'check-update': {
            b.disabled = true;
            const u = await checkForUpdate();
            b.disabled = false;
            if (u !== undefined) { state.settings.lastUpdateCheck = Date.now(); persist(); }
            $('#s-update-state', form).textContent = u === undefined ? 'Updateprüfung fehlgeschlagen (offline oder noch kein Release).' : u ? `Version ${u.version} ist verfügbar. Installieren über „Update“ unten links.` : 'PellKey ist aktuell.';
            break;
          }
          default:
        }
      });
    },
  });
}

async function showLicenses() {
  const text = await fetch('licenses.txt').then((r) => r.text()).catch(() => 'Die Lizenztexte konnten nicht geladen werden.');
  await modal({ title: 'Lizenzen der verwendeten Software', ok: 'Schließen', cancel: null, cls: 'text-modal', body: `<div class="keyline licenses" tabindex="0">${esc(text)}</div>` });
}

// ---------------------------------------------------------------------------
// Backup and Git
// ---------------------------------------------------------------------------

function lastBackup() {
  const t = (state.settings.backups || {})[state.path];
  return t ? `Zuletzt am ${new Date(t).toLocaleString('de-DE')}` : 'Von diesem Rechner aus noch keine Sicherung erstellt.';
}

async function createBackup() {
  const d = new Date();
  const day = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  try {
    const path = await T.dialog.save({ defaultPath: `PellKey-Sicherung ${baseName(state.path)} ${day}.zip`, filters: [{ name: 'PellKey-Sicherung', extensions: ['zip'] }] });
    if (!path) return false;
    const n = await invoke('backup_create', { path });
    state.settings.backups = { ...state.settings.backups, [state.path]: Date.now() };
    persist();
    toast(`Gesichert und geprüft: ${n === 1 ? '1 Eintrag' : `${n} Einträge`}`, '', 5000);
    return true;
  } catch (e) { toast(errText(e), 'error', 7000); return false; }
}

const canSync = (st) => Boolean(st?.repo && st.remote);

async function updateSyncButton() {
  const st = await invoke('git_status').catch(() => null);
  $('#btn-sync').hidden = !canSync(st);
}

async function showGitState(form) {
  const st = await invoke('git_status').catch((e) => ({ error: errText(e) }));
  const text = $('#s-git-state', form), setup = $('[data-do="git-setup"]', form);
  text.textContent = st.error || (st.remote ? st.remote : st.nested ? 'Der Tresor liegt in einem anderen Repository. Dafür gibt es keinen Abgleich.' : 'Nicht eingerichtet');
  setup.textContent = st.remote ? 'Adresse ändern' : 'Einrichten';
  setup.disabled = Boolean(st.error || st.nested);
  $('[data-do="git-sync"]', form).hidden = !canSync(st);
}

async function setupGit() {
  const st = await invoke('git_status').catch(() => null);
  const f = await modal({
    title: 'Abgleich mit Git einrichten', ok: 'Einrichten und abgleichen',
    body: `${GIT_URL_FIELD(st?.remote || '')}<p>${st?.repo ? 'Das Repository im Tresor-Ordner wird mit dieser Adresse verbunden' : 'PellKey legt im Tresor-Ordner ein Git-Repository an und verbindet es mit dieser Adresse'}. Danach werden die verschlüsselten Dateien hochgeladen.</p>
      <p class="hint">Lege dafür vorher ein leeres, privates Repository an.</p>`,
  });
  if (!f) return;
  toast('Prüfe Repository ...');
  try { await invoke('git_setup', { url: f.url.value }); } catch (e) { toast(errText(e), 'error', 7000); return; }
  await updateSyncButton();
  await syncVault();
}

async function syncVault() {
  const btn = $('#btn-sync'), label = $('#btn-sync-label');
  if (btn.disabled) return;
  btn.disabled = true; label.textContent = 'Gleiche ab ...';
  try {
    const r = await invoke('git_sync');
    if (document.body.dataset.screen !== 'main') return; // locked meanwhile
    await refresh();
    const notes = [];
    if (r.copies) notes.push(`${r.copies === 1 ? 'Ein Eintrag wurde' : `${r.copies} Einträge wurden`} auf zwei Rechnern geändert. Die neuere Fassung gilt, die ältere liegt daneben mit dem Zusatz „(andere Fassung)“.`);
    if (r.header_conflict) notes.push('Das Master-Passwort oder der Wiederherstellungscode wurde auf zwei Rechnern geändert. Es gilt, was auf diesem Rechner gesetzt ist, ab dem nächsten Abgleich auch auf dem anderen.');
    if (notes.length) await modal({ title: 'Abgeglichen, bitte prüfen', ok: 'Verstanden', cancel: null, body: notes.map((n) => `<p>${n}</p>`).join('') });
    else toast(r.received ? 'Abgeglichen, Änderungen übernommen' : 'Abgeglichen');
  } catch (e) { toast(errText(e), 'error', 7000); } finally { btn.disabled = false; label.textContent = 'Abgleichen'; }
}
$('#btn-sync').onclick = syncVault;

async function changePassword() {
  const f = await modal({
    title: 'Master-Passwort ändern', ok: 'Ändern',
    body: `<div class="field"><label for="c-old">Bisheriges Passwort</label><input id="c-old" type="password" name="old" required></div>
      <div class="field"><label for="c-new">Neues Passwort</label><input id="c-new" type="password" name="new" minlength="12" required></div>
      <div class="field"><label for="c-new2">Wiederholen</label><input id="c-new2" type="password" name="new2" required></div>`,
    check: (form) => (form.new.value !== form.new2.value ? 'Die Passwörter stimmen nicht überein.' : null),
  });
  if (!f) return;
  try { await invoke('vault_change_password', { old: f.old.value, new: f.new.value }); toast('Master-Passwort geändert'); } catch (e) { toast(errText(e), 'error'); }
}

async function newRecoveryCode() {
  const f = await modal({
    title: 'Neuer Wiederherstellungscode', ok: 'Neuen Code erzeugen',
    body: `<p>Der bisherige Code funktioniert danach nicht mehr.</p><div class="field"><label for="r-pw">Master-Passwort</label><input id="r-pw" type="password" name="pw" required></div>`,
  });
  if (!f) return;
  try {
    const code = await invoke('vault_new_recovery_code', { password: f.pw.value });
    showRecoveryCode(code, () => show('main'));
  } catch (e) { toast(errText(e), 'error'); }
}

// ---------------------------------------------------------------------------
// Updates (same flow as GitMark)
// ---------------------------------------------------------------------------

const UPD = { info: null, busy: false };
const REPO_URL = 'https://github.com/Pellenz-Connect-e-V/Pellkey';
const COPYRIGHT = '© 2026 Pellenz Connect e.V.';

/** Release notes (a CHANGELOG.md section) as HTML. Everything is escaped first; only "### ",
 *  "- ", **bold** and `code` become markup, so notes can never inject HTML. */
function notesHtml(md) {
  const inline = (t) => esc(t).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/`([^`]+)`/g, '<code>$1</code>');
  let html = '', list = false;
  const endList = () => { if (list) { html += '</ul>'; list = false; } };
  for (const raw of String(md || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) { endList(); continue; }
    if (line.startsWith('### ')) { endList(); html += `<h4>${inline(line.slice(4))}</h4>`; continue; }
    if (line.startsWith('- ')) { if (!list) { html += '<ul>'; list = true; } html += `<li>${inline(line.slice(2))}</li>`; continue; }
    if (list && /^\s/.test(raw)) { html = html.replace(/<\/li>$/, ` ${inline(line)}</li>`); continue; } // wrapped list item
    endList(); html += `<p>${inline(line)}</p>`;
  }
  endList();
  return `<div class="notes">${html}</div>`;
}

/** The section of the built-in CHANGELOG.md for one version, without its heading. */
async function changelogFor(version) {
  const md = await invoke('changelog').catch(() => '');
  const parts = md.split(/\r?\n(?=## \[)/);
  const sec = parts.find((p) => p.startsWith(`## [${version}]`));
  return sec ? sec.split(/\r?\n/).slice(1).join('\n').trim() : '';
}

async function showWhatsNew(version) {
  const notes = await changelogFor(version);
  if (!notes) return false;
  await modal({
    title: `Was ist neu in PellKey ${version}`, ok: 'Schließen', cancel: null, wide: true,
    body: `${notesHtml(notes)}<p class="hint"><a href="#" data-changelog>Vollständiger Changelog auf GitHub</a></p>`,
    onOpen: (form) => { $('[data-changelog]', form).onclick = (e) => { e.preventDefault(); openChangelog(); }; },
  });
  return true;
}

function openLink(url) { T.opener.openUrl(url).catch((err) => toast(errText(err), 'error')); }
function openChangelog() { openLink(`${REPO_URL}/blob/main/CHANGELOG.md`); }

/** Once after an update: "Was ist neu". A fresh install (no settings yet) only remembers the version. */
async function whatsNewAfterUpdate() {
  const s = state.settings, v = await invoke('app_version');
  const seen = s.lastSeenVersion;
  if (seen === v) return;
  const updated = seen ? seen !== v : Boolean(s.lastVault || (s.recent || []).length);
  s.lastSeenVersion = v; persist();
  if (updated) await showWhatsNew(v);
}

async function checkForUpdate() {
  try { UPD.info = await invoke('check_update'); } catch { UPD.info = null; return undefined; }
  $('#sb-update').hidden = !UPD.info;
  if (UPD.info) $('#sb-update-label').textContent = `Update ${UPD.info.version}`;
  state.settings.updateFound = UPD.info?.version || ''; persist();
  return UPD.info;
}

async function autoCheckUpdate() {
  const s = state.settings;
  if (s.autoUpdate === false) return;
  // A known, not yet installed update is looked up on every start, so its button comes back.
  const known = s.updateFound && s.updateFound !== (await invoke('app_version'));
  if (!known && s.lastUpdateCheck && Date.now() - s.lastUpdateCheck < 864e5) return;
  if ((await checkForUpdate()) === undefined) return;
  s.lastUpdateCheck = Date.now(); persist();
}

$('#sb-update').onclick = async () => {
  const u = UPD.info; if (!u || UPD.busy) return;
  const ok = await modal({
    title: `PellKey ${u.version} ist verfügbar`, ok: 'Installieren und neu starten', wide: true,
    body: `<p>Installiert: <b>${esc(u.current)}</b>, neu: <b>${esc(u.version)}</b></p>${u.notes ? notesHtml(u.notes) : ''}
      <p class="hint">Die Datei wird vor der Installation gegen die Signatur geprüft. Der Tresor wird dabei gesperrt.</p>`,
  });
  if (!ok) return;
  UPD.busy = true;
  const label = $('#sb-update-label');
  const off = await T.event.listen('update-progress', (e) => {
    const [got, total] = e.payload;
    label.textContent = total ? `Lade Update ${Math.round((got / total) * 100)} %` : 'Lade Update ...';
  });
  try { await invoke('install_update'); } catch (e) { toast(errText(e), 'error'); await checkForUpdate(); } finally { off(); UPD.busy = false; }
};

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

(async function init() {
  renderIcons();
  state.settings = await invoke('get_settings');
  applyTheme();
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme);
  invoke('app_version').then((v) => { $('#auth-version').textContent = `Version ${v}, ${COPYRIGHT}`; });
  if (state.settings.autoLockMinutes !== undefined) persist(); // hands the auto-lock time to the backend
  renderRecent();
  const last = state.settings.lastVault;
  if (last && pref('openLastVault') && (await invoke('vault_probe', { path: last })) === 'vault') openVault(last);
  whatsNewAfterUpdate();
  setTimeout(autoCheckUpdate, 4000);
})();
