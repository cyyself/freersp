// RSP Console: admin web UI for freersp (no external dependencies, CSP-safe).
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const STATES = ['available', 'reserved', 'downloaded', 'installed', 'enabled', 'disabled', 'deleted', 'retired', 'failed'];
const TOKEN_KEY = 'rsp-console-token';
let info = null;
// 'token': console served by the SM-DP+ itself (admin token);
// 'password': `freersp-server web` on its own host (user login, session cookie);
// 'portal': the multi-tenant portal (accounts, organisations).
let authMode = 'token';
let currentUser = null;
// scope: token/password mode: '' (all tenants) or a tenant slug (X-RSP-Tenant);
// portal: a tenant slug, or PLATFORM for platform administration
const PLATFORM = '*';
const SCOPE_KEY = 'rsp-console-scope';
let scope = '';
let pme = null;        // portal: /portal/auth/me
let pcfg = {};         // portal: /portal/config
let tenantList = [];   // platform users: every tenant
let role = 'platform'; // platform | owner | operator | viewer
let tenantStatus = 'active';
let readonly = false;
let canManage = true;
// buttons that change something (disabled when read-only)
const WRITE_IDS = ['pf-order', 'pf-import', 'pf-sheet', 'pf-issue', 'tp-new', 'od-push', 'od-unpush', 'pd-edit', 'pd-order', 'pd-state', 'pd-recycle', 'pd-retire', 'or-new', 'od-revoke'];

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function fmtTime(t) {
  if (!t) return '–';
  const d = new Date(t * 1000);
  return d.toLocaleString(undefined, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
function ago(t) {
  if (!t) return '';
  const s = Math.max(0, Math.floor(Date.now() / 1000 - t));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
const pill = (s, extra = '') => `<span class="pill ${esc(s)} ${extra}">${esc(s)}</span>`;
const dash = v => (v === null || v === undefined || v === '') ? '<span class="muted">–</span>' : esc(v);
const mono = v => v ? `<span class="mono">${esc(v)}</span>` : '<span class="muted">–</span>';
const flags = f => (f || '').split(',').filter(Boolean).map(x => `<span class="flag">${esc(x)}</span>`).join('');

// ------------------------------------------------------------- API

function token() { try { return sessionStorage.getItem(TOKEN_KEY) || ''; } catch (_) { return ''; } }
function setToken(t) { try { t ? sessionStorage.setItem(TOKEN_KEY, t) : sessionStorage.removeItem(TOKEN_KEY); } catch (_) { /* ignore */ } }

const isPortal = () => authMode === 'portal';
/// every tenant at once (platform view)
const allTenantsView = () => isPortal() ? scope === PLATFORM : scope === '';
function apiBase(platform) {
  if (!isPortal()) return '/api';
  return (platform || scope === PLATFORM) ? '/portal/api/platform' : '/portal/api/t/' + encodeURIComponent(scope);
}

async function api(path, opts = {}) {
  const headers = Object.assign({ 'X-RSP-Console': '1' }, opts.headers || {});
  if (authMode === 'token') headers['Authorization'] = 'Bearer ' + token();
  if (!isPortal() && scope && !opts.platform) headers['X-RSP-Tenant'] = scope;
  if (opts.json !== undefined) { headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(opts.json); }
  const r = await fetch(apiBase(opts.platform) + path, { method: opts.method || 'GET', headers, body: opts.body, credentials: 'same-origin' });
  if (r.status === 401) {
    if (isPortal()) { pme = null; showAuth('login', 'Your session has ended. Please sign in again.'); } else showLogin('Session expired or invalid token.');
    throw new Error('unauthorized');
  }
  if (opts.blob) { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.blob(); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok && !(opts.keepErrors && r.status === 422)) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

/// platform administration API (all tenants)
const papi = (path, opts = {}) => api(path, Object.assign({}, opts, { platform: true }));

function tenantTag(id) {
  if (!allTenantsView() || tenantList.length < 2) return '';
  const t = tenantList.find(x => x.id === id);
  return t ? `<span class="tenant-tag" title="${esc(t.name)}">${esc(t.slug)}</span>` : '';
}

function toast(msg, err = false) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast' + (err ? ' err' : '');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.add('hidden'), err ? 6000 : 3000);
}

function qs(params) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') p.set(k, v);
  const s = p.toString();
  return s ? '?' + s : '';
}

// ------------------------------------------------------------- modal

function openModal(title, html, onMount) {
  $('#modal-title').textContent = title;
  $('#modal-body').innerHTML = html;
  $('#modal').classList.remove('hidden');
  if (onMount) onMount($('#modal-body'));
}
function closeModal() { $('#modal').classList.add('hidden'); $('#modal-body').innerHTML = ''; }

function confirmBox(title, text, okLabel = 'Confirm', danger = false) {
  return new Promise(resolve => {
    openModal(title, `<p>${text}</p><div class="modal-foot"><button class="btn" data-x="no">Cancel</button><button class="btn ${danger ? 'danger' : 'primary'}" data-x="yes">${esc(okLabel)}</button></div>`, body => {
      body.addEventListener('click', e => {
        const x = e.target.dataset.x;
        if (x) { closeModal(); resolve(x === 'yes'); }
      });
    });
  });
}

// ------------------------------------------------------------- router

const pages = {};
let current = null;

function route() {
  // (/demo shows only the test eSIM page)
  if (isPortal() && onDemoPath()) return;
  if (isPortal() && !pme) return authRoute();
  const hash = location.hash.replace(/^#\/?/, '') || 'dashboard';
  const [page, ...rest] = hash.split('/');
  // the test eSIM page has an address of its own
  if (page === 'demo' && isPortal()) return location.replace('/demo');
  demoStop();
  const arg = rest.length ? decodeURIComponent(rest.join('/')) : null;
  $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.page === page));
  const p = pages[page] || pages.dashboard;
  current = () => p(arg);
  render();
}

async function render() {
  const el = $('#content');
  try {
    await current();
    if (readonly) WRITE_IDS.forEach(id => { const b = document.getElementById(id); if (b) { b.disabled = true; b.title = 'Read-only'; } });
    if (role !== 'platform') { const b = document.getElementById('ss-expire'); if (b) b.classList.add('hidden'); }
  } catch (e) {
    if (e.message !== 'unauthorized') el.innerHTML = `<div class="card card-body error-text">${esc(e.message)}</div>`;
  }
}

function setTitle(t) { $('#page-title').textContent = t; document.title = `${t} · RSP Console`; }

// ------------------------------------------------------------- dashboard

const STATE_COLORS = { available: '#12a150', reserved: '#c77700', downloaded: '#0e8fb3', installed: '#1f6bff', enabled: '#6d4ce0', disabled: '#7ea6ff', deleted: '#9aa3b5', retired: '#c4cad6', failed: '#d93a3a' };

function barChart(series) {
  const W = 640, H = 220, pad = 28, n = series.length;
  // even, so the middle gridline (max / 2) is a whole number
  const max = 2 * Math.ceil(Math.max(1, ...series.map(d => Math.max(d.bpp_sent, d.installed))) / 2);
  const bw = (W - pad * 2) / n;
  let bars = '';
  series.forEach((d, i) => {
    const x = pad + i * bw;
    const h1 = (H - pad * 2) * d.bpp_sent / max, h2 = (H - pad * 2) * d.installed / max;
    bars += `<rect x="${x + bw * 0.15}" y="${H - pad - h1}" width="${bw * 0.33}" height="${h1}" rx="2" fill="#9cc0ff"><title>${esc(d.day)}: ${d.bpp_sent} BPP sent</title></rect>`;
    bars += `<rect x="${x + bw * 0.52}" y="${H - pad - h2}" width="${bw * 0.33}" height="${h2}" rx="2" fill="#1f6bff"><title>${esc(d.day)}: ${d.installed} installed</title></rect>`;
    if (i % 2 === 0 || n <= 7) bars += `<text x="${x + bw / 2}" y="${H - 8}" text-anchor="middle">${esc(d.day.slice(5))}</text>`;
  });
  const grid = [0, 0.5, 1].map(f => {
    const y = H - pad - (H - pad * 2) * f;
    return `<line x1="${pad}" x2="${W - pad}" y1="${y}" y2="${y}" stroke="#eef0f5"/><text x="${pad - 6}" y="${y + 4}" text-anchor="end">${Math.round(max * f)}</text>`;
  }).join('');
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${grid}${bars}</svg>
    <div class="legend"><span><i class="bg-swatch-1"></i>BPP sent</span><span><i class="bg-swatch-2"></i>Installed (PIR)</span></div>`;
}

function applyWidths(root) {
  $$('[data-w]', root).forEach(el => { el.style.width = el.dataset.w + '%'; });
  $$('.bg-swatch-1', root).forEach(el => { el.style.background = '#9cc0ff'; });
  $$('.bg-swatch-2', root).forEach(el => { el.style.background = '#1f6bff'; });
}

pages.dashboard = async () => {
  setTitle('Dashboard');
  const [st, ev, nt] = await Promise.all([api('/stats'), api('/events?limit=12'), api('/notifications?limit=8')]);
  const b = st.profiles.by_state;
  const inProgress = (b.reserved || 0) + (b.downloaded || 0);
  const onEuicc = (b.installed || 0) + (b.enabled || 0) + (b.disabled || 0);
  const total = st.profiles.total || 0;
  const stack = STATES.filter(s => b[s]).map(s => `<span class="bg-${s}" data-w="${(100 * b[s] / Math.max(1, total)).toFixed(2)}" title="${s}: ${b[s]}"></span>`).join('');
  const legend = STATES.map(s => `<span><i class="bg-${s}"></i>${s} <b>${b[s] || 0}</b></span>`).join('');
  const el = $('#content');
  el.innerHTML = `
    <div class="grid kpis">
      <div class="card kpi accent-blue"><div class="label">Total profiles</div><div class="value">${total}</div><div class="sub">in inventory</div></div>
      <div class="card kpi accent-green"><div class="label">Available</div><div class="value">${b.available || 0}</div><div class="sub">ready to hand out</div></div>
      <div class="card kpi accent-amber"><div class="label">In progress</div><div class="value">${inProgress}</div><div class="sub">reserved / downloaded</div></div>
      <div class="card kpi accent-violet"><div class="label">On eUICCs</div><div class="value">${onEuicc}</div><div class="sub">${b.enabled || 0} enabled</div></div>
      <div class="card kpi accent-cyan"><div class="label">Active codes</div><div class="value">${st.orders.active}</div><div class="sub">${st.orders.total} orders total</div></div>
      <div class="card kpi accent-red"><div class="label">Last 24 h</div><div class="value">${st.last24h.installed}</div><div class="sub">installs · ${st.last24h.notifications} notifications · <a href="#/requests">${st.last24h.refused} refused</a> of ${st.last24h.requests} requests</div></div>
    </div>
    <div class="grid two mt">
      <div class="card"><div class="card-head"><h3>Downloads, last 14 days</h3><span class="muted">${st.sessions.active} active session(s)</span></div><div class="card-body">${barChart(st.daily)}</div></div>
      <div class="card"><div class="card-head"><h3>Profile states</h3></div><div class="card-body"><div class="stack">${stack}</div><div class="legend">${legend}</div></div></div>
    </div>
    <div class="grid half mt">
      <div class="card"><div class="card-head"><h3>Recent activity</h3><a href="#/logs">Audit log →</a></div><div class="card-body flush"><ul class="feed">${ev.events.map(e => `
        <li><div><b>${esc(e.action)}</b> ${e.iccid ? `<a href="#/profiles/${encodeURIComponent(e.iccid)}" class="mono">${esc(e.iccid)}</a>` : ''} ${e.order_id ? `<a href="#/orders/${e.order_id}">order #${e.order_id}</a>` : ''}</div>
        <div class="meta">${esc(e.detail || '')}</div><div class="meta">${esc(e.actor)} · ${ago(e.at)}</div></li>`).join('') || '<li class="empty">No activity yet</li>'}</ul></div></div>
      <div class="card"><div class="card-head"><h3>Latest notifications</h3><a href="#/notifications">All →</a></div><div class="card-body flush"><ul class="feed">${nt.notifications.map(n => `
        <li><div>${pill(n.operation || n.kind)} ${n.iccid ? `<span class="mono">${esc(n.iccid)}</span>` : ''} ${n.signature_ok ? '' : pill('unverified', 'bad')}</div>
        <div class="meta">EID ${esc(n.eid || '–')} · seq ${esc(n.seq_number)} ${n.final_result ? '· ' + esc(n.final_result) : ''}</div><div class="meta">${ago(n.received_at)} ${flags(n.flags)}</div></li>`).join('') || '<li class="empty">No notifications yet</li>'}</ul></div></div>
    </div>`;
  applyWidths(el);
  $$('.legend i', el).forEach(i => { const s = [...i.classList].find(c => c.startsWith('bg-')); if (s && STATE_COLORS[s.slice(3)]) i.style.background = STATE_COLORS[s.slice(3)]; });
};

// ------------------------------------------------------------- profiles

const profileView = { q: '', state: '', group: '', offset: 0, limit: 100, selected: new Set() };

pages.profiles = async (iccid) => {
  if (iccid) return profileDetail(iccid);
  setTitle('Profile Fleet');
  const el = $('#content');
  const v = profileView;
  const data = await api('/profiles' + qs({ q: v.q, state: v.state, group: v.group, limit: v.limit, offset: v.offset }));
  el.innerHTML = `
    <div class="toolbar">
      <input class="search" id="pf-q" placeholder="Search ICCID, name, EID, IMSI, MSISDN" value="${esc(v.q)}">
      <select id="pf-state"><option value="">All states</option>${STATES.map(s => `<option ${s === v.state ? 'selected' : ''}>${s}</option>`).join('')}</select>
      ${v.group ? `<span class="chip">Group <b>${esc(v.group)}</b> <button class="icon-btn" id="pf-group-x" title="Show all groups">✕</button></span>` : ''}
      <span class="spacer"></span>
      <button class="btn" id="pf-order" ${v.selected.size ? '' : 'disabled'}>Create code from selected (${v.selected.size})</button>
      <button class="btn" id="pf-sheet">Import spreadsheet</button>
      <button class="btn" id="pf-issue">Generate AC</button>
      <button class="btn primary" id="pf-import">Import profiles</button>
    </div>
    <div class="card"><div class="table-wrap"><table>
      <thead><tr><th><input type="checkbox" id="pf-all"></th><th>ICCID</th><th>Name</th><th>State</th><th>EID</th><th>MSISDN</th><th>IMSI</th><th>Order</th><th>Updated</th></tr></thead>
      <tbody>${data.profiles.map(p => `
        <tr class="click" data-iccid="${esc(p.iccid)}">
          <td><input type="checkbox" class="pf-sel" data-id="${p.id}" ${v.selected.has(p.id) ? 'checked' : ''} ${p.state === 'available' ? '' : 'disabled'}></td>
          <td class="mono">${esc(p.iccid)}${tenantTag(p.tenant_id)}</td><td>${dash(p.name)}${p.group_name ? ` <a class="group-tag" href="#/profiles" data-g="${esc(p.group_name)}">${esc(p.group_name)}</a>` : ''}</td><td>${pill(p.state)}</td><td>${mono(p.eid)}</td>
          <td>${dash(p.msisdn)}</td><td>${dash(p.imsi)}</td><td>${p.order_id ? `<a href="#/orders/${p.order_id}">#${p.order_id}</a>` : dash(null)}</td><td>${ago(p.updated_at)}</td>
        </tr>`).join('') || '<tr><td colspan="9" class="empty">No profiles. Import UPPs to get started.</td></tr>'}</tbody>
    </table></div>
    <div class="pager"><span>${data.total} profile(s) · showing ${data.total ? v.offset + 1 : 0}–${Math.min(v.offset + v.limit, data.total)}</span>
      <span><button class="btn sm" id="pf-prev" ${v.offset ? '' : 'disabled'}>Previous</button> <button class="btn sm" id="pf-next" ${v.offset + v.limit < data.total ? '' : 'disabled'}>Next</button></span></div></div>`;
  let timer;
  $('#pf-q').addEventListener('input', e => { clearTimeout(timer); timer = setTimeout(() => { v.q = e.target.value.trim(); v.offset = 0; render().then(() => { const i = $('#pf-q'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }); }, 300); });
  $('#pf-state').addEventListener('change', e => { v.state = e.target.value; v.offset = 0; render(); });
  $('#pf-prev').addEventListener('click', () => { v.offset = Math.max(0, v.offset - v.limit); render(); });
  $('#pf-next').addEventListener('click', () => { v.offset += v.limit; render(); });
  $('#pf-import').addEventListener('click', importDialog);
  $('#pf-sheet').addEventListener('click', () => sheetDialog(null));
  $('#pf-issue').addEventListener('click', () => issueDialog(null));
  if (v.group) $('#pf-group-x').addEventListener('click', () => { v.group = ''; v.offset = 0; render(); });
  $$('.group-tag', el).forEach(a => a.addEventListener('click', e => { e.preventDefault(); v.group = a.dataset.g; v.offset = 0; v.selected.clear(); render(); }));
  $('#pf-order').addEventListener('click', () => orderDialog({ preselected: [...v.selected] }));
  $('#pf-all').addEventListener('change', e => { $$('.pf-sel:not(:disabled)').forEach(c => { c.checked = e.target.checked; c.dispatchEvent(new Event('change', { bubbles: true })); }); });
  $('.card', el).addEventListener('change', e => {
    if (!e.target.classList.contains('pf-sel')) return;
    const id = Number(e.target.dataset.id);
    e.target.checked ? v.selected.add(id) : v.selected.delete(id);
    const b = $('#pf-order'); b.disabled = !v.selected.size; b.textContent = `Create code from selected (${v.selected.size})`;
  });
  $$('tr.click', el).forEach(tr => tr.addEventListener('click', e => { if (e.target.tagName !== 'INPUT' && e.target.tagName !== 'A') location.hash = '#/profiles/' + encodeURIComponent(tr.dataset.iccid); }));
};

// ------------------------------------------------------------- templates

const fmtBytes = n => n >= 1024 ? `${(n / 1024).toFixed(1)} KiB` : `${n} bytes`;

pages.templates = async () => {
  setTitle('Templates');
  const el = $('#content');
  const d = await api('/templates');
  el.innerHTML = `
    <p class="muted intro">A template is a base profile plus your network's settings. Import a spreadsheet of ICCID, IMSI, KI and OPC to build profiles from it.</p>
    <div class="toolbar">
      <span class="spacer"></span>
      <button class="btn" id="tp-sample">Sample sheet</button>
      <button class="btn primary" id="tp-new">New template</button>
    </div>
    <div class="card"><div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Base profile</th><th>Network name</th><th>IMS</th><th>5G SUCI</th><th>OP</th><th>Profiles</th><th>Updated</th><th></th></tr></thead>
      <tbody>${d.templates.map(t => {
        const apps = t.base.built_apps || t.base.apps || [];
        const dropped = (t.base.apps || []).includes('csim') ? ' · CSIM left out' : '';
        return `<tr>
          <td><b>${esc(t.name)}</b>${t.shared ? ' <span class="flag">platform</span>' : ''}${tenantTag(t.tenant_id)}</td>
          <td>${esc(apps.map(a => a.toUpperCase()).join(' + '))}<div class="muted small">${esc(t.base.profile_type || 'SAIP profile')} · ${fmtBytes(t.base.size || 0)}${dropped}</div></td>
          <td>${dash(t.settings.spn)}</td>
          <td>${apps.includes('isim') ? `${esc(t.settings.ims_domain || 'domain from each IMSI')}${t.settings.pcscf.length ? `<div class="muted small">P-CSCF ${esc(t.settings.pcscf.join(', '))}</div>` : ''}` : '<span class="muted">no ISIM</span>'}</td>
          <td>${suciSummary(t)}</td>
          <td>${t.has_op ? 'stored' : dash(null)}</td>
          <td>${t.profiles ? `<a href="#/profiles">${t.profiles}</a>` : '0'}</td>
          <td>${ago(t.updated_at)}</td>
          <td class="nowrap">${readonly ? '' : `<button class="btn sm primary tp-issue" data-id="${t.id}">Generate AC</button> <button class="btn sm tp-build" data-id="${t.id}">Import sheet</button>${t.own ? ` <button class="btn sm tp-edit" data-id="${t.id}">Edit</button> <button class="btn sm danger tp-del" data-id="${t.id}">Delete</button>` : ''}`}</td>
        </tr>`;
      }).join('') || '<tr><td colspan="9" class="empty">No templates yet. Create one from a base profile: a GSMA TS.48 test profile, or one from your SIM vendor.</td></tr>'}</tbody>
    </table></div></div>`;
  $('#tp-new').addEventListener('click', () => templateDialog(null));
  $('#tp-sample').addEventListener('click', () => download(new Blob([d.sample_header + '\n'], { type: 'text/tab-separated-values' }), 'profiles.tsv'));
  $$('.tp-build', el).forEach(b => b.addEventListener('click', () => sheetDialog(Number(b.dataset.id))));
  $$('.tp-issue', el).forEach(b => b.addEventListener('click', () => issueDialog(Number(b.dataset.id))));
  $$('.tp-edit', el).forEach(b => b.addEventListener('click', () => templateDialog(d.templates.find(t => t.id === Number(b.dataset.id)))));
  $$('.tp-del', el).forEach(b => b.addEventListener('click', async () => {
    const t = d.templates.find(x => x.id === Number(b.dataset.id));
    if (!await confirmBox('Delete template', `Delete the template <b>${esc(t.name)}</b>? Profiles built from it stay in the inventory.`, 'Delete', true)) return;
    try { await api('/templates/' + t.id, { method: 'DELETE' }); toast('Template deleted'); render(); } catch (e) { toast(e.message, true); }
  }));
};

/// The 5G SUCI of a template's profiles: its settings, else the base's.
function suciSummary(t) {
  const s = t.settings.suci;
  const ri = t.settings.routing_indicator || t.base.routing_indicator;
  const riText = ri ? `<div class="muted small">routing indicator ${esc(ri)}</div>` : '';
  if (s && s.scheme === 'null') return `null scheme${riText}`;
  if (s) return `Profile ${esc(s.scheme.toUpperCase())}, key ${esc(String(s.key_id))}<div class="muted small">computed by the ${s.computed_by === 'usim' ? 'USIM' : 'phone'}</div>${riText}`;
  if (t.base.has_suci_files === undefined) return `<span class="muted">not inspected</span>${riText}`;
  if (!t.base.has_suci_files) return ri ? riText : dash(null);
  if (t.base.suci_computed_by === 'off') return `off <span class="muted small">(base)</span>${riText}`;
  const schemes = (t.base.suci_schemes || []).map(x => x === 'null' ? 'null scheme' : `Profile ${String(x).toUpperCase()}`).join(', ') || 'unknown';
  const keys = (t.base.suci_key_ids || []).length ? `, key ${t.base.suci_key_ids.join(', ')}` : '';
  return `${esc(schemes + keys)} <span class="muted small">(base)</span>${riText}`;
}

function templateDialog(t) {
  const s = t ? t.settings : { normal_mode: true, pcscf: [] };
  const baseMnc = t && t.base.mnc_len ? ` (${t.base.mnc_len})` : '';
  const platformScope = role === 'platform';
  const suci = s.suci || null;
  const suciMode = !suci ? '' : suci.scheme === 'null' ? 'null' : 'key';
  const schemeName = x => x === 'null' ? 'null scheme' : `Profile ${x.toUpperCase()}`;
  const baseSuci = !t ? ''
    : t.base.has_suci_files === undefined ? 'The base profile was inspected before 5G settings existed: save the template to inspect it again'
    : t.base.suci_blocked ? 'File management in the base profile writes the SUCI files: SUCI settings cannot be used with it'
    : t.base.has_suci_files ? `The base profile has: ${(t.base.suci_schemes || []).map(schemeName).join(', ') || 'unknown'}${t.base.suci_key_ids && t.base.suci_key_ids.length ? ` (key ${t.base.suci_key_ids.join(', ')})` : ''}${t.base.routing_indicator ? `, routing indicator ${t.base.routing_indicator}` : ''}`
    : 'The base profile has no 5G SUCI files';
  openModal(t ? `Edit template ${t.name}` : 'New template', `
    ${!t && allTenantsView() ? '<p class="banner">You are looking at all tenants: the template belongs to the <b>default</b> tenant. Select a tenant in the sidebar to create it there.</p>' : ''}
    <div class="form-grid">
      <label class="full">Name<input id="tp-name" value="${esc(t ? t.name : '')}" maxlength="64"></label>
      ${t ? '' : `<label class="full">Base profile<input type="file" id="tp-base" accept=".der,.bin"><span class="hint">A SAIP profile package (<code>.der</code>): a GSMA TS.48 test profile, or one from your SIM vendor. Its file system and applications are kept; ICCID, IMSI, Ki/OPc (switched to Milenage), PINs, MSISDN and IMS identities are written from each row.</span></label>`}
      <label>Network name on the phone<input id="tp-spn" value="${esc(s.spn || '')}" placeholder="keep the base profile's"><span class="hint">EF.SPN, up to 16 characters</span></label>
      <label>MNC length<select id="tp-mnc"><option value="">From the base profile${baseMnc}</option><option value="2" ${s.mnc_len === 2 ? 'selected' : ''}>2 digits</option><option value="3" ${s.mnc_len === 3 ? 'selected' : ''}>3 digits</option></select></label>
      <label>IMS home domain<input id="tp-domain" value="${esc(s.ims_domain || '')}" placeholder="ims.mncXXX.mccYYY.3gppnetwork.org"><span class="hint">Empty: derived from each IMSI</span></label>
      <label>P-CSCF addresses<input id="tp-pcscf" value="${esc((s.pcscf || []).join(', '))}" placeholder="keep the base profile's"><span class="hint">Host names or IP addresses, comma separated</span></label>
      <label>Profile name<input id="tp-pname" value="${esc(s.profile_name || '')}"><span class="hint">In the inventory (a NAME column overrides it)</span></label>
      <label>Service provider name<input id="tp-sp" value="${esc(s.service_provider || '')}" placeholder="${esc(info?.default_spn || '')}"><span class="hint">Shown in the phone's eSIM list</span></label>
      <label>OP<input id="tp-op" type="password" autocomplete="off" spellcheck="false" placeholder="${t && t.has_op ? 'stored; type a new one to replace it' : '32 hex digits, optional'}"><span class="hint">With an OP, rows may leave OPC empty: OPc is computed from KI and OP</span></label>
      <label class="check"><input type="checkbox" id="tp-normal" ${s.normal_mode !== false ? 'checked' : ''}> Normal operation mode<span class="hint">(TS.48 test profiles are in type approval mode)</span></label>
      <label>5G SUCI<select id="tp-suci"><option value="">Keep the base profile's</option><option value="null" ${suciMode === 'null' ? 'selected' : ''}>Null scheme (IMSI not concealed)</option><option value="key" ${suciMode === 'key' ? 'selected' : ''}>Your 5G core's home network key</option></select><span class="hint">${esc(baseSuci || 'How 5G phones conceal the IMSI (needs a base profile with DF.5GS, e.g. TS.48 v5 SUCI)')}</span></label>
      <label>Routing indicator<input id="tp-ri" value="${esc(s.routing_indicator || '')}" inputmode="numeric" maxlength="4" placeholder="keep the base profile's"><span class="hint">1 to 4 digits, as your 5G core uses</span></label>
      <div id="tp-suci-key-row" class="full form-grid ${suciMode === 'key' ? '' : 'hidden'}">
        <label class="full">Home network public key<textarea id="tp-suci-key" rows="4" class="mono" spellcheck="false" autocomplete="off" placeholder="-----BEGIN PUBLIC KEY-----  (openssl pkey -in KEY -pubout), or hex">${esc(suci && suci.public_key ? suci.public_key : '')}</textarea><span class="hint">X25519: ECIES Profile A; P-256: Profile B. Only the public key: the private key stays in the core.</span></label>
        <label>Key identifier<input id="tp-suci-id" type="number" min="1" max="255" value="${suci && suci.key_id != null ? suci.key_id : ''}"><span class="hint">As the core knows the key (open5gs: the hnet id)</span></label>
        <label>Computed by<select id="tp-suci-by"><option value="me">The phone</option><option value="usim" ${suci && suci.computed_by === 'usim' ? 'selected' : ''}>The USIM (the eUICC must support it)</option></select></label>
      </div>
      ${t && t.has_op ? '<label class="check"><input type="checkbox" id="tp-op-rm"> Remove the stored OP</label>' : ''}
      ${platformScope && (!t || t.tenant_id === 1) ? `<label class="check full"><input type="checkbox" id="tp-shared" ${t && t.shared ? 'checked' : ''}> Shared: every organisation can build profiles from it</label>` : ''}
    </div>
    <div class="modal-foot"><button class="btn" id="tp-cancel">Cancel</button><button class="btn primary" id="tp-save">${t ? 'Save' : 'Create'}</button></div>`, body => {
    $('#tp-cancel', body).addEventListener('click', closeModal);
    $('#tp-suci', body).addEventListener('change', e => $('#tp-suci-key-row', body).classList.toggle('hidden', e.target.value !== 'key'));
    $('#tp-save', body).addEventListener('click', async () => {
      const mnc = $('#tp-mnc', body).value;
      const mode = $('#tp-suci', body).value;
      const keyId = $('#tp-suci-id', body).value.trim();
      // the private key must not leave this browser: refused before anything is sent
      if (mode === 'key' && /PRIVATE KEY/.test($('#tp-suci-key', body).value)) {
        return toast('That is a private key: paste its public key (openssl pkey -in KEY -pubout). The private key stays in the 5G core.', true);
      }
      if (mode === 'key' && (!/^\d+$/.test(keyId) || Number(keyId) < 1 || Number(keyId) > 255)) {
        return toast('The key identifier is a number from 1 to 255, as your 5G core knows the key', true);
      }
      const settings = {
        spn: $('#tp-spn', body).value.trim() || null,
        mnc_len: mnc ? Number(mnc) : null,
        normal_mode: $('#tp-normal', body).checked,
        ims_domain: $('#tp-domain', body).value.trim() || null,
        pcscf: $('#tp-pcscf', body).value.split(',').map(x => x.trim()).filter(Boolean),
        profile_name: $('#tp-pname', body).value.trim() || null,
        service_provider: $('#tp-sp', body).value.trim() || null,
        suci: mode === 'null' ? { scheme: 'null' } : mode === 'key'
          ? { public_key: $('#tp-suci-key', body).value.trim() || null, key_id: keyId === '' ? null : Number(keyId), computed_by: $('#tp-suci-by', body).value }
          : null,
        routing_indicator: $('#tp-ri', body).value.trim() || null,
      };
      const op = $('#tp-op', body).value.trim();
      const shared = $('#tp-shared', body);
      const btn = $('#tp-save', body);
      btn.disabled = true;
      try {
        if (t) {
          const patch = { name: $('#tp-name', body).value.trim(), settings };
          if (op) patch.op = op; else if ($('#tp-op-rm', body)?.checked) patch.op = '';
          if (shared) patch.shared = shared.checked;
          await api('/templates/' + t.id, { method: 'PATCH', json: patch });
          toast('Template saved');
        } else {
          const f = $('#tp-base', body).files[0];
          if (!f) { btn.disabled = false; return toast('Choose the base profile file', true); }
          const r = await api('/templates', { method: 'POST', json: { name: $('#tp-name', body).value.trim(), base: b64(await readFile(f, false)), settings, op: op || null, shared: shared ? shared.checked : false } });
          toast(`Template ${r.template.name} created`);
        }
        closeModal();
        render();
      } catch (e) { toast(e.message, true); btn.disabled = false; }
    });
  });
}

/// CSV of the import results (activation codes included).
function resultsCsv(results) {
  const cell = v => /[",\n]/.test(String(v ?? '')) ? `"${String(v).replace(/"/g, '""')}"` : String(v ?? '');
  const rows = [['line', 'iccid', 'imsi', 'group', 'activation_code', 'error']];
  for (const r of results) rows.push([r.line, r.iccid, r.imsi, r.group, r.activation_code, [r.error, r.code_error].filter(Boolean).join('; ')]);
  return rows.map(r => r.map(cell).join(',')).join('\n') + '\n';
}

async function sheetDialog(templateId) {
  let list;
  try { list = (await api('/templates')).templates; } catch (e) { return toast(e.message, true); }
  if (!list.length) {
    return openModal('Import a spreadsheet', `<p>Profiles are built from a <b>template</b>: a base profile plus your network's settings. Create one first.</p>
      <div class="modal-foot"><button class="btn" id="sh-close">Close</button><button class="btn primary" id="sh-new">New template</button></div>`, body => {
      $('#sh-close', body).addEventListener('click', closeModal);
      $('#sh-new', body).addEventListener('click', () => templateDialog(null));
    });
  }
  const tz = -new Date().getTimezoneOffset();
  const tzName = `UTC${tz >= 0 ? '+' : '−'}${String(Math.floor(Math.abs(tz) / 60)).padStart(2, '0')}:${String(Math.abs(tz) % 60).padStart(2, '0')}`;
  openModal('Import a spreadsheet', `
    ${allTenantsView() ? '<p class="banner">You are looking at all tenants: profiles go into the template\'s tenant (the <b>default</b> tenant for shared templates). Select a tenant in the sidebar to import into it.</p>' : ''}
    <p class="muted">The first line names the columns: <b>ICCID</b>, <b>KI</b>, <b>IMSI</b> (required), OPC, MSISDN, IMPI, IMPU, CC, GROUP, EXPIRE_TIME, PIN1, PIN2, PUK1, PUK2, ADM1 (C9 is ignored). Save an Excel sheet as <i>CSV UTF-8</i>, or copy the cells with their header line and paste them below. Every row is checked before anything is imported.</p>
    <div class="form-grid">
      <label class="full">Template<select id="sh-tpl">${list.map(t => `<option value="${t.id}" ${t.id === templateId ? 'selected' : ''}>${esc(t.name)}${t.shared ? ' (platform)' : ''}${t.has_op ? ' · OP stored' : ''}</option>`).join('')}</select></label>
      <label class="full">File<input type="file" id="sh-file" accept=".csv,.tsv,.txt,text/csv,text/plain"></label>
      <label class="full">…or paste the cells<textarea id="sh-text" rows="5" class="mono" spellcheck="false" autocomplete="off" placeholder="ICCID&#9;KI&#9;OPC&#9;IMSI&#9;…"></textarea></label>
      <label>Group for rows without one<input id="sh-group" maxlength="64"></label>
      <label class="check"><input type="checkbox" id="sh-codes" checked> Create an activation code for each profile<span class="hint">(CC and EXPIRE_TIME apply to it; times are ${tzName})</span></label>
    </div>
    <div id="sh-result"></div>
    <div class="modal-foot"><button class="btn" id="sh-close">Close</button><button class="btn" id="sh-check">Check</button><button class="btn primary" id="sh-go">Import</button></div>`, body => {
    $('#sh-close', body).addEventListener('click', () => { closeModal(); render(); });
    const out = $('#sh-result', body);
    const run = async dry => {
      const f = $('#sh-file', body).files[0];
      const text = f ? await readFile(f, true) : $('#sh-text', body).value;
      if (!text.trim()) return toast('Choose a file or paste the cells', true);
      const id = $('#sh-tpl', body).value;
      const q = qs({ codes: $('#sh-codes', body).checked ? 'true' : 'false', dry_run: dry ? 'true' : 'false', tz, group: $('#sh-group', body).value.trim() });
      $$('#sh-check, #sh-go', body).forEach(b => { b.disabled = true; });
      out.innerHTML = '<p class="muted">Working…</p>';
      try {
        const r = await api(`/templates/${id}/build${q}`, { method: 'POST', body: text, headers: { 'Content-Type': 'text/csv; charset=utf-8' }, keepErrors: true });
        const ignored = (r.ignored_columns || []).length ? `<p class="muted">Ignored columns: ${r.ignored_columns.map(esc).join(', ')}</p>` : '';
        if (r.errors) {
          out.innerHTML = `<p class="error-text">${esc(r.error)}</p>${ignored}<div class="table-wrap result-box"><table><thead><tr><th>Line</th><th>Problem</th></tr></thead><tbody>
            ${r.errors.map(e => `<tr><td>${e.line || '–'}</td><td>${esc(e.error)}</td></tr>`).join('')}</tbody></table></div>`;
        } else if (r.dry_run) {
          out.innerHTML = `<p class="ok-text">All ${r.would_import} row(s) can be imported.</p>${ignored}`;
        } else {
          const res = r.results || [];
          out.innerHTML = `<p class="${r.ok ? 'ok-text' : 'error-text'}">${r.imported} profile(s) imported${r.codes ? `, ${r.codes} activation code(s)` : ''}${r.failed ? `, ${r.failed} failed` : ''}${r.codes_failed ? `, ${r.codes_failed} without an activation code` : ''}.</p>${ignored}
            <div class="table-wrap result-box"><table><thead><tr><th>Line</th><th>ICCID</th><th>IMSI</th><th>Group</th><th>Activation code</th></tr></thead><tbody>
            ${res.map(x => `<tr><td>${x.line}</td><td class="mono">${esc(x.iccid)}</td><td>${dash(x.imsi)}</td><td class="nowrap">${dash(x.group)}</td>
              <td>${x.ok ? (x.activation_code ? `<a class="mono" href="#/orders/${x.order_id}">${esc(x.activation_code)}</a>` : dash(null)) : `<span class="error-text">${esc(x.error || x.code_error)}</span>`}</td></tr>`).join('')}</tbody></table></div>
            <p><button class="btn sm" id="sh-csv">Download results (CSV)</button></p>`;
          $('#sh-csv', body).addEventListener('click', () => download(new Blob([resultsCsv(res)], { type: 'text/csv' }), 'imported-profiles.csv'));
          // the pasted cells hold keys: cleared once imported
          $('#sh-text', body).value = '';
          $('#sh-file', body).value = '';
          toast(`${r.imported} profile(s) imported`);
        }
      } catch (e) { out.innerHTML = ''; toast(e.message, true); }
      $$('#sh-check, #sh-go', body).forEach(b => { b.disabled = false; });
    };
    $('#sh-check', body).addEventListener('click', () => run(true));
    $('#sh-go', body).addEventListener('click', () => run(false));
  });
}

/// "Generate AC": one card (ICCID, IMSI, KI, OPC) built from a template, with
/// its activation code as text, QR picture and install link.
async function issueDialog(templateId) {
  let list;
  try { list = (await api('/templates')).templates; } catch (e) { return toast(e.message, true); }
  if (!list.length) {
    return openModal('Generate AC', `<p>A card is built from a <b>configuration</b> (template): a base profile plus your network's settings. Create one first.</p>
      <div class="modal-foot"><button class="btn" id="ac-close">Close</button><button class="btn primary" id="ac-new">New template</button></div>`, body => {
      $('#ac-close', body).addEventListener('click', closeModal);
      $('#ac-new', body).addEventListener('click', () => templateDialog(null));
    });
  }
  const tz = -new Date().getTimezoneOffset();
  const field = (id, label, attrs = '') => `<label>${label}<input id="ac-${id}" class="mono" autocomplete="off" spellcheck="false" ${attrs}></label>`;
  openModal('Generate AC', `
    ${allTenantsView() ? '<p class="banner">You are looking at all tenants: the card goes into the template\'s tenant (the <b>default</b> tenant for shared templates). Select a tenant in the sidebar to add it there.</p>' : ''}
    <p class="muted">One card, built from a configuration (template) with your network's settings. KI and OPC go into the profile only; they are not stored or shown anywhere else.</p>
    <div class="form-grid">
      <label class="full"><span>ICCID <span class="req">*</span></span><input id="ac-iccid" class="mono" inputmode="numeric" autocomplete="off" spellcheck="false" maxlength="22" placeholder="19 or 20 digits"></label>
      <label class="full"><span>IMSI <span class="req">*</span></span><input id="ac-imsi" class="mono" inputmode="numeric" autocomplete="off" spellcheck="false" maxlength="15" placeholder="15 digits"></label>
      <label class="full"><span>KI <span class="req">*</span></span><input id="ac-ki" class="mono" autocomplete="off" spellcheck="false" maxlength="32" placeholder="32 hex digits"></label>
      <label class="full"><span>OPC <span class="req" id="ac-opc-req">*</span></span><input id="ac-opc" class="mono" autocomplete="off" spellcheck="false" maxlength="32" placeholder="32 hex digits"><span class="hint" id="ac-opc-hint"></span></label>
      <label class="full"><span>Configuration <span class="req">*</span></span><select id="ac-tpl">${list.map(t => `<option value="${t.id}" ${t.id === templateId ? 'selected' : ''}>${esc(t.name)}${t.shared ? ' (platform)' : ''}</option>`).join('')}</select></label>
      <details class="full more"><summary>More: MSISDN, IMS identities, PINs, confirmation code, expiry</summary><div class="form-grid">
        ${field('msisdn', 'MSISDN', 'placeholder="+15550100"')}
        ${field('group', 'Group', 'maxlength="64"')}
        ${field('impi', 'IMPI', 'placeholder="from the IMSI"')}
        ${field('impu', 'IMPU', 'placeholder="sip:… or tel:…"')}
        ${field('pin1', 'PIN1', 'maxlength="8"')}${field('puk1', 'PUK1', 'maxlength="8"')}
        ${field('pin2', 'PIN2', 'maxlength="8"')}${field('puk2', 'PUK2', 'maxlength="8"')}
        ${field('adm1', 'ADM1', 'maxlength="16"')}
        ${field('name', 'Name', 'maxlength="100" placeholder="the template\'s profile name"')}
        ${field('cc', 'Confirmation code', 'maxlength="64"')}
        <label>Expires<input id="ac-exp" type="datetime-local"></label>
      </div></details>
      <div class="full ac-formats"><span>AC format</span>
        <label class="check"><input type="checkbox" checked disabled> String</label>
        <label class="check"><input type="checkbox" id="ac-f-pic" checked> Picture</label>
        <label class="check"><input type="checkbox" id="ac-f-link" checked> Link</label></div>
    </div>
    <div id="ac-result"></div>
    <div class="modal-foot"><button class="btn" id="ac-close">Close</button><button class="btn primary" id="ac-go">Generate</button></div>`, body => {
    const out = $('#ac-result', body);
    const opcHint = () => {
      const t = list.find(x => x.id === Number($('#ac-tpl', body).value));
      $('#ac-opc-req', body).hidden = !!t?.has_op;
      $('#ac-opc-hint', body).textContent = t?.has_op ? 'Optional: computed from KI and the configuration\'s OP' : '';
    };
    opcHint();
    $('#ac-tpl', body).addEventListener('change', opcHint);
    $('#ac-close', body).addEventListener('click', () => { closeModal(); render(); });
    $('#ac-go', body).addEventListener('click', async () => {
      const val = id => $('#ac-' + id, body).value.trim();
      const json = { code: true, tz };
      for (const k of ['iccid', 'imsi', 'ki', 'opc', 'msisdn', 'group', 'impi', 'impu', 'pin1', 'puk1', 'pin2', 'puk2', 'adm1', 'name', 'cc']) if (val(k)) json[k] = val(k);
      if (val('exp')) json.expire_time = val('exp');
      for (const [k, label] of [['iccid', 'ICCID'], ['imsi', 'IMSI'], ['ki', 'KI']]) if (!json[k]) return toast(`${label} is required`, true);
      const btn = $('#ac-go', body);
      btn.disabled = true;
      out.innerHTML = '<p class="muted">Working…</p>';
      try {
        const r = await api(`/templates/${$('#ac-tpl', body).value}/issue`, { method: 'POST', json, keepErrors: true });
        if (r.errors) {
          out.innerHTML = `<div class="error-box">${r.errors.map(e => `<p class="error-text">${esc(e.error)}</p>`).join('')}</div>`;
          out.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        } else if (r.ok !== true || r.error || r.code_error || !r.activation_code) {
          const problem = r.error || r.code_error || (r.ok !== true ? 'the card could not be added' : '');
          out.innerHTML = `<p class="${problem ? 'error-text' : 'ok-text'}">${esc(problem || `Card ${r.iccid} added.`)}</p>`;
        } else {
          const pic = $('#ac-f-pic', body).checked, link = $('#ac-f-link', body).checked;
          out.innerHTML = `<p class="ok-text">Card <span class="mono">${esc(r.iccid)}</span> added · <a href="#/orders/${r.order_id}" id="ac-order">activation code #${r.order_id}</a></p>
            <div class="ac-box">${pic ? '<div class="qr"><img id="ac-qr" alt="QR code"></div>' : ''}<div class="grow">
              <div class="ac-string">${esc(r.activation_code)}</div>
              <div class="ac-actions"><button class="btn sm" id="ac-copy">Copy</button>${pic ? '<button class="btn sm" id="ac-png">Download PNG</button><button class="btn sm" id="ac-svg">Download SVG</button>' : ''}</div>
              ${link ? `<div class="ac-link"><a class="mono" href="${esc(r.install_link)}" target="_blank" rel="noopener noreferrer">${esc(r.install_link)}</a></div>
              <div class="ac-actions"><button class="btn sm" id="ac-copy-link">Copy link</button><span class="muted small">Opens the eSIM setup on iPhone (iOS 17.4 and later)</span></div>` : ''}
            </div></div>`;
          const copy = text => navigator.clipboard.writeText(text).then(() => toast('Copied'), () => toast('Copy failed: select the text manually', true));
          $('#ac-copy', body).addEventListener('click', () => copy(r.activation_code));
          $('#ac-copy-link', body)?.addEventListener('click', () => copy(r.install_link));
          $('#ac-order', body).addEventListener('click', closeModal);
          if (pic) {
            const mid = r.activation_code.split('$')[2] || r.order_id;
            const png = await api(`/orders/${r.order_id}/qr.png`, { blob: true });
            $('#ac-qr', body).src = URL.createObjectURL(png);
            $('#ac-png', body).addEventListener('click', () => download(png, `order-${mid}.png`));
            $('#ac-svg', body).addEventListener('click', async () => download(await api(`/orders/${r.order_id}/qr.svg`, { blob: true }), `order-${mid}.svg`));
          }
          // the next card: the keys and identities are cleared
          for (const k of ['iccid', 'imsi', 'ki', 'opc', 'msisdn', 'impi', 'impu', 'pin1', 'puk1', 'pin2', 'puk2', 'adm1', 'cc']) $('#ac-' + k, body).value = '';
          out.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
          toast('Activation code generated');
        }
      } catch (e) { out.innerHTML = ''; toast(e.message, true); }
      btn.disabled = false;
    });
  });
}

/// With e-mail off, an invitation link is shown to whoever invites, to pass on.
function inviteLinkBox(email, link) {
  openModal('Invitation link', `
    <p>This platform sends no e-mail: send this link to <b>${esc(email || '')}</b> yourself. It is valid for 7 days and can be used once; anyone who has it can accept the invitation.</p>
    <div class="ac-string">${esc(link)}</div>
    <div class="modal-foot"><button class="btn" id="il-copy">Copy</button><button class="btn primary" id="il-done">Done</button></div>`, body => {
    $('#il-copy', body).addEventListener('click', () => navigator.clipboard.writeText(link).then(() => toast('Copied'), () => toast('Copy failed: select the text manually', true)));
    $('#il-done', body).addEventListener('click', closeModal);
  });
}

function readFile(f, asText) {
  return new Promise((res, rej) => {
    const r = new FileReader();
    r.onload = () => res(r.result);
    r.onerror = () => rej(r.error);
    asText ? r.readAsText(f) : r.readAsArrayBuffer(f);
  });
}
function b64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

function importDialog() {
  openModal('Import profiles', `
    ${allTenantsView() ? `<p class="banner">You are looking at all tenants: profiles are imported into the <b>default</b> tenant. Select a tenant in the sidebar to import into it.</p>` : ''}
    <p class="muted">Have a spreadsheet of ICCID, IMSI, KI and OPC instead? <a href="#/profiles" id="im-sheet">Import it with a template</a>.</p>
    <p class="muted">Select SAIP UPP files (<code>.der</code>) and, optionally, a metadata file per profile with the same name (<code>name.json</code> with <code>name</code>, <code>iccid</code>, <code>imsi</code>, <code>msisdn</code>). Key material in the metadata is ignored; it stays inside the UPP.</p>
    <div class="form-grid">
      <label class="full">Files<input type="file" id="im-files" multiple accept=".der,.json"></label>
      <label>Service provider name<input id="im-spn" placeholder="${esc(info?.default_spn || '')}"><span class="hint">Shown in the LPA profile list</span></label>
    </div>
    <ul class="result-list" id="im-results"></ul>
    <div class="modal-foot"><button class="btn" id="im-cancel">Close</button><button class="btn primary" id="im-go">Import</button></div>`, body => {
    $('#im-cancel', body).addEventListener('click', () => { closeModal(); render(); });
    $('#im-sheet', body).addEventListener('click', e => { e.preventDefault(); sheetDialog(null); });
    $('#im-go', body).addEventListener('click', async () => {
      const files = [...$('#im-files', body).files];
      const ders = files.filter(f => f.name.toLowerCase().endsWith('.der'));
      if (!ders.length) return toast('Choose at least one .der file', true);
      const metas = {};
      for (const f of files.filter(f => f.name.toLowerCase().endsWith('.json'))) {
        try { metas[f.name.replace(/\.json$/i, '')] = JSON.parse(await readFile(f, true)); } catch (e) { return toast(`${f.name}: invalid JSON`, true); }
      }
      const payload = [];
      for (const f of ders) {
        const stem = f.name.replace(/\.der$/i, '');
        payload.push({ filename: f.name, upp: b64(await readFile(f, false)), meta: metas[stem] || null });
      }
      $('#im-go', body).disabled = true;
      try {
        const r = await api('/profiles/import', { method: 'POST', json: { spn: $('#im-spn', body).value.trim() || null, files: payload } });
        $('#im-results', body).innerHTML = r.results.map(x => x.ok
          ? `<li><span class="ok-text">✓</span> ${esc(x.filename)} → <span class="mono">${esc(x.iccid)}</span> ${esc(x.name || '')}</li>`
          : `<li><span class="error-text">✗</span> ${esc(x.filename)}: ${esc(x.error)}</li>`).join('');
        const n = r.results.filter(x => x.ok).length;
        toast(`${n} of ${r.results.length} imported`);
      } catch (e) { toast(e.message, true); }
      $('#im-go', body).disabled = false;
    });
  });
}

async function profileDetail(iccid) {
  setTitle('Profile');
  let d;
  try {
    d = await api('/profiles/' + encodeURIComponent(iccid));
  } catch (e) {
    // the same ICCID in several tenants: let the platform user pick one
    if (!allTenantsView() || !/several tenants/.test(e.message)) throw e;
    const m = await api('/profiles' + qs({ q: iccid, limit: 50 }));
    const rows = m.profiles.filter(p => p.iccid === iccid);
    $('#content').innerHTML = `<div class="card"><div class="card-head"><h3>ICCID ${esc(iccid)} exists in ${rows.length} tenants</h3></div><div class="table-wrap"><table>
      <thead><tr><th>Tenant</th><th>State</th><th>EID</th><th></th></tr></thead><tbody>${rows.map(p => {
        const t = tenantList.find(x => x.id === p.tenant_id) || { slug: '#' + p.tenant_id, name: '' };
        return `<tr><td>${esc(t.name)} <span class="tenant-tag">${esc(t.slug)}</span></td><td>${pill(p.state)}</td><td>${mono(p.eid)}</td>
          <td><button class="btn sm pick-tenant" data-t="${esc(t.slug)}">Open in this tenant</button></td></tr>`;
      }).join('')}</tbody></table></div></div>`;
    $$('.pick-tenant').forEach(b => b.addEventListener('click', () => { switchScope(b.dataset.t); location.hash = '#/profiles/' + encodeURIComponent(iccid); }));
    return;
  }
  const p = d.profile;
  // the device of the last download: the newest session that sent the profile
  const dev = d.sessions.filter(s => ['bpp_sent', 'completed'].includes(s.state)).sort((a, b) => b.updated_at - a.updated_at)[0];
  const el = $('#content');
  el.innerHTML = `
    <a class="back" href="#/profiles">← Profile Fleet</a>
    <div class="detail-head mt"><h2 class="mono">${esc(p.iccid)}</h2>${pill(p.state)}
      <div class="actions">
        <button class="btn" id="pd-edit">Edit</button>
        ${p.state === 'available' ? '<button class="btn" id="pd-order">Create code</button>' : ''}
        <button class="btn" id="pd-state">Set state…</button>
        ${['deleted', 'failed', 'retired'].includes(p.state) ? '<button class="btn primary" id="pd-recycle">Recycle → available</button>' : ''}
        ${p.state !== 'retired' ? '<button class="btn danger" id="pd-retire">Retire</button>' : ''}
      </div></div>
    <div class="grid two">
      <div class="card"><div class="tabs" id="pd-tabs">
          <button data-t="history" class="on">Status history (${d.events.length})</button>
          <button data-t="notifications">Notifications (${d.notifications.length})</button>
          <button data-t="sessions">Sessions (${d.sessions.length})</button>
          <button data-t="orders">Orders (${d.orders.length})</button></div>
        <div id="pd-tab"></div></div>
      <div class="card"><div class="card-head"><h3>Details</h3></div><div class="card-body"><dl class="kv">
        <dt>Name</dt><dd>${dash(p.name)}</dd>
        <dt>Service provider</dt><dd>${dash(p.spn || (info && info.default_spn + ' (default)'))}</dd>
        <dt>State</dt><dd>${pill(p.state)}</dd>
        <dt>EID</dt><dd>${mono(p.eid)}</dd>
        ${dev ? `<dt>${dev.state === 'completed' ? 'Installed' : 'Downloaded'}</dt><dd>${fmtTime(dev.updated_at)}${dev.state === 'completed' ? '' : ' <span class="muted">(no installation result yet)</span>'}${dev.eid && dev.eid !== p.eid ? `<br>to ${mono(dev.eid)}` : ''}</dd>
        <dt>From</dt><dd>${dash(dev.remote_addr)}</dd>
        <dt>User-Agent</dt><dd class="wrap">${dash(dev.user_agent)}</dd>` : ''}
        <dt>IMSI</dt><dd>${dash(p.imsi)}</dd>
        <dt>MSISDN</dt><dd>${dash(p.msisdn)}</dd>
        <dt>Order</dt><dd>${p.order_id ? `<a href="#/orders/${p.order_id}">#${p.order_id}</a>` : dash(null)}</dd>
        <dt>UPP</dt><dd>${p.upp_size} bytes</dd>
        ${p.group_name ? `<dt>Group</dt><dd>${esc(p.group_name)}</dd>` : ''}
        ${p.template_id ? `<dt>Built from</dt><dd><a href="#/templates">template #${p.template_id}</a></dd>` : ''}
        <dt>Imported</dt><dd>${fmtTime(p.created_at)}</dd>
        <dt>Updated</dt><dd>${fmtTime(p.updated_at)}</dd></dl></div></div>
    </div>`;
  const tabs = {
    history: () => `<ul class="timeline">${d.events.map(e => `<li><div class="what">${esc(e.action)} <span class="who">by ${esc(e.actor)}</span></div><div>${esc(e.detail || '')}</div><div class="when">${fmtTime(e.at)}${e.order_id ? ` · <a href="#/orders/${e.order_id}">order #${e.order_id}</a>` : ''}</div></li>`).join('') || '<li class="muted">No history</li>'}</ul>`,
    notifications: () => notifTable(d.notifications, false),
    sessions: () => sessionTable(d.sessions),
    orders: () => `<div class="table-wrap"><table><thead><tr><th>Order</th><th>Kind</th><th>Position</th></tr></thead><tbody>${d.orders.map(o => `<tr class="click" data-href="#/orders/${o.id}"><td>#${o.id}</td><td>${esc(o.kind)}</td><td>${o.position + 1}</td></tr>`).join('') || '<tr><td colspan="3" class="empty">Not in any order</td></tr>'}</tbody></table></div>`,
  };
  const showTab = t => {
    $$('#pd-tabs button').forEach(b => b.classList.toggle('on', b.dataset.t === t));
    $('#pd-tab').innerHTML = tabs[t]();
    bindRowLinks($('#pd-tab'));
  };
  $('#pd-tabs').addEventListener('click', e => { if (e.target.dataset.t) showTab(e.target.dataset.t); });
  showTab('history');
  const setState = async (state, extra = {}) => {
    try { await api(`/profiles/${encodeURIComponent(p.iccid)}/state`, { method: 'POST', json: Object.assign({ state }, extra) }); toast(`Profile is now ${state}`); render(); } catch (e) { toast(e.message, true); }
  };
  $('#pd-retire')?.addEventListener('click', async () => { if (await confirmBox('Retire profile', `Take <b class="mono">${esc(p.iccid)}</b> out of circulation?`, 'Retire', true)) setState('retired'); });
  $('#pd-recycle')?.addEventListener('click', async () => { if (await confirmBox('Recycle profile', `Make <b class="mono">${esc(p.iccid)}</b> available again? Only do this after the profile was really removed from its eUICC: it is the same ICCID/IMSI/Ki.`, 'Recycle')) setState('available'); });
  $('#pd-order')?.addEventListener('click', () => orderDialog({ preselected: [p.id] }));
  $('#pd-state').addEventListener('click', () => openModal('Set state', `
    <p class="muted">Use this for profiles already in use before the migration (e.g. <b>installed</b> with the EID), or after a manual reset.</p>
    <div class="form-grid">
      <label>State<select id="ss-state">${STATES.filter(s => !['reserved', 'downloaded'].includes(s)).map(s => `<option ${s === p.state ? 'selected' : ''}>${s}</option>`).join('')}</select></label>
      <label>EID<input id="ss-eid" class="mono" value="${esc(p.eid || '')}" placeholder="32 hex digits"></label>
      <label class="full">Note<input id="ss-note" placeholder="optional"></label>
      <label class="full"><span><input type="checkbox" id="ss-force"> Force (allow making an installed profile available)</span></label>
    </div>
    <div class="modal-foot"><button class="btn" id="ss-cancel">Cancel</button><button class="btn primary" id="ss-go">Apply</button></div>`, body => {
    $('#ss-cancel', body).addEventListener('click', closeModal);
    $('#ss-go', body).addEventListener('click', async () => {
      const extra = { eid: $('#ss-eid', body).value.trim() || null, note: $('#ss-note', body).value.trim() || null, force: $('#ss-force', body).checked };
      const st = $('#ss-state', body).value;
      closeModal();
      setState(st, extra);
    });
  }));
  $('#pd-edit').addEventListener('click', () => openModal('Edit profile', `
    <div class="form-grid">
      <label>Name<input id="ed-name" value="${esc(p.name || '')}"><span class="hint">profileName shown in the LPA</span></label>
      <label>Service provider name<input id="ed-spn" value="${esc(p.spn || '')}" placeholder="${esc(info?.default_spn || '')}"></label>
      <label>MSISDN<input id="ed-msisdn" value="${esc(p.msisdn || '')}"></label>
      <label>IMSI${role === 'platform' ? '' : ' <span class="hint">from the UPP</span>'}<input id="ed-imsi" value="${esc(p.imsi || '')}" ${role === 'platform' ? '' : 'readonly'}></label>
    </div>
    <div class="modal-foot"><button class="btn" id="ed-cancel">Cancel</button><button class="btn primary" id="ed-go">Save</button></div>`, body => {
    $('#ed-cancel', body).addEventListener('click', closeModal);
    $('#ed-go', body).addEventListener('click', async () => {
      const json = { name: $('#ed-name', body).value, spn: $('#ed-spn', body).value, msisdn: $('#ed-msisdn', body).value };
      if (role === 'platform') json.imsi = $('#ed-imsi', body).value;
      try { await api('/profiles/' + encodeURIComponent(p.iccid), { method: 'PATCH', json }); closeModal(); toast('Saved'); render(); } catch (e) { toast(e.message, true); }
    });
  }));
}

function bindRowLinks(root) {
  $$('tr[data-href]', root).forEach(tr => tr.addEventListener('click', e => { if (e.target.tagName !== 'A') location.hash = tr.dataset.href; }));
  $$('tr[data-raw]', root).forEach(tr => tr.addEventListener('click', () => rawDialog(tr.dataset.raw)));
}

// ------------------------------------------------------------- orders

const orderView = { status: 'active', q: '' };

pages.orders = async (id) => {
  if (id) return orderDetail(id);
  setTitle('Activation Codes');
  const v = orderView;
  // search locally: matching IDs must not appear in URLs (proxy access logs)
  const all = await api('/orders' + qs({ status: v.status, limit: 10000 }));
  const q = v.q.toUpperCase();
  const data = { orders: q ? all.orders.filter(s => s.matching_id.includes(q) || (s.note || '').toUpperCase().includes(q) || (s.bound_eid || '') === q || String(s.id) === q) : all.orders };
  const el = $('#content');
  el.innerHTML = `
    <div class="toolbar">
      <input class="search" id="or-q" placeholder="Search matching ID, note, EID" value="${esc(v.q)}">
      <select id="or-status">${['active', 'all', 'exhausted', 'expired', 'revoked'].map(s => `<option ${s === v.status ? 'selected' : ''}>${s}</option>`).join('')}</select>
      <span class="spacer"></span>
      <button class="btn primary" id="or-new">Generate activation code</button>
    </div>
    <div class="card"><div class="table-wrap"><table>
      <thead><tr><th>#</th><th>Kind</th><th>Matching ID</th><th>Status</th><th>Profiles left</th><th>Downloads</th><th>Bound EID</th><th>Expires</th><th>Created</th><th>Note</th></tr></thead>
      <tbody>${data.orders.map(s => `
        <tr class="click" data-href="#/orders/${s.id}">
          <td>#${s.id}</td><td>${esc(s.kind)}</td><td class="mono">${esc(s.matching_id)}${tenantTag(s.tenant_id)}</td><td>${pill(s.status)}</td>
          <td>${s.remaining} / ${s.profiles}</td><td>${s.downloads} / ${s.max_downloads ?? '∞'}</td><td>${mono(s.bound_eid)}${s.pushed_to ? ' <span class="flag">pushed</span>' : ''}</td>
          <td>${s.expires_at ? fmtTime(s.expires_at) : dash(null)}</td><td>${ago(s.created_at)}</td><td class="wrap">${dash(s.note)}</td>
        </tr>`).join('') || '<tr><td colspan="10" class="empty">No activation codes</td></tr>'}</tbody>
    </table></div></div>`;
  let timer;
  $('#or-q').addEventListener('input', e => { clearTimeout(timer); timer = setTimeout(() => { v.q = e.target.value.trim(); render().then(() => { const i = $('#or-q'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }); }, 300); });
  $('#or-status').addEventListener('change', e => { v.status = e.target.value; render(); });
  $('#or-new').addEventListener('click', () => orderDialog({}));
  bindRowLinks(el);
};

const KIND_DESC = {
  single: 'One profile. Retries by the same eUICC get it again.',
  pool: 'One profile per eUICC: every new EID gets the next available profile. One QR code for many devices.',
  bundle: 'Several profiles for one eUICC: the first download binds the code to that EID, each further download gets the next profile. With lpac, run the download once per profile.',
};

async function orderDialog({ preselected = [] }) {
  const avail = await api('/profiles?state=available&unassigned=true&limit=10000');
  const free = avail.profiles;
  const missing = preselected.filter(id => !free.some(p => p.id === id));
  if (missing.length) toast(`${missing.length} selected profile(s) are no longer available and were left out`, true);
  let kind = preselected.length > 1 ? 'pool' : 'single';
  openModal('Generate activation code', `
    <div class="seg" id="od-kind">${['single', 'pool', 'bundle'].map(k => `<button data-k="${k}" class="${k === kind ? 'on' : ''}">${k[0].toUpperCase() + k.slice(1)}</button>`).join('')}</div>
    <div class="kind-desc" id="od-desc">${esc(KIND_DESC[kind])}</div>
    <div class="form-grid mt">
      <label class="full">Profiles <span class="hint">${free.length} available, unassigned · or leave empty and set a count</span>
        <input id="od-filter" placeholder="Filter by ICCID / name">
        <div class="pick-list" id="od-list">${free.map(p => `<label><input type="checkbox" value="${p.id}" ${preselected.includes(p.id) ? 'checked' : ''}><span class="mono">${esc(p.iccid)}</span> <span>${esc(p.name || '')}</span></label>`).join('') || '<div class="empty">No available profiles</div>'}</div></label>
      <label>Take first N available<input id="od-count" type="number" min="1" placeholder="e.g. 10"></label>
      <label>Max downloads<input id="od-max" type="number" min="1" placeholder="pool: unlimited · bundle: #profiles"></label>
      <label>Matching ID<input id="od-mid" class="mono" placeholder="random (125 bits)"><span class="hint">[A-Z0-9-] only</span></label>
      <label>Bind to EID<input id="od-eid" class="mono" placeholder="optional, 32 hex digits">${info?.smds?.enabled ? '<span class="check"><input type="checkbox" id="od-push"> Push it to this EID (no QR code needed)</span>' : ''}</label>
      <label>Expires<input id="od-exp" placeholder="e.g. 7d, 12h, 2026-12-31T00:00:00Z"></label>
      <label>Confirmation code<input id="od-cc" placeholder="optional"><span class="hint">adds $$1 to the activation code</span></label>
      <label class="full">Note<input id="od-note" placeholder="customer, ticket…"></label>
    </div>
    <div class="modal-foot"><button class="btn" id="od-cancel">Cancel</button><button class="btn primary" id="od-go">Generate</button></div>`, body => {
    $('#od-kind', body).addEventListener('click', e => {
      if (!e.target.dataset.k) return;
      kind = e.target.dataset.k;
      $$('#od-kind button', body).forEach(b => b.classList.toggle('on', b.dataset.k === kind));
      $('#od-desc', body).textContent = KIND_DESC[kind];
    });
    $('#od-filter', body).addEventListener('input', e => {
      const q = e.target.value.toLowerCase();
      $$('#od-list label', body).forEach(l => l.classList.toggle('hidden', !l.textContent.toLowerCase().includes(q)));
    });
    $('#od-cancel', body).addEventListener('click', closeModal);
    $('#od-go', body).addEventListener('click', async () => {
      const ids = $$('#od-list input:checked', body).map(c => '#' + c.value);
      const num = id => { const v = $(id, body).value.trim(); return v ? Number(v) : null; };
      const json = {
        kind, profiles: ids, count: num('#od-count'), max_downloads: num('#od-max'),
        matching_id: $('#od-mid', body).value.trim().toUpperCase() || null, bound_eid: $('#od-eid', body).value.trim() || null,
        expires: $('#od-exp', body).value.trim() || null, confirmation_code: $('#od-cc', body).value.trim() || null, note: $('#od-note', body).value.trim() || null,
        push: !!$('#od-push', body)?.checked,
      };
      if (json.push && !json.bound_eid) return toast('Enter the EID to push to', true);
      if (!ids.length && !json.count) return toast('Select profiles or enter a count', true);
      try {
        const r = await api('/orders', { method: 'POST', json });
        closeModal();
        profileView.selected.clear();
        toast(`Activation code #${r.order.id} generated`);
        location.hash = '#/orders/' + r.order.id;
      } catch (e) { toast(e.message, true); }
    });
  });
}

function download(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

async function orderDetail(id) {
  setTitle('Activation Code');
  const d = await api('/orders/' + encodeURIComponent(id));
  const o = d.order;
  const attempts = await api('/requests' + qs({ order_id: o.id, limit: 200 }));
  const el = $('#content');
  el.innerHTML = `
    <a class="back" href="#/orders">← Activation Codes</a>
    <div class="detail-head mt"><h2>Order #${o.id}</h2>${pill(o.status)} <span class="pill">${esc(o.kind)}</span>
      <div class="actions">${o.pushed_to ? '<button class="btn" id="od-unpush">Withdraw push</button>' : (info?.smds?.enabled && o.status === 'active' ? '<button class="btn" id="od-push">Push to device</button>' : '')}${o.status !== 'revoked' ? ' <button class="btn danger" id="od-revoke">Revoke</button>' : ''}</div></div>
    ${o.pushed_to ? `<p class="banner ok">Pushed to EID <span class="mono">${esc(o.pushed_to)}</span>: the device finds it when its LPA asks the SM-DS <span class="mono">${esc(info.smds.address || '')}</span> (for lpac: <code>lpac profile discovery -s ${esc(info.smds.address || '')}</code>, then <code>lpac profile download -s ${esc(info.smdp_address || '')}</code>).</p>` : ''}
    <div class="grid two">
      <div class="card"><div class="card-head"><h3>Activation code</h3></div><div class="card-body"><div class="ac-box">
        <div class="qr"><img id="od-qr" alt="QR code"></div>
        <div class="grow">
          <div class="ac-string" id="od-ac">${esc(o.activation_code)}</div>
          <div class="ac-actions"><button class="btn sm" id="od-copy">Copy</button><button class="btn sm" id="od-png">Download PNG</button><button class="btn sm" id="od-svg">Download SVG</button></div>
          ${o.kind === 'bundle' ? `<p class="muted mt">lpac: <code>for i in $(seq ${o.profiles}); do lpac profile download -a '${esc(o.activation_code)}'; done</code></p>` : ''}
          ${o.cc_required ? '<p class="muted">A confirmation code is required (<code>lpac profile download -c CODE</code>).</p>' : ''}
        </div></div></div></div>
      <div class="card"><div class="card-head"><h3>Details</h3></div><div class="card-body"><dl class="kv">
        <dt>Kind</dt><dd>${esc(o.kind)}</dd><dt>Status</dt><dd>${pill(o.status)}</dd>
        <dt>Profiles left</dt><dd>${o.remaining} / ${o.profiles}</dd><dt>Downloads</dt><dd>${o.downloads} / ${o.max_downloads ?? '∞'}</dd>
        <dt>Bound EID</dt><dd>${mono(o.bound_eid)}</dd><dt>Confirmation</dt><dd>${o.cc_required ? 'required' : 'no'}${o.cc_failures ? ` (${o.cc_failures} wrong)` : ''}</dd>
        <dt>Expires</dt><dd>${o.expires_at ? fmtTime(o.expires_at) : dash(null)}</dd><dt>Revoked</dt><dd>${o.revoked_at ? fmtTime(o.revoked_at) : dash(null)}</dd>
        <dt>Created</dt><dd>${fmtTime(o.created_at)}</dd><dt>Note</dt><dd>${dash(o.note)}</dd>
        ${(d.pushes || []).length ? `<dt>Pushes</dt><dd>${d.pushes.map(p => `<div><span class="mono">${esc(p.eid)}</span> · ${fmtTime(p.created_at)} · fetched ${p.retrievals}×${p.deleted_at ? ` · ended ${fmtTime(p.deleted_at)} (${esc(p.delete_reason || '')})` : ' · open'}</div>`).join('')}</dd>` : ''}</dl></div></div>
    </div>
    <div class="grid half mt">
      <div class="card"><div class="card-head"><h3>Profiles</h3></div><div class="table-wrap"><table>
        <thead><tr><th>#</th><th>ICCID</th><th>Name</th><th>State</th><th>EID</th></tr></thead>
        <tbody>${d.profiles.map(p => `<tr class="click" data-href="#/profiles/${encodeURIComponent(p.iccid)}"><td>${p.position + 1}</td><td class="mono">${esc(p.iccid)}</td><td>${dash(p.name)}</td><td>${pill(p.state)}${p.detached ? ' <span class="flag">detached</span>' : ''}</td><td>${mono(p.eid)}</td></tr>`).join('')}</tbody></table></div></div>
      <div class="card"><div class="card-head"><h3>History</h3></div><ul class="timeline">${d.events.map(e => `<li><div class="what">${esc(e.action)} ${e.iccid ? `<span class="mono">${esc(e.iccid)}</span>` : ''} <span class="who">by ${esc(e.actor)}</span></div><div>${esc(e.detail || '')}</div><div class="when">${fmtTime(e.at)}</div></li>`).join('') || '<li class="muted">No history</li>'}</ul></div>
    </div>
    <div class="card mt"><div class="card-head"><h3>Download attempts</h3><span class="muted">ES9+ requests for this code</span></div>${requestTable(attempts.requests, false)}</div>`;
  bindRowLinks(el);
  const png = await api(`/orders/${o.id}/qr.png`, { blob: true });
  $('#od-qr').src = URL.createObjectURL(png);
  $('#od-copy').addEventListener('click', async () => { try { await navigator.clipboard.writeText(o.activation_code); toast('Copied'); } catch (_) { toast('Copy failed: select the text manually', true); } });
  $('#od-png').addEventListener('click', () => download(png, `order-${o.matching_id}.png`));
  $('#od-svg').addEventListener('click', async () => download(await api(`/orders/${o.id}/qr.svg`, { blob: true }), `order-${o.matching_id}.svg`));
  $('#od-push')?.addEventListener('click', () => openModal('Push to device', `
      <p>The SM-DS announces this activation code to the eUICC with this EID. When the device's LPA asks the SM-DS <span class="mono">${esc(info.smds.address || '')}</span>, it finds the profile and downloads it; the person using the device still confirms. Once installed (or when the code is revoked or expires), the push ends.</p>
      <div class="form-grid"><label class="full">EID<input id="pu-eid" class="mono" value="${esc(o.bound_eid || '')}" ${o.bound_eid ? 'readonly' : ''} placeholder="32 hex digits"></label></div>
      <div class="modal-foot"><button class="btn" id="pu-cancel">Cancel</button><button class="btn primary" id="pu-go">Push</button></div>`, body => {
      $('#pu-cancel', body).addEventListener('click', closeModal);
      $('#pu-go', body).addEventListener('click', async () => {
        try { await api(`/orders/${o.id}/push`, { method: 'POST', json: { eid: $('#pu-eid', body).value.trim() || null } }); closeModal(); toast('Pushed'); render(); } catch (e) { toast(e.message, true); }
      });
    }));
  $('#od-unpush')?.addEventListener('click', async () => {
    if (!await confirmBox('Withdraw push', `Stop announcing order #${o.id} to EID ${esc(o.pushed_to)}?`, 'Withdraw')) return;
    try { await api(`/orders/${o.id}/push`, { method: 'DELETE' }); toast('Push withdrawn'); render(); } catch (e) { toast(e.message, true); }
  });
  $('#od-revoke')?.addEventListener('click', async () => {
    if (!await confirmBox('Revoke activation code', `Revoke order #${o.id}? Further downloads with this code are refused; unused profiles are released.`, 'Revoke', true)) return;
    try { await api(`/orders/${o.id}/revoke`, { method: 'POST' }); toast('Revoked'); render(); } catch (e) { toast(e.message, true); }
  });
}

// ------------------------------------------------------------- logs

function notifTable(rows, withLinks = true) {
  return `<div class="table-wrap"><table><thead><tr><th>Received</th><th>Kind</th><th>Operation</th><th>EID</th><th>ICCID</th><th>Seq</th><th>Result</th><th>Signature</th><th>Flags</th><th>From</th></tr></thead>
    <tbody>${rows.map(n => `<tr class="click" data-raw="${n.id}">
      <td>${fmtTime(n.received_at)}</td><td>${esc(n.kind)}</td><td>${pill(n.operation || '?')}</td><td>${mono(n.eid)}</td>
      <td>${n.iccid ? (withLinks ? `<a class="mono" href="#/profiles/${encodeURIComponent(n.iccid)}">${esc(n.iccid)}</a>` : mono(n.iccid)) : dash(null)}</td>
      <td>${esc(n.seq_number)}</td><td class="wrap">${dash(n.final_result)}</td><td>${n.signature_ok ? pill('ok') : pill('unverified', 'bad')}</td><td>${flags(n.flags)}</td><td>${dash(n.remote_addr)}</td></tr>`).join('') || '<tr><td colspan="10" class="empty">No notifications</td></tr>'}</tbody></table></div>`;
}

async function rawDialog(id) {
  try {
    const r = await api(`/notifications/${id}/raw`);
    openModal(`Notification #${id}`, `<p class="muted">PendingNotification as received (DER).</p><pre class="hex">${esc(r.hex)}</pre><div class="modal-foot"><button class="btn" id="raw-copy">Copy base64</button><button class="btn primary" id="raw-close">Close</button></div>`, body => {
      $('#raw-close', body).addEventListener('click', closeModal);
      $('#raw-copy', body).addEventListener('click', async () => { try { await navigator.clipboard.writeText(r.base64); toast('Copied'); } catch (_) { toast('Copy failed', true); } });
    });
  } catch (e) { toast(e.message, true); }
}

const notifView = { eid: '', iccid: '', kind: '', operation: '' };
pages.notifications = async () => {
  setTitle('Notifications');
  const v = notifView;
  const data = await api('/notifications' + qs(Object.assign({ limit: 500 }, v)));
  const el = $('#content');
  el.innerHTML = `
    <div class="toolbar">
      <input id="nf-eid" class="mono search" placeholder="EID" value="${esc(v.eid)}">
      <input id="nf-iccid" class="mono" placeholder="ICCID" value="${esc(v.iccid)}">
      <select id="nf-kind"><option value="">All kinds</option>${['pir', 'other'].map(k => `<option ${k === v.kind ? 'selected' : ''}>${k}</option>`).join('')}</select>
      <select id="nf-op"><option value="">All operations</option>${['install', 'enable', 'disable', 'delete'].map(k => `<option ${k === v.operation ? 'selected' : ''}>${k}</option>`).join('')}</select>
      <button class="btn" id="nf-go">Filter</button><button class="btn ghost" id="nf-clear">Clear</button>
    </div>
    <div class="card">${notifTable(data.notifications)}</div>`;
  const apply = () => { v.eid = $('#nf-eid').value.trim(); v.iccid = $('#nf-iccid').value.trim(); v.kind = $('#nf-kind').value; v.operation = $('#nf-op').value; render(); };
  $('#nf-go').addEventListener('click', apply);
  $$('#nf-eid, #nf-iccid').forEach(i => i.addEventListener('keydown', e => { if (e.key === 'Enter') apply(); }));
  $$('#nf-kind, #nf-op').forEach(i => i.addEventListener('change', apply));
  $('#nf-clear').addEventListener('click', () => { Object.assign(v, { eid: '', iccid: '', kind: '', operation: '' }); render(); });
  bindRowLinks(el);
};

function sessionTable(rows) {
  return `<div class="table-wrap"><table><thead><tr><th>Transaction ID</th><th>State</th><th>EID</th><th>ICCID</th><th>Order</th><th>From</th><th>User-Agent</th><th>Created</th><th>Updated</th><th>Error</th></tr></thead>
    <tbody>${rows.map(s => `<tr><td class="mono">${esc(s.transaction_id)}</td><td>${pill(s.state)}</td><td>${mono(s.eid)}</td>
      <td>${s.iccid ? `<a class="mono" href="#/profiles/${encodeURIComponent(s.iccid)}">${esc(s.iccid)}</a>` : dash(null)}</td>
      <td>${s.order_id ? `<a href="#/orders/${s.order_id}">#${s.order_id}</a>` : dash(null)}</td><td>${dash(s.remote_addr)}</td><td class="wrap">${dash(s.user_agent)}</td>
      <td>${fmtTime(s.created_at)}</td><td>${ago(s.updated_at)}</td><td class="wrap">${dash(s.error)}</td></tr>`).join('') || '<tr><td colspan="10" class="empty">No sessions</td></tr>'}</tbody></table></div>`;
}

function requestTable(rows, withOrder = true) {
  return `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Function</th><th>Result</th><th>From</th><th>EID</th>${withOrder ? '<th>Order</th>' : ''}<th>ICCID</th><th>Transaction</th><th>ms</th><th>Message</th></tr></thead>
    <tbody>${rows.map(r => `<tr><td>${fmtTime(r.at)}</td><td>${esc(r.function)}</td><td>${r.result === 'ok' ? pill('ok') : pill(r.result, 'bad')}</td>
      <td${r.user_agent ? ` title="${esc(r.user_agent)}"` : ''}>${dash(r.remote_addr)}</td><td>${mono(r.eid)}</td>${withOrder ? `<td>${r.order_id ? `<a href="#/orders/${r.order_id}">#${r.order_id}</a>` : dash(null)}</td>` : ''}
      <td>${r.iccid ? `<a class="mono" href="#/profiles/${encodeURIComponent(r.iccid)}">${esc(r.iccid)}</a>` : dash(null)}</td>
      <td class="mono">${dash(r.transaction_id)}</td><td>${esc(r.duration_ms ?? '')}</td><td class="wrap">${dash(r.message)}</td></tr>`).join('') || `<tr><td colspan="${withOrder ? 10 : 9}" class="empty">No requests</td></tr>`}</tbody></table></div>`;
}

const reqView = { function: '', result: '', eid: '', remote_addr: '' };
pages.requests = async () => {
  setTitle('ES9+ Requests');
  const v = reqView;
  const data = await api('/requests' + qs(Object.assign({ limit: 1000 }, v)));
  const el = $('#content');
  const fns = ['initiateAuthentication', 'authenticateClient', 'getBoundProfilePackage', 'handleNotification', 'cancelSession'];
  el.innerHTML = `<div class="toolbar">
      <select id="rq-fn"><option value="">All functions</option>${fns.map(f => `<option ${f === v.function ? 'selected' : ''}>${f}</option>`).join('')}</select>
      <select id="rq-res"><option value="">All results</option>${['ok', 'failed'].map(r => `<option ${r === v.result ? 'selected' : ''}>${r}</option>`).join('')}</select>
      <input id="rq-eid" class="mono" placeholder="EID" value="${esc(v.eid)}">
      <input id="rq-ip" placeholder="Source IP" value="${esc(v.remote_addr)}">
      <button class="btn" id="rq-go">Filter</button><button class="btn ghost" id="rq-clear">Clear</button></div>
    <div class="card">${requestTable(data.requests)}</div>`;
  const apply = () => { v.function = $('#rq-fn').value; v.result = $('#rq-res').value; v.eid = $('#rq-eid').value.trim(); v.remote_addr = $('#rq-ip').value.trim(); render(); };
  $('#rq-go').addEventListener('click', apply);
  $$('#rq-fn, #rq-res').forEach(i => i.addEventListener('change', apply));
  $$('#rq-eid, #rq-ip').forEach(i => i.addEventListener('keydown', e => { if (e.key === 'Enter') apply(); }));
  $('#rq-clear').addEventListener('click', () => { Object.assign(v, { function: '', result: '', eid: '', remote_addr: '' }); render(); });
};

const sessView = { state: '' };
pages.sessions = async () => {
  setTitle('Download Sessions');
  const data = await api('/sessions' + qs({ state: sessView.state, limit: 500 }));
  const el = $('#content');
  el.innerHTML = `<div class="toolbar">
      <select id="ss-filter"><option value="">All states</option>${['initiated', 'authenticated', 'bpp_sent', 'completed', 'cancelled', 'failed', 'expired'].map(s => `<option ${s === sessView.state ? 'selected' : ''}>${s}</option>`).join('')}</select>
      <span class="spacer"></span><button class="btn" id="ss-expire">Expire stale sessions now</button></div>
    <div class="card">${sessionTable(data.sessions)}</div>`;
  $('#ss-filter').addEventListener('change', e => { sessView.state = e.target.value; render(); });
  $('#ss-expire').addEventListener('click', async () => { try { const r = await api('/maintenance/expire-sessions', { method: 'POST' }); toast(`${r.expired} session(s) expired`); render(); } catch (e) { toast(e.message, true); } });
};

const logView = { q: '', action: '' };
pages.logs = async () => {
  setTitle('Audit Log');
  const data = await api('/events' + qs({ q: logView.q, action: logView.action, limit: 1000 }));
  const actions = ['import', 'assign', 'order-create', 'order-bind', 'order-revoke', 'reserve', 'bpp-sent', 'installed', 'install-failed', 'release', 'enable', 'disable', 'delete', 'retire', 'recycle', 'set-state', 'edit', 'cc-mismatch', 'download-refused', 'warning'];
  const el = $('#content');
  el.innerHTML = `<div class="toolbar">
      <input id="lg-q" class="search" placeholder="Search detail or ICCID" value="${esc(logView.q)}">
      <select id="lg-action"><option value="">All actions</option>${actions.map(a => `<option ${a === logView.action ? 'selected' : ''}>${a}</option>`).join('')}</select></div>
    <div class="card"><div class="table-wrap"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Profile</th><th>Order</th><th>Detail</th></tr></thead>
    <tbody>${data.events.map(e => `<tr><td>${fmtTime(e.at)}</td><td>${esc(e.actor)}</td><td><b>${esc(e.action)}</b></td>
      <td>${e.iccid ? `<a class="mono" href="#/profiles/${encodeURIComponent(e.iccid)}">${esc(e.iccid)}</a>` : dash(null)}</td>
      <td>${e.order_id ? `<a href="#/orders/${e.order_id}">#${e.order_id}</a>` : dash(null)}</td><td class="wrap">${esc(e.detail || '')}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">No events</td></tr>'}</tbody></table></div></div>`;
  let timer;
  $('#lg-q').addEventListener('input', e => { clearTimeout(timer); timer = setTimeout(() => { logView.q = e.target.value.trim(); render().then(() => { const i = $('#lg-q'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }); }, 300); });
  $('#lg-action').addEventListener('change', e => { logView.action = e.target.value; render(); });
};

pages.settings = async () => {
  setTitle('Server');
  info = await api('/info');
  const i = info;
  const exp = t => { const past = t * 1000 < Date.now(); return `${fmtTime(t)} ${past ? pill('expired', 'bad') : ''}`; };
  $('#content').innerHTML = `
    <div class="grid half">
      <div class="card"><div class="card-head"><h3>ES9+ service</h3></div><div class="card-body"><dl class="kv">
        <dt>SM-DP+ address</dt><dd class="mono">${esc(i.smdp_address)}</dd>
        <dt>Listener</dt><dd class="mono">${esc(i.es9p_listen)} (${i.es9p_tls ? 'built-in TLS' : 'plain HTTP, TLS by reverse proxy'})</dd>
        <dt>Version</dt><dd>${esc(i.version)}</dd><dt>Started</dt><dd>${fmtTime(i.started_at)}</dd>
        <dt>Default SPN</dt><dd>${esc(i.default_spn)}</dd><dt>Session timeout</dt><dd>${i.session_timeout}s</dd>
        <dt>Empty matching ID</dt><dd>${i.default_smdp_lookup ? 'serves orders bound to the EID' : 'refused'}</dd>
        <dt>BPP</dt><dd>${esc(i.bpp.protection)} · ${esc(i.bpp.segmentation)} · ${esc(i.bpp.profile_class)}</dd>
        <dt>Rate limit</dt><dd>${i.limits.auth_failures_per_minute} authenticateClient failures / min / IP</dd>
        <dt>UPP storage</dt><dd>${esc(i.upp_storage)}</dd>
        <dt>SM-DS</dt><dd>${i.smds?.enabled ? `<span class="mono">${esc(i.smds.address)}</span> · organisations push to ${esc({ any: 'any EID', known: 'EIDs they installed on', none: 'no EID' }[i.smds.tenant_push] || i.smds.tenant_push)}${(i.ds_credentials || []).map(c => `<br><span class="muted">DSauth ${esc(c.dsauth.subject)} until ${exp(c.dsauth.not_after)}</span>`).join('')}` : 'off'}</dd></dl></div></div>
      <div class="card"><div class="card-head"><h3>Trusted CIs</h3></div><div class="table-wrap"><table><thead><tr><th>Subject</th><th>Key ID</th><th>Valid until</th></tr></thead>
        <tbody>${i.cis.map(c => `<tr><td class="wrap">${esc(c.subject)}</td><td class="mono">${esc(c.ski)}</td><td>${exp(c.not_after)}</td></tr>`).join('')}</tbody></table></div></div>
    </div>
    <div class="card mt"><div class="card-head"><h3>DPauth / DPpb credential sets</h3></div><div class="table-wrap"><table><thead><tr><th>Name</th><th>CI key ID</th><th>SM-DP+ OID</th><th>DPauth</th><th>DPpb</th></tr></thead>
      <tbody>${i.credentials.map(c => `<tr><td>${esc(c.name)}</td><td class="mono">${esc(c.ci_ski)}</td><td class="mono">${dash(c.smdp_oid)}</td><td class="wrap">${esc(c.dpauth.subject)}<br><span class="muted">until ${exp(c.dpauth.not_after)}</span></td><td class="wrap">${esc(c.dppb.subject)}<br><span class="muted">until ${exp(c.dppb.not_after)}</span></td></tr>`).join('')}</tbody></table></div></div>`;
};

// ------------------------------------------------------------- boot

function showLogin(msg) {
  setToken('');
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  $('#login-error').textContent = msg || '';
  $('#login-token').value = '';
  const pw = authMode === 'password';
  $('#login-user-row').classList.toggle('hidden', !pw);
  $('#login-secret-label').textContent = pw ? 'Password' : 'Admin token';
  $('#login-hint').textContent = pw ? 'SM-DP+ administration. Sign in with your console account.' : 'SM-DP+ administration. Enter the admin token from config.toml.';
  (pw ? $('#login-user') : $('#login-token')).focus();
}

async function login() {
  if (authMode === 'token') {
    const t = $('#login-token').value.trim();
    $('#login-token').value = '';
    setToken(t);
    return boot();
  }
  const r = await fetch('/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, credentials: 'same-origin',
    body: JSON.stringify({ username: $('#login-user').value.trim(), password: $('#login-token').value }) });
  const d = await r.json().catch(() => ({}));
  $('#login-token').value = '';
  if (!r.ok) { $('#login-error').textContent = d.error || `HTTP ${r.status}`; return; }
  boot();
}

async function logout() {
  if (isPortal()) {
    await fetch('/portal/auth/logout', { method: 'POST', credentials: 'same-origin', headers: { 'X-RSP-Console': '1' } }).catch(() => {});
    pme = null;
    location.hash = '#/login';
    return showAuth('login');
  }
  if (authMode === 'password') await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin', headers: { 'X-RSP-Console': '1' } }).catch(() => {});
  currentUser = null;
  showLogin('');
}

async function boot() {
  if (isPortal()) return bootPortal();
  if (authMode === 'password') {
    const r = await fetch('/auth/me', { credentials: 'same-origin' });
    if (!r.ok) return showLogin('');
    currentUser = (await r.json()).user;
  }
  try {
    info = await api('/info');
  } catch (e) {
    if (e.message !== 'unauthorized') showLogin(e.message);
    return;
  }
  $('#login').classList.add('hidden');
  $('#app').classList.remove('hidden');
  $('#server-chip').innerHTML = `SM-DP+<br><b>${esc(info.smdp_address)}</b><br>v${esc(info.version)}${currentUser ? `<br>signed in as <b>${esc(currentUser)}</b>` : ''}`;
  // platform operators may look at one tenant at a time
  try { tenantList = (await papi('/tenants')).tenants; } catch (_) { tenantList = []; }
  try { scope = localStorage.getItem(SCOPE_KEY) || ''; } catch (_) { scope = ''; }
  if (scope && !tenantList.some(t => t.slug === scope)) scope = '';
  applyScope();
  route();
}

document.addEventListener('DOMContentLoaded', async () => {
  try { authMode = (await (await fetch('/auth/mode')).json()).mode || 'token'; } catch (_) { authMode = 'token'; }
  $('#login-form').addEventListener('submit', e => { e.preventDefault(); login(); });
  $('#logout-btn').addEventListener('click', logout);
  $('#refresh-btn').addEventListener('click', () => render());
  $('#modal-close').addEventListener('click', closeModal);
  $('#modal').addEventListener('click', e => { if (e.target.id === 'modal') closeModal(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });
  window.addEventListener('hashchange', route);
  $('#scope-select').addEventListener('change', e => switchScope(e.target.value));
  $('#account-btn').addEventListener('click', accountDialog);
  $('#demo-btn').addEventListener('click', () => { location.href = '/demo'; });
  if (isPortal()) return bootPortal();
  (authMode === 'password' || token()) ? boot() : showLogin('');
});

// ============================================================ multi-tenant

/// Role, read-only state, navigation and banner for the current scope.
function applyScope() {
  if (isPortal()) {
    if (scope === PLATFORM) { role = 'platform'; tenantStatus = 'active'; }
    else {
      const m = (pme.organisations || []).find(o => o.slug === scope);
      const t = tenantList.find(x => x.slug === scope);
      role = pme.platform_admin ? 'platform' : (m ? m.role : 'viewer');
      tenantStatus = (m || t || {}).status || 'active';
    }
  } else { role = 'platform'; tenantStatus = (tenantList.find(x => x.slug === scope) || {}).status || 'active'; }
  readonly = role === 'viewer' || (role !== 'platform' && tenantStatus !== 'active');
  canManage = role === 'owner' || role === 'platform';
  const tenantScope = isPortal() ? scope !== PLATFORM : scope !== '';
  const platformNav = isPortal() ? scope === PLATFORM : true;
  $$('.nav-org').forEach(e => e.classList.toggle('hidden', !tenantScope));
  $$('.nav-owner').forEach(e => e.classList.toggle('hidden', !tenantScope || !canManage));
  $$('.nav-platform').forEach(e => e.classList.toggle('hidden', !platformNav));
  $$('.nav-server').forEach(e => e.classList.toggle('hidden', isPortal() && scope !== PLATFORM));
  // the scope selector
  const sel = $('#scope-select');
  let opts = '';
  if (isPortal()) {
    const mine = pme.organisations || [];
    opts += mine.map(o => `<option value="${esc(o.slug)}">${esc(o.name)} · ${esc(o.role)}</option>`).join('');
    if (pme.platform_admin) {
      opts += `<option value="${PLATFORM}">Platform administration</option>`;
      const others = tenantList.filter(t => !mine.some(o => o.slug === t.slug));
      if (others.length) opts += `<optgroup label="Other tenants">${others.map(t => `<option value="${esc(t.slug)}">${esc(t.name)}</option>`).join('')}</optgroup>`;
    }
  } else {
    opts = `<option value="">All tenants</option>` + tenantList.map(t => `<option value="${esc(t.slug)}">${esc(t.name)} (${esc(t.slug)})</option>`).join('');
  }
  sel.innerHTML = opts;
  sel.value = scope;
  $('#scope-switch').classList.toggle('hidden', isPortal() ? sel.options.length < 2 && !pme.platform_admin : tenantList.length < 2);
  // banner
  const b = $('#banner');
  let msg = '', bad = false;
  if (tenantScope && tenantStatus === 'pending') msg = 'This organisation is awaiting approval by the platform operator. Until then it is read-only.';
  else if (tenantScope && tenantStatus === 'suspended') { msg = 'This organisation is suspended: its activation codes are refused and the console is read-only.'; bad = true; }
  else if (role === 'viewer') msg = 'You are a viewer in this organisation: read-only.';
  b.textContent = msg;
  b.className = 'banner' + (bad ? ' bad' : '') + (msg ? '' : ' hidden');
  if (isPortal()) {
    const org = scope === PLATFORM ? 'Platform administration' : ((pme.organisations || []).find(o => o.slug === scope) || tenantList.find(t => t.slug === scope) || {}).name || scope;
    $('#server-chip').innerHTML = `${esc(org)}<br>SM-DP+ <b>${esc(pcfg.smdp_address || '')}</b><br>signed in as <b>${esc(pme.user.email)}</b>`;
  }
}

function switchScope(v) {
  scope = v;
  try { localStorage.setItem(SCOPE_KEY, v); } catch (_) { /* ignore */ }
  profileView.selected.clear();
  applyScope();
  if (location.hash === '#/dashboard') route(); else location.hash = '#/dashboard';
}

// ------------------------------------------------------------- portal auth

const AUTH_PAGES = ['login', 'register', 'verify', 'forgot', 'reset', 'invite'];

async function pPost(path, body) {
  const r = await fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-RSP-Console': '1' }, body: JSON.stringify(body) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(d.error || `HTTP ${r.status}`), { status: r.status });
  return d;
}

function authRoute() {
  const [pg, arg] = (location.hash.replace(/^#\/?/, '') || 'login').split('/');
  if (pg === 'demo' && pcfg.demo) return location.replace('/demo');
  demoStop();
  showAuth(AUTH_PAGES.includes(pg) ? pg : 'login', '', arg);
}

const brand = () => `<div class="brand brand-lg"><span class="logo">e</span><span>${esc(pcfg.product_name || 'RSP portal')}</span></div>`;

function authCard(html, onMount) {
  $('#app').classList.add('hidden');
  $('#login').classList.add('hidden');
  hidePublic();
  $('#auth').classList.remove('hidden');
  publicBar('login');
  const c = $('#auth-card');
  c.innerHTML = brand() + html;
  if (onMount) onMount(c);
  const f = $('input', c);
  if (f) f.focus();
}

function formHandler(c, fn) {
  const form = $('form', c);
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const err = $('.error-text', c);
    err.textContent = '';
    const btn = $('button[type=submit]', c);
    btn.disabled = true;
    try { await fn(Object.fromEntries(new FormData(form).entries())); } catch (x) { err.textContent = x.message; }
    btn.disabled = false;
  });
}

function showAuth(page, msg = '', arg = null) {
  const reg = pcfg.registration !== 'invite';
  const links = (...l) => `<div class="links">${l.join('')}</div>`;
  // without e-mail there is no password reset (the platform operator sets passwords)
  const L = { login: '<a href="#/login">Sign in</a>', register: reg ? '<a href="#/register">Create an account</a>' : '', forgot: pcfg.mail ? '<a href="#/forgot">Forgot your password?</a>' : '' };
  const noMail = '<p class="muted">This platform sends no e-mail. If you forgot your password, ask the platform operator to set a new one.</p>';
  if (page === 'register' && reg) {
    authCard(`<p class="muted">Create an account and an organisation to distribute your SGP.26 test profiles.${pcfg.registration === 'approval' ? ' New organisations are reviewed by the platform operator.' : ''}</p>
      <form class="login-form">
        <label>Your name<input name="name" autocomplete="name" required maxlength="100"></label>
        <label>E-mail<input name="email" type="email" autocomplete="email" required></label>
        <label>Password <span class="hint">at least 10 characters</span><input name="password" type="password" autocomplete="new-password" minlength="10" required></label>
        <label>Organisation<input name="organization" required maxlength="100"></label>
        ${pcfg.terms_url ? `<label class="check"><input type="checkbox" name="accept_terms" required> I accept the <a href="${esc(pcfg.terms_url)}" target="_blank" rel="noopener">terms of use</a> and will only upload test profiles I am entitled to distribute.</label>` : ''}
        <button class="btn primary wide" type="submit">Create account</button><p class="error-text"></p></form>${links(L.login)}`, c => formHandler(c, async v => {
      const r = await pPost('/portal/auth/register', { name: v.name, email: v.email, password: v.password, organization: v.organization, accept_terms: !!v.accept_terms });
      authCard(pcfg.mail
        ? `<div class="ok-box">Almost done: we sent a confirmation link to <b>${esc(v.email)}</b>. Open it to activate your account.</div>${links(L.login)}`
        : `<div class="ok-box">${esc(r.message || 'You can sign in now.')}</div>${links(L.login)}`);
    }));
  } else if (['verify', 'forgot', 'reset'].includes(page) && !pcfg.mail) {
    authCard(`${noMail}${links(L.login)}`);
  } else if (page === 'verify' && arg) {
    authCard(`<p class="muted">Confirming your e-mail address…</p>`);
    pPost('/portal/auth/verify', { token: arg }).then(d => {
      const pending = (d.organisations || []).some(o => o.status === 'pending');
      authCard(`<div class="ok-box">Your e-mail address is confirmed.${pending ? ' Your organisation awaits approval by the platform operator; you can sign in and look around meanwhile.' : ''}</div>${links(pme ? '<a href="#/dashboard">Continue</a>' : L.login)}`);
    }).catch(e => authCard(`<p class="error-text">${esc(e.message)}</p>${links(L.login)}`));
  } else if (page === 'forgot') {
    authCard(`<p class="muted">We will send a link to choose a new password.</p><form><label>E-mail<input name="email" type="email" required></label>
      <button class="btn primary wide" type="submit">Send link</button><p class="error-text"></p></form>${links(L.login)}`, c => formHandler(c, async v => {
      await pPost('/portal/auth/forgot', { email: v.email });
      authCard(`<div class="ok-box">If <b>${esc(v.email)}</b> has an account, a reset link is on its way.</div>${links(L.login)}`);
    }));
  } else if (page === 'reset' && arg) {
    authCard(`<p class="muted">Choose a new password. You will be signed out everywhere.</p><form>
      <label>New password<input name="password" type="password" autocomplete="new-password" minlength="10" required></label>
      <label>Repeat<input name="again" type="password" autocomplete="new-password" required></label>
      <button class="btn primary wide" type="submit">Set password</button><p class="error-text"></p></form>`, c => formHandler(c, async v => {
      if (v.password !== v.again) throw new Error('the passwords differ');
      await pPost('/portal/auth/reset', { token: arg, password: v.password });
      pme = null;
      authCard(`<div class="ok-box">Your password was changed.</div>${links(L.login)}`);
    }));
  } else if (page === 'invite' && arg) {
    pPost('/portal/auth/invite', { token: arg }).then(d => ({ ok: true, d }), e => ({ ok: false, d: { error: e.message } })).then(({ ok, d }) => {
      if (!ok) return authCard(`<p class="error-text">${esc(d.error || 'invalid invitation')}</p>${links(L.login)}`);
      const head = `<p>You are invited to <b>${esc(d.organisation)}</b> as <b>${esc(d.role)}</b> (${esc(d.email)}).</p>`;
      const done = async r => {
        if (r.logged_in) { location.hash = '#/dashboard'; scope = r.tenant; try { localStorage.setItem(SCOPE_KEY, r.tenant); } catch (_) { /* ignore */ } return bootPortal(); }
        if (pme) { scope = r.tenant; try { localStorage.setItem(SCOPE_KEY, r.tenant); } catch (_) { /* ignore */ } location.hash = '#/dashboard'; return bootPortal(); }
        authCard(`<div class="ok-box">You joined ${esc(d.organisation)}. Sign in with your account.</div>${links(L.login)}`);
      };
      if (d.account_exists) {
        // the existing account accepts it, signed in
        authCard(`${head}<p class="muted">You already have an account: sign in to accept.</p><form>
          <label>Password of ${esc(d.email)}<input name="password" type="password" autocomplete="current-password" required></label>
          <button class="btn primary wide" type="submit">Sign in and accept</button><p class="error-text"></p></form>`, c => formHandler(c, async v => {
          await pPost('/portal/auth/login', { email: d.email, password: v.password });
          done({ ...(await pPost('/portal/auth/accept-invite', { token: arg })), logged_in: true });
        }));
      } else {
        authCard(`${head}<p class="muted">Create your account:</p><form>
          <label>Your name<input name="name" required maxlength="100"></label>
          <label>Password <span class="hint">at least 10 characters</span><input name="password" type="password" autocomplete="new-password" minlength="10" required></label>
          <button class="btn primary wide" type="submit">Accept and create account</button><p class="error-text"></p></form>`, c => formHandler(c, async v => done(await pPost('/portal/auth/accept-invite', { token: arg, name: v.name, password: v.password }))));
      }
    });
  } else {
    authCard(`${msg ? `<p class="error-text">${esc(msg)}</p>` : ''}<form>
      <label>E-mail<input name="email" type="email" autocomplete="username" required></label>
      <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
      <button class="btn primary wide" type="submit">Sign in</button><p class="error-text"></p></form>${links(L.register, L.forgot)}`, c => formHandler(c, async v => {
      try {
        await pPost('/portal/auth/login', { email: v.email, password: v.password });
      } catch (e) {
        if (e.status === 403 && /confirm/.test(e.message) && pcfg.mail) {
          $('.error-text', c).innerHTML = `${esc(e.message)} <a href="#" id="resend">Send the link again</a>`;
          $('#resend', c).addEventListener('click', async ev => { ev.preventDefault(); await pPost('/portal/auth/resend', { email: v.email }).catch(() => {}); toast('Confirmation link sent'); });
          return;
        }
        throw e;
      }
      if (AUTH_PAGES.includes((location.hash.replace(/^#\/?/, '')).split('/')[0])) location.hash = '#/dashboard';
      bootPortal();
    }));
  }
}

async function bootPortal() {
  try { pcfg = await (await fetch('/portal/config')).json(); } catch (_) { pcfg = {}; }
  $('#brand-name').textContent = pcfg.product_name || 'RSP portal';
  document.title = pcfg.product_name || 'RSP portal';
  const [pg, arg] = (location.hash.replace(/^#\/?/, '')).split('/');
  const r = await fetch('/portal/auth/me', { credentials: 'same-origin' });
  pme = r.ok ? await r.json() : null;
  // /demo: the test eSIM page, the same signed in or not
  if (onDemoPath()) return showPublicDemo();
  if (!pme) return authRoute();
  // links from e-mails also work while signed in
  if (['verify', 'invite', 'reset'].includes(pg) && arg) return showAuth(pg, '', arg);
  tenantList = [];
  if (pme.platform_admin) { try { tenantList = (await api('/tenants', { platform: true })).tenants; } catch (_) { tenantList = []; } }
  let saved = '';
  try { saved = localStorage.getItem(SCOPE_KEY) || ''; } catch (_) { /* ignore */ }
  const orgs = pme.organisations || [];
  const valid = v => orgs.some(o => o.slug === v) || (pme.platform_admin && (v === PLATFORM || tenantList.some(t => t.slug === v)));
  scope = valid(saved) ? saved : (orgs[0] ? orgs[0].slug : (pme.platform_admin ? PLATFORM : ''));
  if (!scope) return noOrganisation();
  $('#account-btn').classList.remove('hidden');
  try { info = await api('/info'); } catch (e) { if (e.message !== 'unauthorized') toast(e.message, true); return; }
  $('#auth').classList.add('hidden');
  $('#login').classList.add('hidden');
  hidePublic();
  $('#pub-top').classList.add('hidden');
  $('#app').classList.remove('hidden');
  // the test eSIM page: an option in the top bar
  $('#demo-btn').classList.toggle('hidden', !pcfg.demo);
  applyScope();
  if (AUTH_PAGES.includes(pg)) location.hash = '#/dashboard';
  route();
}

function noOrganisation() {
  const can = pcfg.registration !== 'invite';
  authCard(`<p>You are signed in as <b>${esc(pme.user.email)}</b> but are not a member of any organisation.</p>
    ${can ? `<form><label>Create an organisation<input name="name" required maxlength="100" placeholder="Organisation name"></label><button class="btn primary wide" type="submit">Create</button><p class="error-text"></p></form>` : '<p class="muted">Ask an organisation owner to invite you.</p>'}
    <div class="links"><a href="#" id="na-logout">Sign out</a></div>`, c => {
    if (can) formHandler(c, async v => { const d = await pPost('/portal/auth/organizations', { name: v.name }); try { localStorage.setItem(SCOPE_KEY, d.tenant.slug); } catch (_) { /* ignore */ } bootPortal(); });
    $('#na-logout', c).addEventListener('click', e => { e.preventDefault(); logout(); });
  });
}

function accountDialog() {
  if (!pme) return;
  const can = pcfg.registration !== 'invite' || pme.platform_admin;
  openModal('Account', `
    <dl class="kv"><dt>E-mail</dt><dd>${esc(pme.user.email)}</dd><dt>Name</dt><dd>${dash(pme.user.name)}</dd>
      <dt>Organisations</dt><dd>${(pme.organisations || []).map(o => `${esc(o.name)} <span class="muted">(${esc(o.role)}, ${esc(o.status)})</span>`).join('<br>') || '–'}</dd></dl>
    ${scope && scope !== PLATFORM && (pme.organisations || []).some(o => o.slug === scope) ? `<h4>This organisation</h4><div class="modal-foot"><button class="btn danger" id="ac-leave">Leave ${esc(((pme.organisations || []).find(o => o.slug === scope) || {}).name || scope)}</button></div>` : ''}
    <h4>Change password</h4>
    <div class="form-grid"><label>Current password<input type="password" id="ac-cur" autocomplete="current-password"></label>
      <label>New password<input type="password" id="ac-new" autocomplete="new-password" minlength="10"></label></div>
    <div class="modal-foot"><button class="btn" id="ac-pw">Change password</button></div>
    ${can ? `<h4>New organisation</h4><div class="form-grid"><label class="full">Name<input id="ac-org" maxlength="100"></label></div>
    <div class="modal-foot"><button class="btn primary" id="ac-create">Create organisation</button></div>` : ''}`, body => {
    const leave = $('#ac-leave', body);
    if (leave) leave.addEventListener('click', async () => {
      closeModal();
      if (!await confirmBox('Leave organisation', 'You will lose access to this organisation.', 'Leave', true)) return;
      try { await api('/org/members/' + pme.user.id, { method: 'DELETE' }); try { localStorage.removeItem(SCOPE_KEY); } catch (_) { /* ignore */ } toast('You left the organisation'); bootPortal(); } catch (e) { toast(e.message, true); }
    });
    $('#ac-pw', body).addEventListener('click', async () => {
      try { await pPost('/portal/auth/password', { current: $('#ac-cur', body).value, new: $('#ac-new', body).value }); toast('Password changed; other sessions were signed out'); closeModal(); } catch (e) { toast(e.message, true); }
    });
    if (can) $('#ac-create', body).addEventListener('click', async () => {
      try { const d = await pPost('/portal/auth/organizations', { name: $('#ac-org', body).value }); closeModal(); toast(`${d.tenant.name} created${d.tenant.status === 'pending' ? ' (awaiting approval)' : ''}`); try { localStorage.setItem(SCOPE_KEY, d.tenant.slug); } catch (_) { /* ignore */ } bootPortal(); } catch (e) { toast(e.message, true); }
    });
  });
}

pages.verify = arg => showAuth('verify', '', arg);
pages.invite = arg => showAuth('invite', '', arg);
pages.reset = arg => showAuth('reset', '', arg);

// ------------------------------------------------------------- organisation

const quota = (n, max) => max === null || max === undefined
  ? `<b>${n}</b> <span class="muted">· no limit</span>`
  : `<b>${n}</b> of ${max}<div class="meter"><span data-w="${Math.min(100, 100 * n / Math.max(1, max)).toFixed(1)}"></span></div>`;

pages.org = async () => {
  setTitle('Organisation');
  const d = await api('/org');
  const t = d.tenant, u = d.usage;
  const el = $('#content');
  el.innerHTML = `
    <div class="grid half">
      <div class="card"><div class="card-head"><h3>${esc(t.name)}</h3>${pill(t.status, t.status === 'active' ? '' : 'bad')}</div><div class="card-body"><dl class="kv">
        <dt>Tenant id</dt><dd class="mono">${esc(t.slug)}</dd><dt>Your role</dt><dd>${esc(d.role)}</dd>
        <dt>SM-DP+ address</dt><dd class="mono">${esc(d.smdp_address)}</dd>
        <dt>Created</dt><dd>${fmtTime(t.created_at)}</dd><dt>Approved</dt><dd>${t.approved_at ? fmtTime(t.approved_at) : dash(null)}</dd>
        <dt>UPP storage</dt><dd>${t.encrypted ? 'encrypted with the organisation\'s own key' : 'no profiles yet'}</dd></dl>
        ${canManage && !readonly ? `<div class="form-grid mt"><label class="full">Organisation name<input id="og-name" value="${esc(t.name)}" maxlength="100"></label></div><div class="modal-foot"><button class="btn" id="og-save">Rename</button></div>` : ''}
      </div></div>
      <div class="card"><div class="card-head"><h3>Usage</h3></div><div class="card-body"><dl class="kv">
        <dt>Profiles</dt><dd>${quota(u.profiles, t.max_profiles)}</dd>
        <dt>Downloads this month</dt><dd>${quota(u.downloads_this_month, t.max_downloads_per_month)}</dd>
        <dt>Activation codes</dt><dd>${u.orders}</dd><dt>Members</dt><dd>${u.members}</dd></dl></div></div>
    </div>
    <div class="card mt"><div class="card-head"><h3>What you can upload</h3></div><div class="card-body"><dl class="kv">
      <dt>IMSI ranges</dt><dd>${d.policy.imsi_prefixes.map(p => `<span class="mono">${esc(p)}…</span>`).join(', ')}</dd>
      <dt>Largest UPP</dt><dd>${Math.round(d.policy.max_upp_bytes / 1024)} KiB</dd>
      <dt>Java Card applets</dt><dd>${d.policy.applets ? 'allowed' : 'not allowed'}</dd></dl>
      <p class="muted mt">Profiles are bound with the platform's SGP.26 test credentials, so only test eUICCs accept them. Upload only test profiles you are entitled to distribute; the IMSI is read from the UPP. Other networks can be granted by the platform operator.</p></div></div>`;
  applyWidths(el);
  const b = $('#og-save');
  if (b) b.addEventListener('click', async () => { try { await api('/org', { method: 'PATCH', json: { name: $('#og-name').value } }); toast('Saved'); if (isPortal()) bootPortal(); else render(); } catch (e) { toast(e.message, true); } });
};

pages.members = async () => {
  setTitle('Members');
  const [m, inv] = await Promise.all([api('/org/members'), canManage ? api('/org/invitations') : Promise.resolve({ invitations: [] })]);
  const myId = pme ? pme.user.id : null;
  const roles = ['owner', 'operator', 'viewer'];
  const el = $('#content');
  el.innerHTML = `
    ${canManage ? `<div class="card"><div class="card-head"><h3>Invite someone</h3></div><div class="card-body"><div class="toolbar">
      <input id="mb-email" type="email" placeholder="name@example.com" class="search">
      <select id="mb-role">${roles.map(r => `<option ${r === 'operator' ? 'selected' : ''}>${r}</option>`).join('')}</select>
      <button class="btn primary" id="mb-invite">Send invitation</button></div>
      <p class="muted">Owners manage members and API keys; operators import profiles and create activation codes; viewers only look.</p></div></div>` : ''}
    <div class="card mt"><div class="table-wrap"><table><thead><tr><th>E-mail</th><th>Name</th><th>Role</th><th>Account</th><th>Member since</th><th>Last sign-in</th><th></th></tr></thead>
      <tbody>${m.members.map(x => `<tr><td>${esc(x.email)}</td><td>${dash(x.name)}</td>
        <td>${canManage ? `<select class="mb-role" data-id="${x.user_id}">${roles.map(r => `<option ${r === x.role ? 'selected' : ''}>${r}</option>`).join('')}</select>` : esc(x.role)}</td>
        <td>${pill(x.status)}</td><td>${fmtTime(x.since)}</td><td>${x.last_login_at ? ago(x.last_login_at) : dash(null)}</td>
        <td>${canManage || x.user_id === myId ? `<button class="btn sm danger mb-remove" data-id="${x.user_id}" data-email="${esc(x.email)}">${x.user_id === myId ? 'Leave' : 'Remove'}</button>` : ''}</td></tr>`).join('')}</tbody></table></div></div>
    ${inv.invitations.length ? `<div class="card mt"><div class="card-head"><h3>Open invitations</h3></div><div class="table-wrap"><table><thead><tr><th>E-mail</th><th>Role</th><th>Sent</th><th>Expires</th><th></th></tr></thead>
      <tbody>${inv.invitations.map(i => `<tr><td>${esc(i.email)}</td><td>${esc(i.role)}</td><td>${ago(i.created_at)}</td><td>${fmtTime(i.expires_at)}</td><td><button class="btn sm danger inv-revoke" data-id="${esc(i.id)}">Revoke</button></td></tr>`).join('')}</tbody></table></div></div>` : ''}`;
  const b = $('#mb-invite');
  if (b) b.addEventListener('click', async () => {
    const email = $('#mb-email').value.trim();
    try {
      const r = await api('/org/invitations', { method: 'POST', json: { email, role: $('#mb-role').value } });
      if (r.link) inviteLinkBox(email, r.link); else toast('Invitation sent');
      render();
    } catch (e) { toast(e.message, true); }
  });
  $$('.mb-role', el).forEach(s => s.addEventListener('change', async () => {
    try { await api('/org/members/' + s.dataset.id, { method: 'PATCH', json: { role: s.value } }); toast('Role changed'); } catch (e) { toast(e.message, true); render(); }
  }));
  $$('.mb-remove', el).forEach(btn => btn.addEventListener('click', async () => {
    const self = Number(btn.dataset.id) === myId;
    if (!await confirmBox(self ? 'Leave organisation' : 'Remove member', self ? 'You will lose access to this organisation.' : `Remove ${esc(btn.dataset.email)} from the organisation?`, self ? 'Leave' : 'Remove', true)) return;
    try { await api('/org/members/' + btn.dataset.id, { method: 'DELETE' }); toast('Done'); if (self && isPortal()) { try { localStorage.removeItem(SCOPE_KEY); } catch (_) { /* ignore */ } return bootPortal(); } render(); } catch (e) { toast(e.message, true); }
  }));
  $$('.inv-revoke', el).forEach(btn => btn.addEventListener('click', async () => {
    try { await api('/org/invitations/' + btn.dataset.id, { method: 'DELETE' }); toast('Invitation revoked'); render(); } catch (e) { toast(e.message, true); }
  }));
};

pages.apikeys = async () => {
  setTitle('API keys');
  const d = await api('/org/api-keys');
  const el = $('#content');
  const base = `${location.origin}/portal/api/t/${encodeURIComponent(scope)}`;
  el.innerHTML = `
    <div class="card"><div class="card-head"><h3>New key</h3></div><div class="card-body"><div class="toolbar">
      <input id="ak-name" placeholder="Key name, e.g. ci-pipeline" class="search" maxlength="100">
      <select id="ak-role"><option>operator</option><option>viewer</option></select>
      <button class="btn primary" id="ak-create">Create key</button></div>
      <p class="muted">Keys call the same API as this console: <span class="mono">${esc(isPortal() ? base : '/api')}/profiles</span>, <span class="mono">/orders</span>, … with <span class="mono">Authorization: Bearer rsk_…</span>. They cannot manage members or keys.</p></div></div>
    <div class="card mt"><div class="table-wrap"><table><thead><tr><th>#</th><th>Name</th><th>Role</th><th>Created</th><th>Last used</th><th>Status</th><th></th></tr></thead>
      <tbody>${d.api_keys.map(k => `<tr><td>${k.id}</td><td>${esc(k.name)}</td><td>${esc(k.role)}</td><td>${fmtTime(k.created_at)}</td><td>${k.last_used_at ? ago(k.last_used_at) : dash(null)}</td>
        <td>${k.revoked_at ? pill('revoked', 'bad') : pill('active')}</td><td>${k.revoked_at ? '' : `<button class="btn sm danger ak-revoke" data-id="${k.id}">Revoke</button>`}</td></tr>`).join('') || '<tr><td colspan="7" class="empty">No API keys</td></tr>'}</tbody></table></div></div>`;
  $('#ak-create').addEventListener('click', async () => {
    try {
      const r = await api('/org/api-keys', { method: 'POST', json: { name: $('#ak-name').value.trim(), role: $('#ak-role').value } });
      openModal('API key created', `<p>Copy the key now: it is not shown again.</p><p class="secret mono" id="ak-secret">${esc(r.token)}</p>
        <div class="modal-foot"><button class="btn" id="ak-copy">Copy</button><button class="btn primary" id="ak-done">Done</button></div>`, body => {
        $('#ak-copy', body).addEventListener('click', () => navigator.clipboard.writeText(r.token).then(() => toast('Copied')));
        $('#ak-done', body).addEventListener('click', () => { closeModal(); render(); });
      });
    } catch (e) { toast(e.message, true); }
  });
  $$('.ak-revoke', el).forEach(b => b.addEventListener('click', async () => {
    if (!await confirmBox('Revoke key', 'Clients using this key stop working immediately.', 'Revoke', true)) return;
    try { await api('/org/api-keys/' + b.dataset.id, { method: 'DELETE' }); toast('Key revoked'); render(); } catch (e) { toast(e.message, true); }
  }));
};

// ------------------------------------------------------------- platform

const numOrNull = v => (v === '' || v === null || v === undefined) ? null : Number(v);

pages.tenants = async () => {
  setTitle('Tenants');
  const d = await papi('/tenants');
  tenantList = d.tenants;
  const el = $('#content');
  const q = (n, max) => `${n} / ${max ?? '∞'}`;
  el.innerHTML = `
    <div class="toolbar"><span class="muted">${d.tenants.length} tenant(s), ${d.tenants.filter(t => t.status === 'pending').length} awaiting approval</span><span class="spacer"></span><button class="btn primary" id="tn-new">New tenant</button></div>
    <div class="card"><div class="table-wrap"><table><thead><tr><th>Tenant</th><th>Name</th><th>Status</th><th>Owners</th><th>Profiles</th><th>Downloads (month)</th><th>IMSI grants</th><th>Created</th><th></th></tr></thead>
      <tbody>${d.tenants.map(t => `<tr><td class="mono nowrap">${esc(t.slug)}</td><td>${esc(t.name)}</td><td>${pill(t.status, t.status === 'active' ? '' : 'bad')}</td>
        <td class="wrap">${t.owners.map(esc).join('<br>') || dash(null)}</td><td>${q(t.usage.profiles, t.max_profiles)}</td><td>${q(t.usage.downloads_this_month, t.max_downloads_per_month)}</td>
        <td class="mono">${t.extra_imsi_prefixes.map(esc).join(', ') || dash(null)}${t.allow_applets ? ' · applets' : ''}</td><td>${fmtTime(t.created_at)}</td>
        <td class="nowrap">${t.status === 'pending' ? `<button class="btn sm primary tn-st" data-s="active" data-t="${esc(t.slug)}">Approve</button>` : ''}
          ${t.status === 'active' && t.id !== 1 ? `<button class="btn sm tn-st" data-s="suspended" data-t="${esc(t.slug)}">Suspend</button>` : ''}
          ${t.status === 'suspended' ? `<button class="btn sm tn-st" data-s="active" data-t="${esc(t.slug)}">Activate</button> <button class="btn sm danger tn-del" data-t="${esc(t.slug)}">Delete</button>` : ''}
          <button class="btn sm tn-edit" data-t="${esc(t.slug)}">Edit</button></td></tr>`).join('')}</tbody></table></div></div>`;
  $('#tn-new').addEventListener('click', () => openModal('New tenant', `
    <div class="form-grid"><label>Name<input id="tc-name" maxlength="100"></label><label>Tenant id <span class="hint">optional, a-z 0-9 -</span><input id="tc-slug" maxlength="40"></label>
      <label class="full">Owner e-mail <span class="hint">${pcfg.mail ? 'an invitation is sent' : 'you get an invitation link to pass on'}</span><input id="tc-owner" type="email"></label>
      <label>Profile quota<input id="tc-mp" type="number" min="0" placeholder="unlimited"></label><label>Downloads per month<input id="tc-md" type="number" min="0" placeholder="unlimited"></label></div>
    <div class="modal-foot"><button class="btn" id="tc-cancel">Cancel</button><button class="btn primary" id="tc-go">Create</button></div>`, body => {
    $('#tc-cancel', body).addEventListener('click', closeModal);
    $('#tc-go', body).addEventListener('click', async () => {
      try {
        const owner = $('#tc-owner', body).value || null;
        const r = await papi('/tenants', { method: 'POST', json: { name: $('#tc-name', body).value, slug: $('#tc-slug', body).value || null, owner_email: owner, max_profiles: numOrNull($('#tc-mp', body).value), max_downloads_per_month: numOrNull($('#tc-md', body).value) } });
        closeModal(); toast('Tenant created'); render();
        if (r.invitation_link) inviteLinkBox(owner, r.invitation_link);
      } catch (e) { toast(e.message, true); }
    });
  }));
  $$('.tn-st', el).forEach(b => b.addEventListener('click', async () => {
    try { await papi('/tenants/' + encodeURIComponent(b.dataset.t), { method: 'PATCH', json: { status: b.dataset.s } }); toast(pcfg.mail ? 'Status changed; the owners were notified' : 'Status changed'); render(); } catch (e) { toast(e.message, true); }
  }));
  $$('.tn-del', el).forEach(b => b.addEventListener('click', () => openModal('Delete tenant', `
    <p>This deletes <b>${esc(b.dataset.t)}</b> with all its profiles (and their keys), activation codes, logs, members' access and API keys. It cannot be undone.</p>
    <label>Type the tenant id to confirm<input id="td-confirm"></label>
    <div class="modal-foot"><button class="btn" id="td-cancel">Cancel</button><button class="btn danger" id="td-go">Delete</button></div>`, body => {
    $('#td-cancel', body).addEventListener('click', closeModal);
    $('#td-go', body).addEventListener('click', async () => {
      if ($('#td-confirm', body).value.trim() !== b.dataset.t) return toast('the tenant id does not match', true);
      try { await papi('/tenants/' + encodeURIComponent(b.dataset.t), { method: 'DELETE' }); closeModal(); toast('Tenant deleted'); render(); } catch (e) { toast(e.message, true); }
    });
  })));
  $$('.tn-edit', el).forEach(b => b.addEventListener('click', () => {
    const t = d.tenants.find(x => x.slug === b.dataset.t);
    openModal('Edit ' + t.slug, `
      <div class="form-grid"><label class="full">Name<input id="te-name" value="${esc(t.name)}" maxlength="100"></label>
        <label>Profile quota<input id="te-mp" type="number" min="0" value="${t.max_profiles ?? ''}" placeholder="unlimited"></label>
        <label>Downloads per month<input id="te-md" type="number" min="0" value="${t.max_downloads_per_month ?? ''}" placeholder="unlimited"></label>
        <label class="full">Extra IMSI prefixes <span class="hint">comma separated, after verifying the tenant may distribute these networks</span><input id="te-px" class="mono" value="${esc(t.extra_imsi_prefixes.join(', '))}"></label>
        <label class="check full"><input type="checkbox" id="te-app" ${t.allow_applets ? 'checked' : ''}> Allow Java Card applets in UPPs</label>
        <label class="full">Note<textarea id="te-note" rows="2">${esc(t.note || '')}</textarea></label></div>
      <div class="modal-foot"><button class="btn" id="te-cancel">Cancel</button><button class="btn primary" id="te-go">Save</button></div>`, body => {
      $('#te-cancel', body).addEventListener('click', closeModal);
      $('#te-go', body).addEventListener('click', async () => {
        try {
          await papi('/tenants/' + encodeURIComponent(t.slug), { method: 'PATCH', json: { name: $('#te-name', body).value, max_profiles: numOrNull($('#te-mp', body).value), max_downloads_per_month: numOrNull($('#te-md', body).value), extra_imsi_prefixes: [$('#te-px', body).value], allow_applets: $('#te-app', body).checked, note: $('#te-note', body).value } });
          closeModal(); toast('Saved'); render();
        } catch (e) { toast(e.message, true); }
      });
    });
  }));
};

pages.users = async () => {
  setTitle('Users');
  const d = await papi('/users');
  const el = $('#content');
  el.innerHTML = `<div class="card"><div class="table-wrap"><table><thead><tr><th>#</th><th>E-mail</th><th>Name</th><th>Status</th><th>Organisations</th><th>Platform admin</th><th>Created</th><th>Last sign-in</th><th></th></tr></thead>
    <tbody>${d.users.map(u => `<tr><td>${u.id}</td><td>${esc(u.email)}</td><td>${dash(u.name)}</td><td>${pill(u.status, u.status === 'active' ? '' : 'bad')}</td>
      <td class="wrap">${u.memberships.map(m => `${esc(m.tenant)} <span class="muted">${esc(m.role)}</span>`).join('<br>') || dash(null)}</td><td>${u.is_platform_admin ? 'yes' : ''}</td>
      <td>${fmtTime(u.created_at)}</td><td>${u.last_login_at ? ago(u.last_login_at) : dash(null)}</td>
      <td class="nowrap">${pme && u.id === pme.user.id ? '<span class="muted">you</span>' : `
        <button class="btn sm us-st" data-id="${u.id}" data-s="${u.status === 'active' ? 'disabled' : 'active'}">${u.status === 'active' ? 'Disable' : 'Enable'}</button>
        <button class="btn sm us-pa" data-id="${u.id}" data-a="${u.is_platform_admin ? 'false' : 'true'}">${u.is_platform_admin ? 'Revoke admin' : 'Make admin'}</button>
        <button class="btn sm us-pw" data-id="${u.id}" data-email="${esc(u.email)}">Set password</button>`}</td></tr>`).join('') || '<tr><td colspan="9" class="empty">No users</td></tr>'}</tbody></table></div></div>`;
  $$('.us-pw', el).forEach(b => b.addEventListener('click', () => openModal('Set password', `
    <p>A new password for <b>${esc(b.dataset.email)}</b>: their sessions end, and you tell them the password.${pcfg.mail ? '' : ' (This platform sends no e-mail, so this is how users who forgot their password get back in.)'}</p>
    <div class="form-grid"><label class="full">New password <span class="hint">at least 10 characters</span><input id="pw-1" type="password" autocomplete="new-password" minlength="10"></label>
      <label class="full">Repeat<input id="pw-2" type="password" autocomplete="new-password"></label></div>
    <div class="modal-foot"><button class="btn" id="pw-cancel">Cancel</button><button class="btn primary" id="pw-go">Set password</button></div>`, body => {
    $('#pw-cancel', body).addEventListener('click', closeModal);
    $('#pw-go', body).addEventListener('click', async () => {
      const p1 = $('#pw-1', body).value, p2 = $('#pw-2', body).value;
      if (p1 !== p2) return toast('the passwords differ', true);
      try { await papi('/users/' + b.dataset.id, { method: 'PATCH', json: { password: p1 } }); closeModal(); toast('Password set; their sessions ended'); } catch (e) { toast(e.message, true); }
    });
  })));
  $$('.us-st', el).forEach(b => b.addEventListener('click', async () => { try { await papi('/users/' + b.dataset.id, { method: 'PATCH', json: { status: b.dataset.s } }); render(); } catch (e) { toast(e.message, true); } }));
  $$('.us-pa', el).forEach(b => b.addEventListener('click', async () => {
    if (b.dataset.a === 'true' && !await confirmBox('Platform administrator', 'Platform administrators see and change every tenant\'s data.', 'Grant')) return;
    try { await papi('/users/' + b.dataset.id, { method: 'PATCH', json: { is_platform_admin: b.dataset.a === 'true' } }); render(); } catch (e) { toast(e.message, true); }
  }));
};

pages.outbox = async () => {
  setTitle('Outbox');
  const d = await papi('/outbox?limit=200');
  const el = $('#content');
  el.innerHTML = `${d.mail_command ? '' : '<div class="card card-body muted">No <span class="mono">portal.mail_command</span> is configured: messages are not sent. Forward links from here, or configure a sendmail-compatible command.</div>'}
    <div class="card mt"><div class="table-wrap"><table><thead><tr><th>#</th><th>To</th><th>Subject</th><th>Queued</th><th>Status</th></tr></thead>
    <tbody>${d.outbox.map(m => `<tr class="click" data-id="${m.id}"><td>${m.id}</td><td>${esc(m.to_addr)}</td><td class="wrap">${esc(m.subject)}</td><td>${fmtTime(m.created_at)}</td>
      <td>${m.sent_at ? pill('sent') : pill(m.attempts ? `failed ×${m.attempts}` : 'queued', m.attempts ? 'bad' : '')}${m.error ? `<div class="muted wrap">${esc(m.error)}</div>` : ''}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">No messages</td></tr>'}</tbody></table></div></div>`;
  $$('tr.click', el).forEach(tr => tr.addEventListener('click', () => {
    const m = d.outbox.find(x => String(x.id) === tr.dataset.id);
    openModal(m.subject, `<p class="muted">To ${esc(m.to_addr)}</p><pre class="secret">${esc(m.body || '(removed after sending)')}</pre>`);
  }));
};

// ============================================================ test eSIM page

// The portal's `[demo]`: anyone makes a test eSIM (no account), from the top
// bar's "Test eSIM" option.  Its API (/demo/...) uses no cookies; every
// request carries X-RSP-Demo.  One profile is shown at a time; an answer for
// an earlier one (a view that changed meanwhile) is dropped.
const demo = { code: null, timer: null, view: 0, root: null, mode: 'template', maxUpp: 0 };
// an element of the page (inside its container: the page may exist twice, the
// signed-out one hidden)
const d$ = sel => (demo.root ? demo.root.querySelector(sel) : null);

function demoStop() {
  demo.view++;
  clearInterval(demo.timer);
  demo.code = null;
}

async function demoCall(path, body) {
  const opts = { headers: { 'X-RSP-Demo': '1' }, credentials: 'omit' };
  if (body !== undefined) {
    opts.method = 'POST';
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || `${r.status} ${r.statusText}`);
  return d;
}

function demoText(id, s) { const e = d$(id); if (e) e.textContent = s == null ? '' : String(s); }

function demoRow(dl, label, value, tag) {
  const dt = document.createElement('dt');
  dt.textContent = label;
  const dd = document.createElement('dd');
  dd.className = 'mono';
  dd.textContent = value == null ? '' : String(value);
  if (tag) {
    const t = document.createElement('span');
    t.className = 'flag tag';
    t.textContent = tag;
    dd.appendChild(t);
  }
  dl.append(dt, dd);
}

/// The page, in `el`: the console's content (signed in) or the public page.
async function demoPage(el) {
  demoStop();
  demo.root = el;
  demo.mode = 'template';
  el.innerHTML = `<div class="demo-main">
    <p class="muted" id="dm-intro">Make a test eSIM profile and download it to a test eUICC.</p>
    <section class="card">
      <div class="card-head"><h3>New profile</h3></div>
      <form id="dm-make" class="card-body form-grid" autocomplete="off">
        <div class="full hidden" id="dm-mode-box"><div class="seg" id="dm-mode"><button type="button" class="on" data-mode="template">From a template</button><button type="button" data-mode="upload">Upload a profile (.der)</button></div></div>
        <label class="full dm-tpl">Template<select id="dm-template"></select></label>
        <label class="dm-tpl">ICCID<input id="dm-iccid" inputmode="numeric" maxlength="22" placeholder="random" spellcheck="false"><span class="hint" id="dm-iccid-hint">19 or 20 digits</span></label>
        <label class="dm-tpl">IMSI<input id="dm-imsi" inputmode="numeric" maxlength="15" placeholder="random" spellcheck="false"><span class="hint" id="dm-imsi-hint"></span></label>
        <label class="dm-tpl">Ki<input id="dm-ki" class="mono" maxlength="32" placeholder="random" spellcheck="false"><span class="hint">32 hex digits</span></label>
        <label class="dm-tpl">OPc<input id="dm-opc" class="mono" maxlength="32" placeholder="random" spellcheck="false"><span class="hint">32 hex digits</span></label>
        <p class="full muted small dm-tpl">Empty fields get random values. The IMSI and random Ki and OPc are shown once, on this page; the keys are not stored anywhere but in the profile.</p>
        <label class="full dm-up hidden">Profile package<input type="file" id="dm-file" accept=".der,application/octet-stream"><span class="hint" id="dm-file-hint"></span></label>
        <p class="full muted small dm-up hidden">Your profile is used as it is: its ICCID, IMSI and keys (stored only inside the profile, encrypted, and deleted with it).</p>
        <div class="full demo-actions"><button class="btn dm-tpl" type="button" id="dm-random">All random</button><button class="btn primary" type="submit" id="dm-go">Make profile</button></div>
        <p class="full error-text" id="dm-make-error"></p>
      </form>
    </section>
    <section class="card hidden" id="dm-result">
      <div class="card-head"><h3>Your profile</h3><span class="pill" id="dm-state"></span></div>
      <div class="card-body">
        <div class="ac-box">
          <div class="qr"><img id="dm-qr" alt="QR code of the activation code"></div>
          <div class="demo-grow">
            <div class="muted small">Activation code</div>
            <div class="ac-string" id="dm-ac"></div>
            <div class="ac-actions"><button class="btn sm" type="button" id="dm-copy">Copy</button></div>
            <div class="muted small mt">With lpac</div>
            <div class="ac-string demo-cmd" id="dm-lpac"></div>
          </div>
        </div>
        <dl class="kv mt" id="dm-values"></dl>
        <div class="hidden" id="dm-device-box"><div class="muted small mt">Downloaded to</div><dl class="kv" id="dm-device"></dl></div>
        <p class="warn-text hidden" id="dm-keys-once"></p>
        <p class="muted small" id="dm-expiry"></p>
        <p class="error-text" id="dm-status-error"></p>
      </div>
      <div class="card-head card-sub"><h3>Download attempts</h3><button class="btn sm danger" type="button" id="dm-delete">Delete now</button></div>
      <div class="card-body flush"><div class="table-wrap"><table><thead><tr><th>Time</th><th>Step</th><th>Result</th><th>From</th><th>EID</th><th>User-Agent</th></tr></thead><tbody id="dm-attempts"></tbody></table></div></div>
    </section>
    <section class="card">
      <div class="card-head"><h3>Look up a profile</h3></div>
      <form id="dm-lookup" class="card-body demo-row" autocomplete="off">
        <input id="dm-code" class="demo-grow mono" placeholder="LPA:1$...$... or the matching ID (64 hex digits)" spellcheck="false">
        <button class="btn" type="submit">Show</button>
      </form>
      <p class="error-text demo-pad" id="dm-lookup-error"></p>
    </section>
    <p class="muted small demo-foot" id="dm-foot"></p>
  </div>`;
  const view = demo.view;

  d$('#dm-make').addEventListener('submit', async ev => {
    ev.preventDefault();
    demoText('#dm-make-error', '');
    const btn = d$('#dm-go');
    btn.disabled = true;
    try {
      let body;
      if (demo.mode === 'upload') {
        const f = d$('#dm-file').files[0];
        if (!f) throw new Error('Choose a profile package (.der) to upload.');
        // (the server refuses a larger one)
        if (f.size > demo.maxUpp) throw new Error(`The file has ${f.size} bytes; this page takes at most ${demo.maxUpp}.`);
        body = { upp: b64(await readFile(f)) };
      } else {
        body = { template: d$('#dm-template').value };
        for (const k of ['iccid', 'imsi', 'ki', 'opc']) {
          const v = d$('#dm-' + k).value.trim();
          if (v) body[k] = v;
        }
      }
      const r = await demoCall('/demo/profiles', body);
      // the keys are not kept in the form
      d$('#dm-ki').value = ''; d$('#dm-opc').value = '';
      if (d$('#dm-result')) demoShow(r);
    } catch (e) {
      demoText('#dm-make-error', e.message);
    } finally {
      btn.disabled = false;
    }
  });
  // a template's fields, or an upload
  const setMode = mode => {
    demo.mode = mode;
    for (const b of demo.root.querySelectorAll('#dm-mode button')) b.classList.toggle('on', b.dataset.mode === mode);
    for (const e of demo.root.querySelectorAll('.dm-tpl')) e.classList.toggle('hidden', mode !== 'template');
    for (const e of demo.root.querySelectorAll('.dm-up')) e.classList.toggle('hidden', mode !== 'upload');
    d$('#dm-go').textContent = mode === 'upload' ? 'Upload and make profile' : 'Make profile';
    demoText('#dm-make-error', '');
  };
  for (const b of demo.root.querySelectorAll('#dm-mode button')) b.addEventListener('click', () => setMode(b.dataset.mode));
  d$('#dm-random').addEventListener('click', () => {
    for (const k of ['iccid', 'imsi', 'ki', 'opc']) d$('#dm-' + k).value = '';
    d$('#dm-make').requestSubmit();
  });
  d$('#dm-copy').addEventListener('click', () => {
    navigator.clipboard.writeText(demo.code || '').then(() => demoText('#dm-copy', 'Copied'), () => demoText('#dm-copy', 'Select and copy'));
  });
  d$('#dm-delete').addEventListener('click', async () => {
    const mine = demo.view, code = demo.code;
    if (!code || !(await confirmBox('Delete this profile?', 'The profile and its activation code are deleted now. A profile already on an eUICC stays there.', 'Delete', true))) return;
    try {
      await demoCall('/demo/delete', { code });
      if (demo.view === mine) demoClear();
    } catch (e) {
      if (demo.view === mine) demoText('#dm-status-error', e.message);
    }
  });
  d$('#dm-lookup').addEventListener('submit', async ev => {
    ev.preventDefault();
    demoText('#dm-lookup-error', '');
    const code = d$('#dm-code').value.trim();
    if (!code) return;
    const mine = ++demo.view;
    try {
      const s = await demoCall('/demo/status', { code });
      if (demo.view === mine) demoShow(s);
    } catch (e) {
      if (demo.view === mine) demoText('#dm-lookup-error', e.message);
    }
  });

  try {
    const c = await demoCall('/demo/config');
    if (demo.view !== view) return;
    demoText('#dm-intro', `Make a test eSIM profile and download it to a test eUICC (one that trusts the GSMA test CI) from ${c.smdp_address}. No account needed.`);
    const sel = d$('#dm-template');
    for (const t of c.templates) {
      const o = document.createElement('option');
      o.value = t.name;
      const apps = (t.apps || []).map(a => a.toUpperCase()).join(' + ');
      o.textContent = t.name + (apps ? ` (${apps}${t.suci ? ', 5G SUCI' : ''})` : '');
      sel.appendChild(o);
    }
    demo.maxUpp = c.max_upp_bytes || 0;
    if (c.uploads) {
      d$('#dm-mode-box').classList.remove('hidden');
      demoText('#dm-file-hint', `A SAIP profile package (DER), at most ${Math.floor(demo.maxUpp / 1024)} KiB: an IMSI starting with ${c.allowed_imsi_prefixes.join(' or ')} (test networks), no Java Card applications.`);
    }
    if (!c.templates.length) {
      d$('#dm-mode-box').querySelector('[data-mode="template"]').disabled = true;
      if (c.uploads) {
        setMode('upload');
      } else {
        demoText('#dm-make-error', 'No template is available; the operator has to set one up.');
        d$('#dm-go').disabled = true;
        d$('#dm-random').disabled = true;
      }
    }
    demoText('#dm-imsi-hint', `starts with ${c.allowed_imsi_prefixes.join(' or ')} (test networks); random: ${c.imsi_prefix}…`);
    demoText('#dm-iccid-hint', `19 or 20 digits; random: ${c.iccid_prefix}…`);
    demoText('#dm-foot', `Profiles and their activation codes are deleted ${c.lifetime_hours} hours after they are made. At most ${c.per_address_per_hour} profiles per hour from one address.`);
  } catch (e) {
    demoText('#dm-make-error', e.message === '404 Not Found' ? 'The test eSIM page is not available here.' : e.message);
    d$('#dm-go').disabled = true;
    d$('#dm-random').disabled = true;
  }
}

/// Nothing shown: the values (keys included) leave the page, not only the screen.
function demoClear() {
  demoStop();
  if (!d$('#dm-result')) return;
  d$('#dm-values').replaceChildren();
  d$('#dm-device').replaceChildren();
  d$('#dm-device-box').classList.add('hidden');
  d$('#dm-attempts').replaceChildren();
  d$('#dm-qr').removeAttribute('src');
  for (const id of ['#dm-ac', '#dm-lpac', '#dm-expiry', '#dm-status-error', '#dm-state']) demoText(id, '');
  d$('#dm-state').className = 'pill';
  d$('#dm-keys-once').classList.add('hidden');
  d$('#dm-result').classList.add('hidden');
}

// r: the code (activation_code, matching_id, smdp_address, qr_svg) and what is known of the profile
function demoShow(r) {
  demoClear();
  demo.code = r.activation_code;
  for (const id of ['#dm-make-error', '#dm-lookup-error']) demoText(id, '');
  demoText('#dm-copy', 'Copy');
  d$('#dm-result').classList.remove('hidden');
  if (r.qr_svg) d$('#dm-qr').src = 'data:image/svg+xml;base64,' + btoa(r.qr_svg);
  demoText('#dm-ac', r.activation_code);
  // lpac sends the installation result (and later ones) only when asked
  demoText('#dm-lpac', `lpac profile download -a '${r.activation_code}'\nlpac notification process -a -r`);
  const dl = d$('#dm-values');
  const gen = new Set(r.generated || []);
  if (r.template) demoRow(dl, 'Template', r.template);
  if (r.uploaded) demoRow(dl, 'Profile', 'your upload');
  demoRow(dl, 'ICCID', r.iccid, gen.has('iccid') ? 'random' : '');
  // the IMSI and random keys come only with the answer that made the profile
  // (an upload's IMSI is the visitor's own)
  if (r.imsi) demoRow(dl, 'IMSI', r.imsi, r.uploaded ? '' : gen.has('imsi') ? 'random, shown once' : 'shown once');
  if (r.generated && !r.uploaded) {
    demoRow(dl, 'Ki', r.ki || 'as you gave it', r.ki ? 'random, shown once' : '');
    demoRow(dl, 'OPc', r.opc || 'as you gave it', r.opc ? 'random, shown once' : '');
  }
  const once = [r.imsi && !r.uploaded && 'IMSI', r.ki && 'Ki', r.opc && 'OPc'].filter(Boolean);
  demoText('#dm-keys-once', once.length ? `Write down the ${once.length > 1 ? once.slice(0, -1).join(', ') + ' and ' + once[once.length - 1] : once[0]} now: ${once.length > 1 ? 'they are' : 'it is'} not shown again.` : '');
  d$('#dm-keys-once').classList.toggle('hidden', !once.length);
  if (r.expires_at) demoText('#dm-expiry', `The activation code expires and the profile is deleted at ${new Date(r.expires_at).toLocaleString()}.`);
  if (r.attempts) demoStatus(r);
  d$('#dm-result').scrollIntoView({ behavior: 'smooth' });
  demoPoll();
}

function demoStatus(s) {
  const pill = d$('#dm-state');
  pill.className = `pill ${s.state}`;
  pill.textContent = s.state;
  // the device the profile went to: its EID, address and LPA
  const dev = s.device, dl = d$('#dm-device');
  dl.replaceChildren();
  if (dev) {
    demoRow(dl, 'EID', dev.eid || s.eid);
    demoRow(dl, 'Address', dev.remote_addr);
    demoRow(dl, 'User-Agent', dev.user_agent || '(none sent)');
    demoRow(dl, dev.installed ? 'Installed' : 'Sent', new Date(dev.at).toLocaleString(), dev.installed ? '' : 'no installation result yet');
  }
  d$('#dm-device-box').classList.toggle('hidden', !dev);
  const tb = d$('#dm-attempts');
  tb.replaceChildren();
  if (!s.attempts.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6; td.className = 'empty';
    td.textContent = 'No download yet';
    tr.appendChild(td); tb.appendChild(tr);
  }
  for (const a of s.attempts) {
    const tr = document.createElement('tr');
    const cells = [new Date(a.at).toLocaleTimeString(), a.function, a.result === 'ok' ? 'ok' : `${a.result}${a.message ? ': ' + a.message : ''}`, a.remote_addr || '', a.eid || '', a.user_agent || ''];
    cells.forEach((c, i) => {
      const td = document.createElement('td');
      if (i === 2) td.className = a.result === 'ok' ? 'ok-text' : 'error-text';
      if (i === 4) td.className = 'mono';
      if (i === 5) td.className = 'wrap';
      td.textContent = c;
      tr.appendChild(td);
    });
    tb.appendChild(tr);
  }
}

// follow the profile while it is shown: every 4 s for 10 minutes
function demoPoll() {
  const mine = demo.view, code = demo.code;
  let n = 0;
  const once = async () => {
    try {
      const s = await demoCall('/demo/status', { code });
      if (demo.view === mine) demoStatus(s);
    } catch (e) {
      if (demo.view !== mine) return;
      clearInterval(demo.timer);
      demoText('#dm-status-error', e.message);
    }
  };
  once();
  demo.timer = setInterval(() => {
    if (demo.view !== mine || ++n > 150) { clearInterval(demo.timer); return; }
    if (!document.hidden) once();
  }, 4000);
}

/// The portal's address of the test eSIM page.
const onDemoPath = () => location.pathname.replace(/\/+$/, '') === '/demo';

/// The portal's public pages: the top bar with its options, and the test
/// eSIM page (/demo, also signed in) or a sign-in card below it.
function publicBar(active) {
  const bar = $('#pub-top');
  bar.classList.toggle('hidden', !(isPortal() && (!pme || onDemoPath()) && pcfg.demo));
  $('#pub-brand').textContent = pcfg.product_name || 'RSP portal';
  // signed in: back to the console instead of signing in
  $('#pub-login').classList.toggle('hidden', !!pme);
  $('#pub-register').classList.toggle('hidden', !!pme || pcfg.registration === 'invite');
  $('#pub-console').classList.toggle('hidden', !pme);
  $$('#pub-top .pub-nav a').forEach(a => a.classList.toggle('active', a.dataset.page === active));
  $('#auth').classList.toggle('with-top', !bar.classList.contains('hidden'));
}

/// Leave the signed-out page: emptied, not only hidden (it may show keys).
function hidePublic() {
  $('#public').classList.add('hidden');
  if (demo.root === $('#public-content')) { demoStop(); demo.root = null; }
  $('#public-content').replaceChildren();
}

function showPublicDemo() {
  $('#app').classList.add('hidden');
  $('#login').classList.add('hidden');
  $('#auth').classList.add('hidden');
  $('#public').classList.remove('hidden');
  document.title = `Test eSIM · ${pcfg.product_name || 'RSP portal'}`;
  publicBar('demo');
  demoPage($('#public-content'));
}
