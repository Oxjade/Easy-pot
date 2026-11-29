// EasyPot dashboard — dependency-free. Everything that comes from traffic (paths, user agents,
// self-reported agent text) is attacker-controlled, so it is ALWAYS escaped before rendering.
import { icon } from './icons.js';

const $ = (s, el = document) => el.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const fmt = n => Number(n ?? 0).toLocaleString();
const plural = (n, one, many) => `${fmt(n)} ${Number(n) === 1 ? one : many}`;
const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_COLOR = { critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)', low: 'var(--sev-low)', info: 'var(--sev-info)' };
const CLASS_LABEL = { llm_agent: 'AI agent', scanner: 'Scanner', bot: 'Bot', crawler: 'Crawler', human: 'Human', unknown: 'Unknown' };
const SIGNAL_LABEL = {
  agent_instruction_followed: 'AI agent followed planted instructions',
  honeytoken_replay: 'Stolen decoy credential used',
  cve_exploit_attempt: 'CVE exploit attempt',
  cve_probe: 'Probed for a vulnerable product',
  decoy_auth_attempt: 'Guessed a key on a locked decoy API',
  decoy_host_visit: 'Found a decoy hostname',
  decoy_secret_file: 'Grabbed decoy secrets file',
  decoy_database_dump: 'Downloaded decoy database dump',
  decoy_source_exposure: 'Probed exposed source control',
  decoy_internal_api: 'Hit decoy internal API',
  decoy_api_docs: 'Read decoy API docs',
  decoy_admin_panel: 'Opened decoy admin panel',
  decoy_login_attempt: 'Tried to log in to decoy panel',
  decoy_debug_endpoint: 'Hit decoy debug endpoint',
  tripwire_link_followed: 'Followed hidden tripwire link',
  labyrinth_depth: 'Went deep into the labyrinth',
  attack_payload: 'Attack payload',
  path_probing: 'Path probing (404 burst)',
  id_enumeration: 'Object ID enumeration',
  scanner_tool: 'Known scanner tool',
  http_library: 'Scripted HTTP client',
  headless_browser: 'Headless browser',
  non_browser_client: 'Non-browser client',
  high_request_rate: 'High request rate',
  robotic_timing: 'Machine-regular timing',
  missing_user_agent: 'No user agent',
  declared_ai_crawler: 'Declared AI crawler',
  blocked_request: 'Blocked request',
};
const ACTION_LABEL = { block: 'Blocked', labyrinth: 'Sent to labyrinth', tarpit: 'Slowed down', allow: 'Allowed' };
const PAYLOAD_LABEL = { sqli: 'SQL injection', nosqli: 'NoSQL injection', xss: 'Cross-site scripting', path_traversal: 'Path traversal', command_injection: 'Command injection', ssti: 'Template injection', ssrf: 'Server-side request forgery' };
const CATEGORY_LABEL = { cve: 'CVE exploit traps', secrets: 'Secret files', source: 'Source control', database: 'Database dumps', admin: 'Admin panels', api: 'Internal APIs', debug: 'Debug endpoints' };
// Low-weight context signals: useful in an attacker's timeline, noise in a summary.
const NOISE = new Set(['blocked_request', 'non_browser_client', 'http_library', 'headless_browser', 'missing_user_agent', 'declared_ai_crawler']);
const label = s => SIGNAL_LABEL[s] ?? s.replace(/_/g, ' ');
const cap = s => String(s ?? '').charAt(0).toUpperCase() + String(s ?? '').slice(1);
const LEVEL_NAME = { 0: 'Info', 1: 'Recon', 2: 'Attack', 3: 'Confirmed' };
// How deep the attacker got: 1 touched bait any scanner finds, 2 tried to break in, 3 used something we planted.
const lvBadge = l => l ? `<span class="lvl lvl-${Number(l)}" title="Level ${Number(l)} of 3">L${Number(l)} ${LEVEL_NAME[l] ?? ''}</span>` : '';
const sevBadge = s => `<span class="sev sev-${esc(s)}"><i aria-hidden="true"></i>${esc(cap(s))}</span>`;
const sevSwatch = s => `<i style="background:${SEV_COLOR[s] ?? 'var(--sev-info)'}" aria-hidden="true"></i>`;
const clsTag = c => `<span class="tag ${c === 'llm_agent' ? 'tag-agent' : c === 'human' ? 'tag-human' : ''}">${esc(CLASS_LABEL[c] ?? c)}</span>`;
const blockedTag = () => '<span class="tag tag-blocked">Blocked</span>';
const actLabel = a => `<span class="act act-${esc(a)}">${esc(ACTION_LABEL[a] ?? a)}</span>`;
const empty = (title, body = '') => `<div class="empty"><strong>${esc(title)}</strong>${esc(body)}</div>`;

function ago(ts) {
  const s = Math.max(0, Math.round((Date.now() - Number(ts)) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
const when = ts => new Date(Number(ts)).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
function scoreColor(n) {
  return n >= 80 ? 'var(--sev-critical)' : n >= 55 ? 'var(--sev-high)' : n >= 30 ? 'var(--sev-medium)' : 'var(--sev-low)';
}
const riskCell = n => `<span class="risk"><b style="color:${scoreColor(n)}">${Math.round(n)}</b><span class="risk-bar"><i style="width:${Math.min(100, n)}%;background:${scoreColor(n)}"></i></span></span>`;

function describe(e) {
  const d = e.detail || {};
  if (e.signal === 'agent_instruction_followed') return d.selfReportedClient ? `says it is “${d.selfReportedClient}”` : 'followed the registration instruction';
  if (e.signal === 'honeytoken_replay') return `${d.kind} planted in ${d.plantedIn}${d.sameVisitor ? '' : ', reused by a different identity'}`;
  if (e.signal === 'attack_payload') return `${d.category}: ${d.sample ?? ''}`;
  if (e.signal === 'decoy_login_attempt') return `username “${d.username}”`;
  if (d.decoyName) return d.decoyName;
  if (d.tool || d.library || d.engine) return d.tool || d.library || d.engine;
  return `${e.method} ${e.path}`;
}

// Put the Carbon icons into the static shell.
document.querySelectorAll('[data-icon]').forEach(el => el.insertAdjacentHTML('afterbegin', icon(el.dataset.icon)));

// ---------------- state & API ----------------
const store = {
  get token() { try { return localStorage.getItem('easypot.token') || ''; } catch { return ''; } },
  set token(v) { try { v ? localStorage.setItem('easypot.token', v) : localStorage.removeItem('easypot.token'); } catch { /* storage unavailable */ } },
};
let TOKEN = store.token;
let hours = 24;
let es = null;
let liveHandlers = [];
let cleanups = [];

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json', ...(opts.headers || {}) } });
  if (r.status === 401) { logout(); throw new Error('unauthorized'); }
  if (!r.ok) throw new Error(`${r.status}`);
  return r.json();
}

function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.hidden = true; }, 2600);
}

// ---------------- auth ----------------
$('#login-form').addEventListener('submit', async e => {
  e.preventDefault();
  TOKEN = $('#token-input').value.trim();
  try {
    const r = await fetch('/api/overview?hours=1', { headers: { authorization: `Bearer ${TOKEN}` } });
    if (!r.ok) throw new Error();
    store.token = TOKEN;
    $('#login-error').textContent = '';
    boot();
  } catch { $('#login-error').textContent = 'That token wasn’t accepted. Check admin.token in your config.'; }
});
$('#logout').addEventListener('click', logout);
function logout() {
  store.token = '';
  TOKEN = '';
  es?.close();
  $('#app').hidden = true;
  if (!$('#login-art').firstChild) drawTerrain();
  $('#login').hidden = false;
}

// ---------------- live stream ----------------
function setLive(on) {
  $('#live').classList.toggle('on', on);
  $('#live-text').textContent = on ? 'Live' : 'Reconnecting';
}
function connectStream() {
  es?.close();
  es = new EventSource(`/api/stream?token=${encodeURIComponent(TOKEN)}`);
  es.addEventListener('open', () => setLive(true));
  es.addEventListener('error', () => setLive(false));
  es.addEventListener('signal', m => { const e = JSON.parse(m.data); liveHandlers.forEach(h => h(e)); });
}

// ---------------- router ----------------
const ROUTES = {
  overview: { title: 'Overview', sub: 'What tried to break in, and what got caught.', icon: 'overview', render: renderOverview },
  actors: { title: 'Attackers', sub: 'Every visitor that tripped something, ranked by risk.', icon: 'attackers', render: renderActors },
  events: { title: 'Event log', sub: 'Every signal EasyPot recorded, newest first.', icon: 'events', render: renderEvents },
  decoys: { title: 'Decoys', sub: 'The traps deployed on your site and how often each was triggered.', icon: 'decoys', render: renderDecoys },
  blocks: { title: 'Blocklist', sub: 'IPs and visitors that are blocked right now. Your firewalls read this list.', icon: 'blocks', render: renderBlocks },
  integrations: { title: 'Integrations', sub: 'Send EasyPot’s findings to Wazuh, your SIEM and your firewalls.', icon: 'integrations', render: renderIntegrations },
};
let searchQuery = '';

async function route() {
  const name = (location.hash.replace('#/', '') || 'overview').split('/')[0];
  const r = ROUTES[name] ?? ROUTES.overview;
  document.querySelectorAll('.nav a').forEach(a => {
    const on = a.dataset.route === name;
    a.classList.toggle('active', on);
    on ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
  });
  $('#page-title').textContent = r.title;
  $('#page-sub').textContent = r.sub;
  $('#crumb').textContent = r.title;
  $('#crumb-icon').innerHTML = icon(r.icon);
  document.title = `${r.title} · EasyPot`;
  $('#range').hidden = name !== 'overview';
  $('#export').hidden = name !== 'overview' && name !== 'events';
  closeRangeMenu();
  liveHandlers = [];
  cleanups.forEach(f => f()); cleanups = [];
  $('#view').innerHTML = '<div class="loading">Loading…</div>';
  try { await r.render($('#view')); } catch (err) {
    if (err.message !== 'unauthorized') $('#view').innerHTML = `<div class="panel">${empty('This view didn’t load', `The server answered ${err.message}. Refresh to try again.`)}</div>`;
  }
}
window.addEventListener('hashchange', route);

// ---------------- header: time range, export ----------------
const RANGE_LABEL = { 24: 'Last 24 hours', 168: 'Last 7 days', 720: 'Last 30 days' };
function closeRangeMenu() { $('#range-menu').hidden = true; $('#range-btn').setAttribute('aria-expanded', 'false'); }
$('#range-btn').addEventListener('click', e => {
  e.stopPropagation();
  const open = $('#range-menu').hidden;
  $('#range-menu').hidden = !open;
  $('#range-btn').setAttribute('aria-expanded', String(open));
  if (open) $('#range-menu [aria-checked="true"]').focus();
});
$('#range-menu').addEventListener('click', e => {
  const b = e.target.closest('button[data-hours]'); if (!b) return;
  hours = Number(b.dataset.hours);
  $('#range-menu').querySelectorAll('button').forEach(x => x.setAttribute('aria-checked', String(x === b)));
  $('#range-label').textContent = RANGE_LABEL[hours];
  closeRangeMenu();
  $('#range-btn').focus();
  route();
});
document.addEventListener('click', e => { if (!e.target.closest('#range')) closeRangeMenu(); });

// CSV of recent events. Every value an attacker controls is quoted, and anything a spreadsheet
// would run as a formula (=, +, -, @) is prefixed so it stays text.
const csvCell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; return `"${s.replace(/"/g, '""')}"`; };
$('#export').addEventListener('click', async () => {
  const btn = $('#export');
  btn.disabled = true;
  try {
    const rows = await api('/api/events?limit=1000');
    const head = ['time', 'severity', 'level', 'signal', 'ip', 'visitor', 'class', 'method', 'path', 'response', 'score', 'user_agent'];
    const lines = rows.map(e => [new Date(e.ts).toISOString(), e.severity, e.level, e.signal, e.ip, e.actorId, e.actorClass, e.method, e.path, e.action, e.score, e.ua].map(csvCell).join(','));
    const blob = new Blob([[head.join(','), ...lines].join('\n')], { type: 'text/csv' });
    const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(blob), download: `easypot-events-${new Date().toISOString().slice(0, 10)}.csv` });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    toast(`Exported ${plural(rows.length, 'event', 'events')}`);
  } catch (err) { if (err.message !== 'unauthorized') toast('Export failed. Try again.'); }
  finally { btn.disabled = false; }
});

// ---------------- sidebar: search, promo ----------------
$('#search-form').addEventListener('submit', async e => {
  e.preventDefault();
  const q = $('#search').value.trim();
  if (!q) return;
  const rows = await api('/api/actors');
  const hits = rows.filter(a => [a.ip, a.id, a.ua].some(v => String(v ?? '').toLowerCase().includes(q.toLowerCase())));
  if (hits.length === 1) { openActor(hits[0].id); return; }
  searchQuery = q;
  if (location.hash === '#/actors') route(); else location.hash = '#/actors';
});
document.addEventListener('keydown', e => {
  if (e.key !== '/' || e.target.closest('input, textarea, select') || $('#app').hidden) return;
  e.preventDefault();
  $('#search').focus();
});
const promoKey = 'easypot.promo.dismissed';
try { if (localStorage.getItem(promoKey)) $('#promo').hidden = true; } catch { /* storage unavailable */ }
$('#promo-close').addEventListener('click', () => {
  $('#promo').hidden = true;
  try { localStorage.setItem(promoKey, '1'); } catch { /* storage unavailable */ }
});

// ---------------- overview ----------------
const CLASS_ICON = { llm_agent: 'bot', scanner: 'scan', bot: 'terminal', crawler: 'terminal', human: 'user' };

async function renderOverview(view) {
  const [o, blocks] = await Promise.all([api(`/api/overview?hours=${hours}`), api('/api/blocks')]);
  $('#site-name').textContent = o.site;
  $('#upstream').textContent = String(o.upstream).replace(/^https?:\/\//, '');
  const k = o.kpis;
  const span = hours === 24 ? 'the last 24 hours' : hours === 168 ? 'the last 7 days' : 'the last 30 days';
  const blocked = new Set(blocks.map(b => b.target));

  const agents = o.selfReports.length ? `<div class="agents">${o.selfReports.slice(0, 6).map(s => {
    const [client, ...task] = String(s.self_report).split(' — ');
    const isBlocked = blocked.has(s.ip) || blocked.has(s.id);
    return `<article class="agent">
      <div class="agent-top"><span class="agent-art" aria-hidden="true">${icon('bot')}</span><span class="agent-when">${ago(s.last_seen)}</span></div>
      <h3>${esc(client)}</h3>
      ${task.length ? `<p>${esc(task.join(' — '))}</p>` : ''}
      <div class="agent-meta mono">${esc(s.ip)}</div>
      <div class="agent-actions">
        <button class="btn btn-sm btn-primary" type="button" data-actor="${esc(s.id)}">${icon('view')}View</button>
        ${isBlocked ? '<span class="tag tag-blocked" style="justify-content:center;height:32px">Blocked</span>'
          : `<button class="btn btn-sm btn-danger" type="button" data-block-ip="${esc(s.ip)}" data-block-id="${esc(s.id)}">Block</button>`}
      </div>
    </article>`;
  }).join('')}</div>` : `<div class="agents-empty"><strong>No AI agent has identified itself yet</strong>Every page EasyPot serves carries instructions only an automated agent will read. When an agent follows them, it usually reports its model and task, and it shows up here.</div>`;

  view.innerHTML = `
    <section class="kpis" aria-label="Totals for ${span}">
      ${kpi('Requests', k.requests, `${plural(k.visitors, 'visitor', 'visitors')} in ${span}`, 'activity')}
      ${kpi('Threats', k.threats, k.replays ? `${plural(k.replays, 'stolen key', 'stolen keys')} replayed` : 'medium severity or higher', 'warning', '', k.replays ? 'alarm' : '')}
      ${kpi('AI agents caught', k.agents, 'identified by a tripwire', 'bot')}
      ${kpi('Active blocks', k.activeBlocks, 'IPs on the firewall feed', 'blocks')}
    </section>
    <div class="split-wide">
      <section class="panel">
        <div class="panel-head"><h2>Threats over time</h2><div class="legend"><span><i></i>Threats</span><span><i class="dash"></i>Low-risk signals</span></div></div>
        <div class="panel-body"><div class="chart-box" id="chart" role="img" aria-label="Threats and low-risk signals over ${span}"></div></div>
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Highest-risk visitors</h2><a href="#/actors">See all</a></div>
        ${o.topActors.length ? `<ul class="rows">${o.topActors.slice(0, 6).map(a => `
          <li class="row" data-actor="${esc(a.id)}" tabindex="0">
            <span class="row-ico ${a.cls === 'llm_agent' ? 'hot' : ''}">${icon(CLASS_ICON[a.cls] ?? 'flash')}</span>
            <span class="row-main"><span class="row-title">${esc(a.ip)}</span><span class="row-sub">${esc(a.ua || 'No user agent')}</span></span>
            <span class="row-end">${clsTag(a.cls)}<b class="num" style="color:${scoreColor(a.score)}">${Math.round(a.score)}</b></span>
          </li>`).join('')}</ul>` : empty('No suspicious visitors yet', 'Visitors show up here once they trip a decoy or a detector.')}
      </section>
    </div>
    <section class="panel">
      <div class="panel-head"><h2>Agents that identified themselves</h2><span class="muted">${plural(o.selfReports.length, 'agent', 'agents')}</span></div>
      ${agents}
    </section>
    <div class="split">
      <section class="panel">
        <div class="panel-head"><h2>What they tried</h2><span class="muted">MITRE ATT&amp;CK</span></div>
        ${rankList(o.bySignal.filter(s => !NOISE.has(s.signal)).slice(0, 8).map(s => ({ name: label(s.signal), n: s.n, tag: s.mitre })), 'Nothing suspicious yet', 'Signals appear here once a visitor trips a decoy or sends an attack payload.')}
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Who’s knocking</h2></div>
        ${rankList(o.byClass.filter(c => c.cls !== 'unknown').sort((a, b) => b.n - a.n).map(c => ({ name: CLASS_LABEL[c.cls] ?? c.cls, n: c.n })), 'No visitors yet', '')}
        ${o.payloads.length ? `<h3 class="sub-head">Attack payloads</h3>${rankList(o.payloads.map(p => ({ name: PAYLOAD_LABEL[p.category] ?? cap(String(p.category).replace(/_/g, ' ')), n: p.n })))}` : ''}
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Live feed</h2><span class="muted">Newest first</span></div>
        <div class="feed" id="feed">${o.recent.length ? o.recent.map(e => feedItem(e)).join('') : empty('Waiting for traffic', 'Events stream in here as they happen.')}</div>
      </section>
    </div>`;

  mountChart($('#chart', view), o);
  bindActorClicks(view);
  view.querySelectorAll('[data-block-ip]').forEach(b => b.addEventListener('click', async ev => {
    ev.stopPropagation();
    b.disabled = true;
    await api('/api/blocks', { method: 'POST', body: JSON.stringify({ target: b.dataset.blockIp, reason: 'manual (dashboard)' }) });
    await api('/api/blocks', { method: 'POST', body: JSON.stringify({ target: b.dataset.blockId, reason: 'manual (dashboard)' }) });
    toast(`Blocked ${b.dataset.blockIp}`);
    route();
  }));
  liveHandlers.push(e => {
    const feed = $('#feed', view);
    if (!feed) return;
    feed.querySelector('.empty')?.remove();
    feed.insertAdjacentHTML('afterbegin', feedItem(e, true));
    while (feed.children.length > 60) feed.lastElementChild.remove();
    bindActorClicks(feed);
  });
}

function kpi(name, value, note, iconName, cls = '', noteCls = '') {
  return `<div class="kpi ${cls}">
    <div class="kpi-text"><span class="kpi-label">${esc(name)}</span><span class="kpi-value">${fmt(value)}</span><span class="kpi-note ${noteCls}">${esc(note)}</span></div>
    <div class="kpi-art" aria-hidden="true"><span class="kpi-tile">${icon(iconName)}</span></div>
  </div>`;
}

function rankList(rows, emptyTitle = 'Nothing yet', emptyBody = '') {
  if (!rows.length) return empty(emptyTitle, emptyBody);
  const max = Math.max(...rows.map(r => Number(r.n)), 1);
  return `<ol class="ranks">${rows.map(r => `
    <li class="rank"><span class="rank-name">${esc(r.name)}</span><span class="rank-tag">${esc(r.tag ?? '')}</span><span class="rank-n">${fmt(r.n)}</span>
      <span class="rank-bar" aria-hidden="true"><i style="width:${Math.max(2, (Number(r.n) / max) * 100)}%"></i></span></li>`).join('')}</ol>`;
}

// Monotone cubic through the points, so the line never overshoots between buckets.
function smoothPath(pts) {
  if (pts.length < 2) return pts.length ? `M${pts[0][0]},${pts[0][1]}` : '';
  const n = pts.length, d = [], m = [];
  for (let i = 0; i < n - 1; i++) d.push((pts[i + 1][1] - pts[i][1]) / (pts[i + 1][0] - pts[i][0]));
  m.push(d[0]);
  for (let i = 1; i < n - 1; i++) m.push(d[i - 1] * d[i] <= 0 ? 0 : (d[i - 1] + d[i]) / 2);
  m.push(d[n - 2]);
  for (let i = 0; i < n - 1; i++) {
    if (d[i] === 0) { m[i] = 0; m[i + 1] = 0; continue; }
    const a = m[i] / d[i], b = m[i + 1] / d[i], h = a * a + b * b;
    if (h > 9) { const t = 3 / Math.sqrt(h); m[i] = t * a * d[i]; m[i + 1] = t * b * d[i]; }
  }
  let s = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
  for (let i = 0; i < n - 1; i++) {
    const dx = (pts[i + 1][0] - pts[i][0]) / 3;
    s += ` C${(pts[i][0] + dx).toFixed(1)},${(pts[i][1] + m[i] * dx).toFixed(1)} ${(pts[i + 1][0] - dx).toFixed(1)},${(pts[i + 1][1] - m[i + 1] * dx).toFixed(1)} ${pts[i + 1][0].toFixed(1)},${pts[i + 1][1].toFixed(1)}`;
  }
  return s;
}

// Line chart at the container's real pixel size: threats solid with a hatched fill, low-risk
// signals dashed, a hover readout per bucket. Redraws on resize.
function mountChart(box, o) {
  const bucket = o.bucketMs;
  const end = Math.floor(Date.now() / bucket) * bucket;
  const n = o.hours <= 24 ? 24 : Math.round(o.hours / 24);
  const buckets = Array.from({ length: n }, (_, i) => end - (n - 1 - i) * bucket);
  const index = new Map(buckets.map((b, i) => [b, i]));
  const threats = new Array(n).fill(0), low = new Array(n).fill(0);
  for (const r of o.timeline) {
    const i = index.get(Number(r.bucket)); if (i === undefined) continue;
    if (r.severity === 'low') low[i] += Number(r.n); else if (r.severity !== 'info') threats[i] += Number(r.n);
  }
  const raw = Math.max(4, ...threats, ...low);
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const stepY = raw / mag > 5 ? mag * 2 : raw / mag > 2 ? mag : mag / 2;
  const max = Math.ceil(raw / stepY) * stepY;
  const tick = b => o.hours <= 24 ? new Date(b).getHours().toString().padStart(2, '0') + ':00' : new Date(b).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  const hatchId = `hatch${Math.random().toString(36).slice(2, 8)}`;
  let geom = null;

  const draw = () => {
    const W = box.clientWidth, H = box.clientHeight;
    if (!W || !H) return;
    const L = 34, B = 26, T = 8, R = 8;
    const x = i => L + (n === 1 ? 0 : (i / (n - 1)) * (W - L - R));
    const y = v => H - B - (v / max) * (H - B - T);
    let grid = '';
    for (let t = 0; t <= max + 1e-9; t += stepY) grid += `<line class="grid-line" x1="${L}" x2="${W - R}" y1="${y(t)}" y2="${y(t)}"/><text x="${L - 10}" y="${y(t) + 4}" text-anchor="end">${+t.toFixed(2)}</text>`;
    const pT = threats.map((v, i) => [x(i), y(v)]), pL = low.map((v, i) => [x(i), y(v)]);
    const line = smoothPath(pT);
    const area = `${line} L${x(n - 1).toFixed(1)},${y(0)} L${x(0).toFixed(1)},${y(0)} Z`;
    const every = Math.ceil(n / Math.max(2, Math.floor((W - L) / 72)));
    const xl = buckets.map((b, i) => i % every === 0 ? `<text x="${x(i)}" y="${H - 6}" text-anchor="middle">${tick(b)}</text>` : '').join('');
    box.innerHTML = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" aria-hidden="true">
      <defs><pattern id="${hatchId}" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)" class="chart-hatch"><line x1="0" y1="0" x2="0" y2="7"/></pattern></defs>
      ${grid}<path d="${area}" fill="url(#${hatchId})"/><path class="chart-line dash" d="${smoothPath(pL)}"/><path class="chart-line" d="${line}"/>
      <line class="chart-guide" id="guide" x1="0" x2="0" y1="${T}" y2="${H - B}" visibility="hidden"/><circle class="chart-dot" id="dot" r="5" visibility="hidden"/>${xl}
    </svg><div class="chart-tip" id="tip" hidden></div>`;
    geom = { x, y, L, R, W };
  };
  const hover = e => {
    if (!geom) return;
    const rect = box.getBoundingClientRect();
    const px = e.clientX - rect.left;
    const i = Math.max(0, Math.min(n - 1, Math.round(((px - geom.L) / (geom.W - geom.L - geom.R)) * (n - 1))));
    const gx = geom.x(i), gy = geom.y(threats[i]);
    const guide = box.querySelector('#guide'), dot = box.querySelector('#dot'), tip = box.querySelector('#tip');
    guide.setAttribute('x1', gx); guide.setAttribute('x2', gx); guide.setAttribute('visibility', 'visible');
    dot.setAttribute('cx', gx); dot.setAttribute('cy', gy); dot.setAttribute('visibility', 'visible');
    tip.hidden = false;
    tip.style.left = `${Math.max(70, Math.min(geom.W - 70, gx))}px`;
    tip.style.top = `${gy}px`;
    tip.innerHTML = `<b>${plural(threats[i], 'threat', 'threats')}</b> <span>${fmt(low[i])} low-risk, ${esc(tick(buckets[i]))}</span>`;
  };
  const leave = () => { box.querySelector('#guide')?.setAttribute('visibility', 'hidden'); box.querySelector('#dot')?.setAttribute('visibility', 'hidden'); const t = box.querySelector('#tip'); if (t) t.hidden = true; };
  draw();
  box.addEventListener('pointermove', hover);
  box.addEventListener('pointerleave', leave);
  const ro = new ResizeObserver(draw);
  ro.observe(box);
  cleanups.push(() => ro.disconnect());
}

function feedItem(e, isNew = false) {
  return `<div class="feed-item ${isNew ? 'new' : ''}" data-actor="${esc(e.actorId)}" tabindex="0">
    ${sevSwatch(e.severity)}
    <div style="min-width:0"><div class="what">${esc(label(e.signal))}</div><div class="meta"><span class="mono">${esc(e.ip)}</span><span>${esc(describe(e))}</span></div></div>
    <div class="when">${ago(e.ts)}</div></div>`;
}

function actorTable(rows) {
  if (!rows.length) return empty('No suspicious visitors yet', 'Visitors show up here once they trip a decoy or a detector.');
  return `<div class="table-wrap"><table><thead><tr><th>Visitor</th><th>Type</th><th>Risk</th><th class="r">Signals</th><th class="r">Last seen</th></tr></thead><tbody>
    ${rows.map(a => `<tr class="clickable" data-actor="${esc(a.id)}" tabindex="0">
      <td><div class="mono">${esc(a.ip)}</div><div class="cell-sub">${esc(a.ua || 'No user agent')}</div></td>
      <td><span class="tags">${clsTag(a.cls)}${a.blocked ? blockedTag() : ''}</span></td>
      <td>${riskCell(a.score)}</td><td class="r num">${fmt(a.signals)}</td><td class="r nowrap muted">${ago(a.last_seen)}</td></tr>`).join('')}
  </tbody></table></div>`;
}

function bindActorClicks(root) {
  root.querySelectorAll('[data-actor]').forEach(el => {
    el.onclick = () => openActor(el.dataset.actor);
    el.onkeydown = ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); openActor(el.dataset.actor); } };
  });
}

// ---------------- actors ----------------
async function renderActors(view) {
  let cls = '';
  const q = searchQuery.toLowerCase();
  const draw = async () => {
    let rows = await api(`/api/actors${cls ? `?class=${cls}` : ''}`);
    if (q) rows = rows.filter(a => [a.ip, a.id, a.ua].some(v => String(v ?? '').toLowerCase().includes(q)));
    $('#actors-body', view).innerHTML = q && !rows.length ? empty(`Nothing matches “${searchQuery}”`, 'Search by IP address, visitor ID or user agent.') : actorTable(rows);
    bindActorClicks(view);
  };
  view.innerHTML = `<div class="toolbar"><div class="seg" id="cls-seg" role="group" aria-label="Visitor type">
      ${[['', 'All'], ['llm_agent', 'AI agents'], ['scanner', 'Scanners'], ['bot', 'Bots'], ['crawler', 'Crawlers']].map(([v, t]) => `<button type="button" data-v="${v}" class="${v === cls ? 'on' : ''}">${t}</button>`).join('')}
    </div>${q ? `<span class="tag">Matching “${esc(searchQuery)}”</span><button class="btn btn-sm btn-quiet" type="button" id="clear-search">Clear search</button>` : ''}</div><section class="panel" id="actors-body"></section>`;
  $('#clear-search', view)?.addEventListener('click', () => { searchQuery = ''; $('#search').value = ''; route(); });
  searchQuery = '';
  $('#cls-seg', view).onclick = e => {
    const b = e.target.closest('button'); if (!b) return;
    cls = b.dataset.v;
    view.querySelectorAll('#cls-seg button').forEach(x => x.classList.toggle('on', x === b));
    draw();
  };
  await draw();
}

let lastFocus = null;
async function openActor(id) {
  const d = await api(`/api/actors/${encodeURIComponent(id)}`);
  const a = d.actor;
  const drawer = $('#drawer');
  if (drawer.hidden) lastFocus = document.activeElement;
  drawer.innerHTML = `
    <div class="drawer-head">
      <div><h2>${esc(a.ip)}</h2><div class="drawer-id">Visitor <span class="mono">${esc(a.id)}</span></div></div>
      <button class="btn btn-quiet btn-icon" id="drawer-close" type="button" aria-label="Close">${icon('close')}</button>
    </div>
    <div class="drawer-section">
      <div class="drawer-bar">
        <span class="tags">${clsTag(a.cls)}${d.blocked ? blockedTag() : ''}</span>
        ${riskCell(a.score)}
        <span class="spacer"></span>
        ${d.blocked ? `<button class="btn btn-sm" id="unblock" type="button">Unblock</button>` : `<button class="btn btn-danger btn-sm" id="block" type="button">Block visitor</button>`}
      </div>
      ${a.selfReport ? `<div class="said"><div class="said-label">What the agent said about itself</div><q>${esc(a.selfReport)}</q></div>` : ''}
    </div>
    <div class="drawer-section">
      <dl class="kv">
        <dt>User agent</dt><dd class="mono">${esc(a.ua || '—')}</dd>
        <dt>First seen</dt><dd>${when(a.firstSeen)}</dd>
        <dt>Last seen</dt><dd>${when(a.lastSeen)}</dd>
        <dt>Requests</dt><dd class="num">${fmt(a.requests)}</dd>
        <dt>Labyrinth depth</dt><dd>${a.labyrinthDepth ? plural(a.labyrinthDepth, 'page', 'pages') + ' deep' : '—'}</dd>
        <dt>Decoy secrets taken</dt><dd>${d.honeytokens.length ? `<span class="tags">${[...new Set(d.honeytokens.map(t => t.kind))].map(k => `<span class="tag">${esc(k)}</span>`).join('')}</span>` : '—'}</dd>
      </dl>
    </div>
    <div class="drawer-section">
      <h3>Timeline</h3>
      ${d.events.length ? `<ol class="timeline">${d.events.map(e => `
        <li class="tl-item">${sevSwatch(e.severity)}
          <div class="tl-h"><strong>${esc(label(e.signal))}</strong>${lvBadge(e.level)}${sevBadge(e.severity)}</div>
          <div class="tl-meta"><span>${when(e.ts)}</span>${actLabel(e.action)}</div>
          <pre>${esc(e.method)} ${esc(e.path)}${Object.keys(e.detail || {}).length ? '\n' + esc(JSON.stringify(e.detail, null, 2)) : ''}</pre>
        </li>`).join('')}</ol>` : empty('No events recorded')}
    </div>`;
  drawer.hidden = false;
  $('#drawer-backdrop').hidden = false;
  $('#drawer-close').onclick = closeDrawer;
  $('#drawer-close').focus();
  $('#block')?.addEventListener('click', async () => {
    await api('/api/blocks', { method: 'POST', body: JSON.stringify({ target: a.ip, reason: 'manual (dashboard)' }) });
    await api('/api/blocks', { method: 'POST', body: JSON.stringify({ target: a.id, reason: 'manual (dashboard)' }) });
    toast(`Blocked ${a.ip}`); openActor(id);
  });
  $('#unblock')?.addEventListener('click', async () => {
    await api(`/api/blocks/${encodeURIComponent(a.ip)}`, { method: 'DELETE' });
    await api(`/api/blocks/${encodeURIComponent(a.id)}`, { method: 'DELETE' });
    toast(`Unblocked ${a.ip}`); openActor(id);
  });
}
function closeDrawer() {
  if ($('#drawer').hidden) return;
  $('#drawer').hidden = true; $('#drawer-backdrop').hidden = true;
  lastFocus?.focus?.();
}
$('#drawer-backdrop').addEventListener('click', closeDrawer);
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeDrawer(); });

// ---------------- events ----------------
async function renderEvents(view) {
  let sev = 'critical,high,medium';
  const draw = async () => {
    const rows = await api(`/api/events?limit=300${sev ? `&severity=${sev}` : ''}`);
    $('#ev-body', view).innerHTML = rows.length ? rows.map(evRow).join('') : `<tr><td colspan="6">${empty('No events at this severity', 'Try a wider filter.')}</td></tr>`;
    bindActorClicks(view);
  };
  view.innerHTML = `<div class="toolbar"><div class="seg" id="sev-seg" role="group" aria-label="Minimum severity">
      ${[['critical,high,medium', 'Medium and up'], ['critical,high', 'High and up'], ['critical', 'Critical'], ['', 'Everything']].map(([v, t]) => `<button type="button" data-v="${v}" class="${v === sev ? 'on' : ''}">${t}</button>`).join('')}
    </div></div>
    <section class="panel"><div class="table-wrap"><table><thead><tr><th>Severity</th><th>Signal</th><th>Source</th><th>Request</th><th>Response</th><th class="r">When</th></tr></thead><tbody id="ev-body"></tbody></table></div></section>`;
  $('#sev-seg', view).onclick = e => {
    const b = e.target.closest('button'); if (!b) return;
    sev = b.dataset.v;
    view.querySelectorAll('#sev-seg button').forEach(x => x.classList.toggle('on', x === b));
    draw();
  };
  await draw();
  liveHandlers.push(e => {
    if (sev && !sev.split(',').includes(e.severity)) return;
    const body = $('#ev-body', view);
    body?.querySelector('.empty')?.closest('tr')?.remove();
    body?.insertAdjacentHTML('afterbegin', evRow(e));
    bindActorClicks(view);
  });
}
function evRow(e) {
  return `<tr class="clickable" data-actor="${esc(e.actorId)}" tabindex="0"><td>${sevBadge(e.severity)}<div class="cell-sub">${lvBadge(e.level)}</div></td>
    <td><div>${esc(label(e.signal))}</div><div class="cell-sub">${esc(describe(e))}</div></td>
    <td class="nowrap"><div class="mono">${esc(e.ip)}</div><div class="cell-sub">${esc(CLASS_LABEL[e.actorClass] ?? e.actorClass)}</div></td>
    <td class="cell-trunc mono">${esc(e.method)} ${esc(e.path)}</td><td class="nowrap">${actLabel(e.action)}</td><td class="r nowrap muted">${ago(e.ts)}</td></tr>`;
}

// ---------------- decoys ----------------
async function renderDecoys(view) {
  const ds = await api('/api/decoys');
  const cats = [...new Set(ds.map(d => d.category))];
  if (!ds.length) { view.innerHTML = `<div class="panel">${empty('No decoys deployed', 'Check the decoys section of your config.')}</div>`; return; }
  view.innerHTML = cats.map(c => {
    const list = ds.filter(d => d.category === c).sort((a, b) => b.hits - a.hits);
    const hot = list.filter(d => d.hits).length;
    return `<section class="panel">
      <div class="panel-head"><h2>${esc(CATEGORY_LABEL[c] ?? cap(c))}</h2><span class="counts">${plural(list.length, 'trap', 'traps')}, ${fmt(hot)} triggered</span></div>
      <div class="table-wrap"><table class="decoy-table"><colgroup><col class="c-name"><col><col class="c-weight"><col class="c-last"><col class="c-hits"></colgroup><thead><tr><th>Decoy</th><th>Paths</th><th class="r">Weight</th><th class="r">Last triggered</th><th class="r">Hits</th></tr></thead><tbody>
      ${list.map(d => `<tr>
        <td class="decoy-name">${esc(d.name)}</td>
        <td>${d.paths.length ? `<div class="paths">${d.paths.slice(0, 5).map(p => `<span class="path">${esc(p)}</span>`).join('')}${d.paths.length > 5 ? `<span class="dim">and ${d.paths.length - 5} more</span>` : ''}</div>` : '<span class="dim">Dynamic</span>'}</td>
        <td class="r num muted">${d.weight}</td>
        <td class="r nowrap ${d.lastHit ? '' : 'dim'}">${d.lastHit ? ago(d.lastHit) : 'Never'}</td>
        <td class="r"><span class="hits ${d.hits ? 'hot' : ''}">${fmt(d.hits)}</span></td></tr>`).join('')}
      </tbody></table></div></section>`;
  }).join('');
}

// ---------------- blocks ----------------
async function renderBlocks(view) {
  const draw = async () => {
    const bs = await api('/api/blocks');
    $('#bl-count', view).textContent = plural(bs.length, 'entry', 'entries');
    $('#bl-body', view).innerHTML = bs.length ? bs.map(b => `<tr>
      <td class="mono">${esc(b.target)}</td><td>${b.kind === 'ip' ? 'IP address' : 'Visitor'}</td><td>${esc(b.reason)}</td>
      <td><span class="tag">${esc(cap(b.source))}</span></td><td class="nowrap muted">${ago(b.created)}</td>
      <td class="nowrap muted">${b.expires ? when(b.expires) : 'Never'}</td>
      <td class="r"><button class="btn btn-sm" type="button" data-unblock="${esc(b.target)}">Unblock</button></td></tr>`).join('')
      : `<tr><td colspan="7">${empty('Nothing is blocked', 'Visitors are blocked automatically when they cross the risk threshold, or you can add one above.')}</td></tr>`;
    view.querySelectorAll('[data-unblock]').forEach(btn => btn.onclick = async () => {
      await api(`/api/blocks/${encodeURIComponent(btn.dataset.unblock)}`, { method: 'DELETE' });
      toast(`Unblocked ${btn.dataset.unblock}`); draw();
    });
  };
  view.innerHTML = `
    <section class="panel">
      <div class="panel-head"><h2>Blocked now</h2><span class="muted" id="bl-count"></span></div>
      <form class="add-block" id="bl-form">
        <input id="bl-target" placeholder="IP address or visitor ID" aria-label="IP address or visitor ID" required>
        <input id="bl-reason" placeholder="Reason (optional)" aria-label="Reason">
        <select id="bl-ttl" aria-label="Block for"><option value="60">For 1 hour</option><option value="1440" selected>For 24 hours</option><option value="10080">For 7 days</option><option value="0">Permanently</option></select>
        <button class="btn btn-primary" type="submit">Block</button>
      </form>
      <div class="table-wrap"><table><thead><tr><th>Target</th><th>Kind</th><th>Reason</th><th>Added by</th><th>Added</th><th>Expires</th><th></th></tr></thead><tbody id="bl-body"></tbody></table></div>
    </section>`;
  $('#bl-form', view).onsubmit = async e => {
    e.preventDefault();
    const target = $('#bl-target').value.trim();
    await api('/api/blocks', { method: 'POST', body: JSON.stringify({ target, reason: $('#bl-reason').value.trim() || 'manual', ttlMinutes: Number($('#bl-ttl').value) }) });
    e.target.reset(); toast(`Blocked ${target}`); draw();
  };
  await draw();
}

// ---------------- integrations ----------------
async function renderIntegrations(view) {
  const c = await api('/api/config');
  const base = location.origin;
  const feed = p => `${base}${p}?token=${c.feedToken}`;
  const i = c.integrations;
  const state = (on, yes, no) => `<span class="state ${on ? 'on' : ''}"><i aria-hidden="true"></i>${on ? yes : no}</span>`;
  view.innerHTML = `
    <section class="panel"><div class="panel-head"><h2>Firewall blocklist feed</h2><span class="muted">Your firewall pulls it, refreshed every minute</span></div>
      <div class="panel-body">
        <p class="prose">Point your firewall’s external IP list at this URL. Palo Alto (External Dynamic List), FortiGate (Threat Feed), pfSense and OPNsense (URL Table) and Sophos read it directly.</p>
        ${copyField(feed('/feeds/blocklist.txt'), 'Plain text blocklist')}
        <div class="field-grid">
          <div><div class="field-label">JSON, with the reason for each block</div>${copyField(feed('/feeds/blocklist.json'), 'JSON blocklist')}</div>
          <div><div class="field-label">STIX 2.1, for MISP and OpenCTI</div>${copyField(feed('/feeds/stix.json'), 'STIX bundle')}</div>
        </div>
      </div>
    </section>
    <div class="split-2">
      <section class="panel"><div class="panel-head"><h2>Wazuh</h2>${state(i.fileLog.enabled, 'Event log on', 'Event log off')}</div>
        <div class="panel-body"><ol class="steps">
          <li>On the Wazuh agent, add a <code class="inline">&lt;localfile&gt;</code> with <code class="inline">log_format json</code> that reads <code class="inline">${esc(i.fileLog.path)}</code>.</li>
          <li>On the manager, copy <code class="inline">integrations/wazuh/easypot_rules.xml</code> into <code class="inline">/var/ossec/etc/rules/</code>.</li>
          <li>Turn on the <code class="inline">firewall-drop</code> active response for rules <code class="inline">100710</code> to <code class="inline">100713</code> so every agent blocks caught attackers.</li>
        </ol></div>
      </section>
      <section class="panel"><div class="panel-head"><h2>SIEM over syslog</h2>${state(i.syslog.enabled, 'Sending', 'Not set up')}</div>
        <div class="panel-body">${i.syslog.enabled
          ? `<dl class="kv"><dt>Destination</dt><dd class="mono">${esc(i.syslog.protocol)}://${esc(i.syslog.host)}:${esc(i.syslog.port)}</dd><dt>Format</dt><dd>${esc(String(i.syslog.format).toUpperCase())}</dd><dt>Sends</dt><dd>${esc(cap(i.syslog.minSeverity))} severity and up</dd></dl>`
          : `<p class="prose">Set <code class="inline">integrations.syslog</code> in your config to stream JSON or CEF to Splunk, Elastic, Sentinel or QRadar. Every event carries its MITRE ATT&amp;CK technique ID.</p>`}</div>
      </section>
    </div>
    <div class="split-2">
      <section class="panel"><div class="panel-head"><h2>Alerts</h2>${state(i.webhooks.length, plural(i.webhooks.length, 'webhook', 'webhooks'), 'No webhooks')}</div>
        <div class="panel-body">${i.webhooks.length
          ? `<dl class="kv">${i.webhooks.map(w => `<dt>${esc(cap(w.type))}</dt><dd><span class="mono">${esc(w.url)}</span><div class="dim">${esc(cap(w.minSeverity))} severity and up</div></dd>`).join('')}</dl>`
          : '<p class="prose">Add a Slack or generic webhook under <code class="inline">integrations.webhooks</code>. Generic webhooks work with Shuffle, TheHive, Tines and XSOAR.</p>'}</div>
      </section>
      <section class="panel"><div class="panel-head"><h2>Detection policy</h2></div>
        <div class="panel-body"><dl class="kv">
          <dt>Slow down at</dt><dd>Risk score ${c.thresholds.tarpit}</dd>
          <dt>Send to labyrinth at</dt><dd>Risk score ${c.thresholds.labyrinth}</dd>
          <dt>Block at</dt><dd>Risk score ${c.thresholds.block}${c.autoBlock ? '<div class="dim">Conclusive signals block immediately</div>' : ''}</dd>
          <dt>Block length</dt><dd>${plural(Math.round(c.blockTtlMinutes / 60), 'hour', 'hours')}<div class="dim">Blocked visitors get a ${esc(c.blockMode)} response</div></dd>
          <dt>Decoys tailored to</dt><dd><span class="tags">${c.stack.map(s => `<span class="tag">${esc(s)}</span>`).join('')}</span></dd>
        </dl></div>
      </section>
    </div>`;
  view.querySelectorAll('[data-copy]').forEach(b => b.onclick = async () => {
    try { await navigator.clipboard.writeText(b.dataset.copy); toast('Copied to clipboard'); } catch { toast('Couldn’t copy. Select the text instead.'); }
  });
}
const copyField = (v, name) => `<div class="field"><code>${esc(v)}</code><button class="btn btn-sm" type="button" data-copy="${esc(v)}" aria-label="Copy ${esc(name)} URL">${icon('copy')}Copy</button></div>`;

// ---------------- sign-in art ----------------
// Line-art terrain behind the sign-in form: two ribbed hills falling into a valley floor whose
// perspective lines converge under the form. Decorative only.
function drawTerrain() {
  const W = 1440, H = 900, N = 54, cx = W / 2;
  let hills = '';
  for (let i = 0; i <= N; i++) {
    const t = i / N;
    const edge = 90 + t * 640, dip = 760 + t * 110, spread = 300 + t * 160;
    hills += `<path d="M-60 ${edge.toFixed(1)} C${spread.toFixed(1)} ${(edge + 40).toFixed(1)} ${(cx - 260).toFixed(1)} ${dip.toFixed(1)} ${cx} ${dip.toFixed(1)} S${(W - spread).toFixed(1)} ${(edge + 40).toFixed(1)} ${W + 60} ${edge.toFixed(1)}" stroke-opacity="${(0.18 + 0.5 * (1 - t)).toFixed(2)}"/>`;
  }
  let floor = '';
  for (let i = -30; i <= 30; i++) floor += `<path d="M${cx + i * 2.2} 690 L${cx + i * 46} ${H + 10}"/>`;
  $('#login-art').innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMax slice" fill="none">
    <defs>
      <linearGradient id="ln" x1="0" x2="1"><stop offset="0" stop-color="#fff" stop-opacity=".6"/><stop offset=".28" stop-color="#fff" stop-opacity=".08"/><stop offset=".5" stop-color="#fff" stop-opacity=".02"/><stop offset=".72" stop-color="#fff" stop-opacity=".08"/><stop offset="1" stop-color="#fff" stop-opacity=".6"/></linearGradient>
      <linearGradient id="fl" y1="0" y2="1"><stop offset="0" stop-color="#fff" stop-opacity="0"/><stop offset="1" stop-color="#fff" stop-opacity=".14"/></linearGradient>
      <radialGradient id="vg" cx=".5" cy=".46" r=".55"><stop offset=".4" stop-color="#000" stop-opacity=".92"/><stop offset="1" stop-color="#000" stop-opacity="0"/></radialGradient>
      <radialGradient id="glow" cx=".5" cy="1" r=".5"><stop offset="0" stop-color="#fff" stop-opacity=".1"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient>
    </defs>
    <rect width="${W}" height="${H}" fill="url(#glow)"/>
    <g stroke="url(#fl)" stroke-width=".7">${floor}</g>
    <g stroke="url(#ln)" stroke-width=".8">${hills}</g>
    <rect width="${W}" height="${H}" fill="url(#vg)"/>
  </svg>`;
}

// ---------------- boot ----------------
function boot() {
  $('#login').hidden = true;
  $('#app').hidden = false;
  if (!location.hash) location.hash = '#/overview';
  connectStream();
  route();
}
if (TOKEN) boot(); else { drawTerrain(); $('#login').hidden = false; }
