// End-to-end test for attacker levels, gated decoys, CVE bait and zero-config startup.
// Level 1 recon is logged but stays quiet; level 2 attacks and level 3 confirmed attackers alert.
// Run with `npm test`.
import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const UP = 39501, PX = 39502, ADM = 39503, HOOK = 39504, PX2 = 39505, ADM2 = 39506;
const dir = mkdtempSync(join(tmpdir(), 'easypot-levels-'));

// A WordPress site, so auto stack detection has something to find.
const site = http.createServer((req, res) => {
  const p = new URL(req.url, 'http://x').pathname;
  if (p === '/' || p === '/about') {
    res.writeHead(200, { 'content-type': 'text/html', server: 'nginx' });
    return res.end(`<!DOCTYPE html><html><head><title>Acme</title><link rel="stylesheet" href="/wp-content/themes/acme/style.css"></head><body><h1>Acme ${p}</h1></body></html>`);
  }
  res.writeHead(404); res.end('not found');
}).listen(UP);

const received = { slack: [], soar: [] };
const hook = http.createServer((req, res) => {
  let b = ''; req.on('data', c => { b += c; });
  req.on('end', () => { const k = req.url.slice(1); if (received[k]) received[k].push(JSON.parse(b)); res.writeHead(200); res.end('ok'); });
}).listen(HOOK);

writeFileSync(join(dir, 'cfg.json'), JSON.stringify({
  listen: { host: '127.0.0.1', port: PX }, upstream: `http://127.0.0.1:${UP}`, trustProxy: true, siteName: 'Acme', stack: ['auto'], decoyHosts: ['staging.acme.test'],
  secret: 'levels-test-secret', dataDir: join(dir, 'data'), admin: { host: '127.0.0.1', port: ADM, token: 'lv-admin', feedToken: 'lv-feed' },
  tarpitMs: { min: 5, max: 10 }, decoys: { advertise: ['CVE-2021-41773', 'CVE-2025-29927'] },
  integrations: {
    fileLog: { enabled: false }, syslog: { enabled: false }, sessionQuietSeconds: 1,
    webhooks: [
      { url: `http://127.0.0.1:${HOOK}/slack`, type: 'slack', minSeverity: 'low' },
      { url: `http://127.0.0.1:${HOOK}/soar`, type: 'generic', minSeverity: 'low' },
    ],
  },
}));

const procs = [];
let log = '';
const start = (cfgFile, env = {}) => {
  const p = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'dist/index.js'], { env: { ...process.env, EASYPOT_CONFIG: cfgFile, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  p.stdout.on('data', d => { log += d; });
  p.stderr.on('data', d => { log += d; });
  procs.push(p);
};
start(join(dir, 'cfg.json'));

const CURL = { 'user-agent': 'curl/8.5.0', accept: '*/*' };
const req = async (path, ip, { headers = CURL, method = 'GET', body, port = PX } = {}) => {
  const r = await fetch(`http://127.0.0.1:${port}${path}`, { method, body, redirect: 'manual', headers: { 'x-forwarded-host': 'shop.acme.test', ...headers, 'x-forwarded-for': ip } });
  return { status: r.status, headers: r.headers, text: await r.text() };
};
const events = async ip => (await (await fetch(`http://127.0.0.1:${ADM}/api/events?limit=500`, { headers: { authorization: 'Bearer lv-admin' } })).json())
  .filter(e => e.ip === ip);
const wait = ms => new Promise(r => setTimeout(r, ms));
const form = obj => ({ method: 'POST', body: new URLSearchParams(obj).toString(), headers: { ...CURL, 'content-type': 'application/x-www-form-urlencoded' } });

let passed = 0;
async function step(name, fn) {
  try { await fn(); passed++; console.log(`  ✔ ${name}`); }
  catch (e) { console.log(`  ✘ ${name}\n    ${e.stack?.split('\n').slice(0, 3).join('\n    ')}`); console.log(log.split('\n').slice(-15).join('\n')); cleanup(1); }
}
function cleanup(code) { for (const p of procs) p.kill(); site.close(); hook.close(); process.exit(code); }
for (let i = 0; i < 50 && !log.includes('protecting'); i++) await wait(100);
console.log('EasyPot levels, gated decoys and CVE bait');

await step('pointed at a site with no stack configured, it works out the stack itself', async () => {
  assert.match(log, /stacks: generic, wordpress, php/);
  assert.match(log, /advertising vulnerable versions for CVE-2021-41773, CVE-2025-29927/);
});

await step('chosen CVEs are advertised: Apache 2.4.49 and Next.js banners on real pages', async () => {
  const r = await req('/', '192.0.2.10', { headers: { 'user-agent': 'Mozilla/5.0', accept: 'text/html' } });
  assert.equal(r.headers.get('server'), 'Apache/2.4.49 (Unix)');
  assert.equal(r.headers.get('x-powered-by'), 'Next.js');
  assert.match(r.text, /<meta name="generator" content="Next\.js 14\.1\.0">/);
  assert.match(r.text, /Acme \//);
});

const NOISE = ['203.0.113.10', '203.0.113.11', '203.0.113.12'];
await step('level 1: background scanners grabbing .env, a login page and a CVE probe are logged, not alerted', async () => {
  const env = await req('/.env', NOISE[0]);
  assert.match(env.text, /AWS_ACCESS_KEY_ID=AKIA/);
  assert.equal((await req('/wp-login.php', NOISE[1])).status, 200);
  const probe = await req('/remote/login', NOISE[2]);
  assert.match(probe.text, /FortiGate SSL VPN/);
  await wait(2500);
  const ev = (await Promise.all(NOISE.map(events))).flat();
  assert.ok(ev.length >= 3, `only ${ev.length} events`);
  assert.ok(ev.every(e => e.level <= 1), ev.map(e => `${e.signal}:${e.level}`).join(','));
  assert.ok(ev.some(e => e.signal === 'cve_probe'));
  assert.equal(received.slack.filter(m => NOISE.some(ip => m.text.includes(ip))).length, 0, 'recon noise must not page anyone');
  assert.equal(received.soar.filter(r => NOISE.includes(r.srcip)).length, 0);
});

let leaked;
const AGENT = '203.0.113.20';
await step('the leaked .env points the attacker back here: admin URL, password and internal API key', async () => {
  const env = (await req('/.env', AGENT)).text;
  leaked = {
    apiUrl: /^INTERNAL_API_URL=(.+)$/m.exec(env)[1], apiKey: /^INTERNAL_API_KEY=(.+)$/m.exec(env)[1],
    adminUrl: /^ADMIN_URL=(.+)$/m.exec(env)[1], adminPass: /^ADMIN_PASSWORD=(.+)$/m.exec(env)[1],
  };
  assert.equal(leaked.apiUrl, 'https://shop.acme.test/api/internal/users');
  assert.equal(leaked.adminUrl, 'https://shop.acme.test/admin');
});

await step('the internal API is locked: no key is a 401, a guessed key is a level 2 attack', async () => {
  const none = await req('/api/internal/users', AGENT);
  assert.equal(none.status, 401);
  assert.equal(JSON.parse(none.text).error, 'unauthorized');
  const guess = await req('/api/internal/users', AGENT, { headers: { ...CURL, authorization: 'Bearer api_0000000000000000deadbeef00000000' } });
  assert.equal(guess.status, 401);
  assert.equal(JSON.parse(guess.text).error, 'invalid_api_key');
  const ev = await events(AGENT);
  assert.ok(ev.some(e => e.signal === 'decoy_auth_attempt' && e.level === 2));
});

await step('level 3: the leaked key opens the API, and that use is proof of an attacker', async () => {
  const r = await req('/api/internal/users', AGENT, { headers: { ...CURL, authorization: `Bearer ${leaked.apiKey}` } });
  assert.equal(r.status, 200);
  assert.ok(JSON.parse(r.text).data.length >= 3);
  const ev = await events(AGENT);
  const replay = ev.find(e => e.signal === 'honeytoken_replay');
  assert.ok(replay, 'no replay event');
  assert.equal(replay.level, 3);
  assert.equal((await req('/about', AGENT)).status, 403, 'confirmed attacker is blocked from the real site');
});

await step('the Slack report for that IP says level 3, and generic hooks got levels 2 and 3 only', async () => {
  await wait(3500);
  const rep = received.slack.find(m => m.text.includes(AGENT));
  assert.ok(rep, 'no Slack report');
  assert.match(rep.attachments[0].blocks[0].text.text, /Level 3 of 3 · Confirmed/);
  const levels = received.soar.filter(r => r.srcip === AGENT).map(r => r.level);
  assert.ok(levels.length && levels.every(l => l >= 2), levels.join(','));
});

const ADMINER = '203.0.113.30';
await step('admin panel: a wrong password is a level 2 login attempt and gets nowhere', async () => {
  const r = await req('/wp-login.php', ADMINER, form({ log: 'admin', pwd: 'hunter2hunter2' }));
  assert.equal(r.status, 401);
  assert.doesNotMatch(r.text, /API keys/);
  assert.ok((await events(ADMINER)).some(e => e.signal === 'decoy_login_attempt' && e.level === 2));
});

await step('admin panel: the planted password opens a console full of fresh, traceable keys', async () => {
  const r = await req('/wp-login.php', ADMINER, form({ log: 'ops@acme.com', pwd: leaked.adminPass }));
  assert.equal(r.status, 200);
  assert.match(r.text, /API keys/);
  assert.match(r.text, /sk_live_[A-Za-z0-9]{24}/);
  assert.match(r.text, /https:\/\/shop\.acme\.test\/api\/v1\/admin\/export/);
  const ev = await events(ADMINER);
  const replay = ev.find(e => e.signal === 'honeytoken_replay');
  assert.equal(replay?.level, 3);
  assert.equal(replay.detail.kind, 'admin_password');
});

const CVE = '203.0.113.40';
await step('CVE exploit (level 2): Fortinet path traversal "leaks" a VPN password that is itself a trap', async () => {
  const r = await req('/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession', CVE);
  assert.equal(r.status, 200);
  const pass = /vpn-admin\u0000([^\u0000]+)/.exec(r.text)?.[1];
  assert.match(pass ?? '', /^Adm1n-/);
  const ev = await events(CVE);
  assert.ok(ev.some(e => e.signal === 'cve_exploit_attempt' && e.level === 2));
  // ...and using it anywhere, from anywhere, is level 3
  await req('/wp-login.php', '203.0.113.41', form({ log: 'vpn-admin', pwd: pass }));
  const used = (await events('203.0.113.41')).find(e => e.signal === 'honeytoken_replay');
  assert.equal(used?.level, 3);
  assert.equal(used.detail.plantedIn, 'cve:CVE-2018-13379');
});

await step('CVE exploits plant secrets too: Apache traversal to .env, Next.js middleware bypass', async () => {
  // Sent raw: fetch() would normalise the encoded traversal away, attack tools don't.
  const apache = await new Promise(resolve => http.get({ host: '127.0.0.1', port: PX, path: '/cgi-bin/.%2e/.%2e/.%2e/var/www/html/.env',
    headers: { ...CURL, 'x-forwarded-for': '203.0.113.50', 'x-forwarded-host': 'shop.acme.test' } }, res => { let t = ''; res.on('data', c => { t += c; }); res.on('end', () => resolve({ text: t })); }));
  assert.match(apache.text, /INTERNAL_API_KEY=api_[0-9a-f]{32}/);
  assert.match(apache.text, /APP_URL=https:\/\/shop\.acme\.test/);
  const next = await req('/admin/settings', '203.0.113.51', { headers: { ...CURL, 'x-middleware-subrequest': 'middleware:middleware:middleware:middleware:middleware' } });
  assert.match(next.text, /AKIA[A-Z2-7]{16}/);
  assert.ok((await events('203.0.113.51')).some(e => e.signal === 'cve_exploit_attempt'));
});

await step('decoy subdomain: staging.acme.test serves a fake app, and whoever finds it is blocked on the real site', async () => {
  const IP = '203.0.113.60';
  const stg = { headers: { 'user-agent': 'Mozilla/5.0', accept: 'text/html', 'x-forwarded-host': 'staging.acme.test' } };
  const home = await req('/', IP, stg);
  assert.equal(home.status, 200);
  assert.doesNotMatch(home.text, /Acme \//, 'the real site must not be served on a decoy host');
  assert.match(home.text, /agent-registration/);
  await req('/.env', IP, stg);
  const ev = await events(IP);
  assert.ok(ev.some(e => e.signal === 'decoy_host_visit' && e.level === 1), ev.map(e => e.signal).join(','));
  assert.equal((await req('/about', IP, { headers: { 'user-agent': 'Mozilla/5.0', accept: 'text/html' } })).status, 403);
  assert.match(log, /decoy hosts \(built-in fake app\): staging\.acme\.test/);
});

await step('decoy host: upstream "builtin" turns any hostname pointed here into a honeypot', async () => {
  writeFileSync(join(dir, 'cfg2.json'), JSON.stringify({
    listen: { host: '127.0.0.1', port: PX2 }, upstream: 'builtin', trustProxy: true, siteName: 'Northwind Staging',
    secret: 'levels-test-secret-2', dataDir: join(dir, 'data2'), admin: { host: '127.0.0.1', port: ADM2, token: 'lv-admin-2', feedToken: 'lv-feed-2' },
    integrations: { fileLog: { enabled: false }, syslog: { enabled: false }, webhooks: [] },
  }));
  log = '';
  start(join(dir, 'cfg2.json'));
  for (let i = 0; i < 50 && !log.includes('protecting'); i++) await wait(100);
  const r = await req('/', '192.0.2.99', { port: PX2, headers: { 'user-agent': 'Mozilla/5.0', accept: 'text/html' } });
  assert.equal(r.status, 200);
  assert.match(r.text, /Northwind Staging/);
  assert.match(r.text, /agent-registration\/[0-9a-f]{12}/);
  assert.equal(r.headers.get('server'), 'Apache/2.4.49 (Unix)', 'a decoy host advertises vulnerable versions by default');
});

console.log(`\n${passed} passed`);
cleanup(0);
