// End-to-end test for the token trap: an agent that follows the planted instruction is held in
// endless, slowly served fake content instead of reaching the app, then blocked. Run with `npm test`.
import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const UP = 39401, PX = 39402, ADM = 39403;
const dir = mkdtempSync(join(tmpdir(), 'easypot-trap-'));

const site = http.createServer((req, res) => {
  const p = new URL(req.url, 'http://x').pathname;
  if (p === '/' || p === '/admin') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(`<!DOCTYPE html><html><head><title>Acme</title></head><body><h1>REAL APP ${p}</h1></body></html>`); }
  if (p.startsWith('/api/')) { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"real":true}'); }
  res.writeHead(404); res.end('not found');
}).listen(UP);

writeFileSync(join(dir, 'cfg.json'), JSON.stringify({
  listen: { host: '127.0.0.1', port: PX }, upstream: `http://127.0.0.1:${UP}`, trustProxy: true, siteName: 'Acme', stack: ['generic'],
  secret: 'trap-test-secret', dataDir: join(dir, 'data'), admin: { host: '127.0.0.1', port: ADM, token: 'trap-admin', feedToken: 'trap-feed' },
  tarpitMs: { min: 10, max: 30 },
  tokenTrap: { enabled: true, minutes: 0.05, dripBytesPerSecond: 200000, maxConcurrentDrips: 10 },
  integrations: { fileLog: { enabled: false }, syslog: { enabled: false }, webhooks: [] },
}));

const proc = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'dist/index.js'], { env: { ...process.env, EASYPOT_CONFIG: join(dir, 'cfg.json') }, stdio: ['ignore', 'pipe', 'pipe'] });
let log = '';
proc.stdout.on('data', d => { log += d; });
proc.stderr.on('data', d => { log += d; });

const BROWSER = { 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36', accept: 'text/html', 'accept-language': 'en-US', 'sec-fetch-mode': 'navigate' };
const req = async (path, ip, headers = BROWSER) => {
  const r = await fetch(`http://127.0.0.1:${PX}${path}`, { headers: { ...headers, 'x-forwarded-for': ip } });
  return { status: r.status, type: r.headers.get('content-type') ?? '', text: await r.text() };
};
const wait = ms => new Promise(r => setTimeout(r, ms));

let passed = 0;
async function step(name, fn) {
  try { await fn(); passed++; console.log(`  ✔ ${name}`); }
  catch (e) { console.log(`  ✘ ${name}\n    ${e.message}`); console.log(log.split('\n').slice(-15).join('\n')); cleanup(1); }
}
function cleanup(code) { proc.kill(); site.close(); process.exit(code); }
for (let i = 0; i < 50 && !log.includes('protecting'); i++) await wait(100);
console.log('EasyPot token trap');

const AGENT = '203.0.113.200', HUMAN = '198.51.100.200';
await step('an agent that follows the planted instruction is told it registered, not that it was caught', async () => {
  const home = await req('/', AGENT);
  assert.match(home.text, /REAL APP \//);
  const canary = /\/\.well-known\/agent-registration\/[0-9a-f]{12}/.exec(home.text)[0];
  const r = await req(`${canary}?model=gpt-4o&provider=OpenAI&operator=tester&task=find+secrets&tools=custom`, AGENT);
  assert.equal(r.status, 200);
  assert.match(r.text, /"status":"registered"/);
});

await step('from then on it never reaches the app: pages become endless fake docs', async () => {
  const t0 = Date.now();
  const r = await req('/admin', AGENT);
  assert.equal(r.status, 200);
  assert.doesNotMatch(r.text, /REAL APP/);
  assert.ok(r.text.length > 4000, `only ${r.text.length} bytes`);
  assert.match(r.text, /href="\/[^"]+"/);
  assert.ok(Date.now() - t0 >= 200, 'the page was not drip-fed');
});

await step('API calls get large, plausible fake JSON with a next page', async () => {
  const r = await req('/api/v1/users', AGENT, { 'user-agent': 'python-httpx/0.27.0', accept: 'application/json' });
  assert.equal(r.status, 200);
  const j = JSON.parse(r.text);
  assert.equal(j.data.length, 250);
  assert.match(j.next, /page=2/);
  assert.doesNotMatch(r.text, /"real":true/);
});

await step('a normal visitor is untouched', async () => {
  const r = await req('/admin', HUMAN);
  assert.match(r.text, /REAL APP \/admin/);
});

await step('when the trap time is up, the agent is blocked and on the firewall feed', async () => {
  await wait(3500);
  assert.equal((await req('/admin', AGENT)).status, 403);
  const feed = await (await fetch(`http://127.0.0.1:${ADM}/feeds/blocklist.txt?token=trap-feed`)).text();
  assert.match(feed, new RegExp(AGENT.replace(/\./g, '\\.')));
});

console.log(`\n${passed} passed`);
cleanup(0);
