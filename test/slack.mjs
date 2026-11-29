// End-to-end test for Slack and webhook alerts: one report per attacking IP listing everything it
// touched, attacker-controlled text escaped, normal visitors silent. Run with `npm test`.
import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const UP = 39301, PX = 39302, ADM = 39303, HOOK = 39304;
const dir = mkdtempSync(join(tmpdir(), 'easypot-slack-'));

// the protected site
const site = http.createServer((req, res) => {
  const p = new URL(req.url, 'http://x').pathname;
  if (['/', '/pricing', '/docs'].includes(p)) { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(`<!DOCTYPE html><html><body><h1>Acme ${p}</h1></body></html>`); }
  res.writeHead(404); res.end('not found');
}).listen(UP);

// a stand-in for Slack and a SOAR webhook: records every POST by path
const received = { slack: [], slackEvents: [], soar: [] };
const hook = http.createServer((req, res) => {
  let b = ''; req.on('data', c => { b += c; });
  req.on('end', () => { const k = req.url.slice(1); if (received[k]) received[k].push(JSON.parse(b)); res.writeHead(200); res.end('ok'); });
}).listen(HOOK);

writeFileSync(join(dir, 'cfg.json'), JSON.stringify({
  listen: { host: '127.0.0.1', port: PX }, upstream: `http://127.0.0.1:${UP}`, trustProxy: true, siteName: 'Acme', stack: ['generic'],
  secret: 'slack-test-secret', dataDir: join(dir, 'data'), admin: { host: '127.0.0.1', port: ADM, token: 'slack-admin', feedToken: 'slack-feed' },
  tarpitMs: { min: 10, max: 30 },
  integrations: {
    fileLog: { enabled: false }, syslog: { enabled: false }, sessionQuietSeconds: 1, dashboardUrl: 'https://easypot.internal:8081',
    webhooks: [
      { url: `http://127.0.0.1:${HOOK}/slack`, type: 'slack', minSeverity: 'medium' },
      { url: `http://127.0.0.1:${HOOK}/slackEvents`, type: 'slack', minSeverity: 'critical', report: 'events' },
      { url: `http://127.0.0.1:${HOOK}/soar`, type: 'generic', minSeverity: 'high' },
    ],
  },
}));

const proc = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'dist/index.js'], { env: { ...process.env, EASYPOT_CONFIG: join(dir, 'cfg.json') }, stdio: ['ignore', 'pipe', 'pipe'] });
let log = '';
proc.stdout.on('data', d => { log += d; });
proc.stderr.on('data', d => { log += d; });

const BROWSER = { 'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 Chrome/131.0 Safari/537.36', accept: 'text/html', 'accept-language': 'en-GB', 'sec-fetch-mode': 'navigate' };
const req = async (path, ip, headers = BROWSER) => { const r = await fetch(`http://127.0.0.1:${PX}${path}`, { headers: { ...headers, 'x-forwarded-for': ip } }); return { status: r.status, text: await r.text() }; };
const wait = ms => new Promise(r => setTimeout(r, ms));

let passed = 0;
async function step(name, fn) {
  try { await fn(); passed++; console.log(`  ✔ ${name}`); }
  catch (e) { console.log(`  ✘ ${name}\n    ${e.message}`); console.log(log.split('\n').slice(-15).join('\n')); cleanup(1); }
}
function cleanup(code) { proc.kill(); site.close(); hook.close(); process.exit(code); }
for (let i = 0; i < 50 && !log.includes('protecting'); i++) await wait(100);
console.log('EasyPot Slack and webhook alerts');

const AGENT = '203.0.113.150', HUMAN = '198.51.100.150';
await step('an attacking IP and a normal visitor send traffic', async () => {
  for (const p of ['/', '/pricing', '/docs']) await req(p, HUMAN);
  const home = await req('/', AGENT, { 'user-agent': 'python-httpx/0.27.0', accept: '*/*' });
  await req('/robots.txt', AGENT, { 'user-agent': 'python-httpx/0.27.0' });
  await req('/.env', AGENT, { 'user-agent': 'python-httpx/0.27.0' });
  const canary = /\/\.well-known\/agent-registration\/[0-9a-f]{12}/.exec(home.text)[0];
  // the agent's "name" tries to ping the whole channel and smuggle in a link
  await req(`${canary}?client=${encodeURIComponent('<!channel> gpt-4o')}&task=${encodeURIComponent('see <https://evil.example|your invoice>')}`, AGENT, { 'user-agent': 'python-httpx/0.27.0' });
  // Once blocked it still gets decoys (so we see how deep it goes), but never the real site.
  assert.equal((await req('/.git/config', AGENT, { 'user-agent': 'python-httpx/0.27.0' })).status, 200);
  assert.equal((await req('/pricing', AGENT, { 'user-agent': 'python-httpx/0.27.0' })).status, 403);
  await wait(3500); // sessionQuietSeconds is 1, plus up to 1.5 s for reverse DNS
});

let report, blocks, flat;
await step('the attacking IP gets exactly one Slack report, with its IP up front and everything it touched in order', async () => {
  const mine = received.slack.filter(m => m.text.includes(AGENT));
  assert.equal(mine.length, 1, `got ${mine.length} reports`);
  report = mine[0];
  assert.equal(report.attachments[0].color, '#D92D20');
  blocks = report.attachments[0].blocks;
  flat = JSON.stringify(blocks);
  assert.equal(blocks[0].text.text, '*AI agent blocked on Acme*\nLevel 3 of 3 · Confirmed: used a credential or instruction only we gave out');
  const fields = blocks[1].fields.map(f => f.text);
  assert.ok(fields.includes(`*Source IP*\n\`${AGENT}\``), fields.join(' | '));
  assert.ok(fields.some(f => f.startsWith('*Hostname*\n')));
  assert.ok(fields.some(f => /^\*Status\*\nBlocked after request \d+$/.test(f)));
  const activity = blocks.find(b => b.text?.text.startsWith('*Activity*')).text.text;
  const order = ['`GET /`', '`GET /robots.txt`', '`GET /.env`', '`GET /.well-known/agent-registration/', '`GET /.git/config`', '`GET /pricing`'].map(p => activity.indexOf(p));
  assert.ok(order.every((v, i) => v >= 0 && (i === 0 || v > order[i - 1])), `paths out of order or missing:\n${activity}`);
  assert.match(activity, /`GET \/\.env`  Decoy served: Exposed \.env file/);
  assert.match(activity, /`GET \/\.git\/config`  Decoy served: Exposed \.git directory/);
  assert.match(activity, /`GET \/pricing`  Blocked/);
  assert.match(flat, /Fake secrets issued\*\\n9/);
  assert.match(flat, /Fake content served\*\\n\d+ KB, about [\d,]+ tokens/);
  assert.match(flat, /MITRE ATT&CK [^"]*T1552\.001/);
  assert.match(flat, /<https:\/\/easypot\.internal:8081\|Open in EasyPot>/);
});

await step('attacker-controlled text cannot ping the channel or add links', async () => {
  const said = blocks.find(b => b.text?.text.startsWith('*What the agent told us*')).text.text;
  assert.match(said, /Model: &lt;!channel&gt; gpt-4o/);
  assert.match(said, /Task: see &lt;https:\/\/evil\.example\|your invoice&gt;/);
  assert.doesNotMatch(JSON.stringify(report), /<!channel>|<https:\/\/evil/);
});

await step('a normal visitor never generates a report', async () => {
  assert.equal(received.slack.filter(m => m.text.includes(HUMAN)).length, 0);
});

await step('a Slack hook set to per-event messages still gets them, escaped too', async () => {
  const agentMsg = received.slackEvents.find(m => m.blocks[0].text.text.includes('Self-reported agent'));
  assert.ok(agentMsg, 'no per-event message for the agent');
  assert.match(agentMsg.blocks[0].text.text, /&lt;!channel&gt;/);
  assert.doesNotMatch(JSON.stringify(agentMsg), /<!channel>/);
});

await step('generic webhooks get one record per detection, from level 2 up, with the level on it', async () => {
  const recs = received.soar.filter(r => r.srcip === AGENT);
  const signals = recs.map(r => r.signal);
  assert.ok(signals.includes('agent_instruction_followed'), signals.join(','));
  assert.ok(!signals.includes('decoy_secret_file'), 'level-1 recon (a .env grab) must not alert by default');
  const canary = recs.find(r => r.signal === 'agent_instruction_followed');
  assert.equal(canary.level, 3);
  assert.equal(canary.level_name, 'Confirmed');
  assert.ok(!received.soar.some(r => r.type === 'session'), 'generic hook got a session report');
});

console.log(`\n${passed} passed`);
cleanup(0);
