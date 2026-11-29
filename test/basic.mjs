// End-to-end test for the free decoy server: config loading, built-in and custom decoys, hit
// logging, forwarding, trustProxy, and the health check. Run with `npm test`.
import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const UP = 39700, PX = 39701, HEALTH = 39702;
const dir = mkdtempSync(join(tmpdir(), 'easypot-basic-'));

// The real app behind EasyPot.
const site = http.createServer((req, res) => {
  const p = new URL(req.url, 'http://x').pathname;
  if (p === '/') { res.writeHead(200, { 'content-type': 'text/plain', 'x-from': 'real-app' }); return res.end('hello from the real app'); }
  if (p === '/wp-login.php') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<html><body>the real WordPress login page of this site, which is much longer than a 404</body></html>'); }
  if (p === '/echo-ip') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end(req.headers['x-forwarded-for'] ?? ''); }
  res.writeHead(404); res.end('not found');
}).listen(UP);

const logPath = join(dir, 'hits.jsonl');
writeFileSync(join(dir, 'cfg.json'), JSON.stringify({
  listen: { host: '127.0.0.1', port: PX }, upstream: `http://127.0.0.1:${UP}`, trustProxy: 1,
  logPath, health: { host: '127.0.0.1', port: HEALTH },
  decoys: [{ id: 'custom-config', paths: ['/config.json'], contentType: 'application/json', status: 200, body: '{"fake":true}' },
    { id: 'internal-api', paths: ['/api/internal/*'], status: 401, contentType: 'application/json', body: '{"error":"unauthorized"}' }],
}));

const proc = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'dist/index.js'], { env: { ...process.env, EASYPOT_CONFIG: join(dir, 'cfg.json') }, stdio: ['ignore', 'pipe', 'pipe'] });
let log = '';
proc.stdout.on('data', d => { log += d; });
proc.stderr.on('data', d => { log += d; });

const req = async (path, headers = {}) => {
  const r = await fetch(`http://127.0.0.1:${PX}${path}`, { headers: { 'x-forwarded-for': '203.0.113.5', ...headers } });
  return { status: r.status, headers: r.headers, text: await r.text() };
};
const wait = ms => new Promise(r => setTimeout(r, ms));
const hits = () => existsSync(logPath) ? readFileSync(logPath, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)) : [];

let passed = 0;
async function step(name, fn) {
  try { await fn(); passed++; console.log(`  ✔ ${name}`); }
  catch (e) { console.log(`  ✘ ${name}\n    ${e.message}`); console.log(log.split('\n').slice(-15).join('\n')); cleanup(1); }
}
function cleanup(code) { proc.kill(); site.close(); process.exit(code); }
for (let i = 0; i < 50 && !log.includes('listening on port'); i++) await wait(100);
console.log('EasyPot basic decoy server');

await step('starts up and reports how many decoys are active', async () => {
  assert.match(log, /listening on port 39701, forwarding to http:\/\/127\.0\.0\.1:39700/);
  assert.match(log, /\d+ decoy\(s\) active, logging hits to/);
});

await step('a path with no decoy is forwarded to the real app untouched', async () => {
  const r = await req('/');
  assert.equal(r.status, 200);
  assert.equal(r.text, 'hello from the real app');
  assert.equal(r.headers.get('x-from'), 'real-app');
});

await step('a built-in decoy (.env) is served instead of reaching the app, and logged', async () => {
  const r = await req('/.env', { 'user-agent': 'curl/8' });
  assert.equal(r.status, 200);
  assert.match(r.text, /DB_PASSWORD=/);
  assert.match(r.text, /AWS_ACCESS_KEY_ID=AKIA/);
  assert.equal(r.headers.get('x-from'), null, 'must never reach the real app');
  await wait(150);
  const h = hits().find(h => h.decoy === 'env-file');
  assert.ok(h, 'no hit logged');
  assert.equal(h.ip, '203.0.113.5');
  assert.equal(h.path, '/.env');
  assert.equal(h.user_agent, 'curl/8');
});

await step('a built-in decoy whose path is a real page on the site is left alone', async () => {
  assert.match(log, /built-in decoy path\(s\) are real pages on your site and were left alone: \/wp-login\.php/);
  const r = await req('/wp-login.php');
  assert.match(r.text, /the real WordPress login page/);
  assert.match((await req('/wp-admin')).text, /Admin sign in/, 'other admin decoys stay on');
});

await step('a custom decoy from the config file is served with its own status and body', async () => {
  const r = await req('/config.json');
  assert.equal(r.status, 200);
  assert.deepEqual(JSON.parse(r.text), { fake: true });
});

await step('a prefix decoy ("/api/internal/*") matches anything underneath it', async () => {
  assert.equal((await req('/api/internal/users')).status, 401);
  assert.equal((await req('/api/internal/keys/1')).status, 401);
  assert.equal((await req('/api/internal')).status, 404, 'the prefix itself is not matched');
});

await step('every other path still reaches the real app, including a 404', async () => {
  const r = await req('/nope');
  assert.equal(r.status, 404);
  assert.equal(r.text, 'not found');
});

await step('trustProxy reads the client address from X-Forwarded-For, not blindly', async () => {
  const r = await req('/echo-ip', { 'x-forwarded-for': '198.51.100.9' });
  assert.match(r.text, /198\.51\.100\.9/);
});

await step('the health check answers on its own port with no other data', async () => {
  const r = await fetch(`http://127.0.0.1:${HEALTH}/`);
  assert.equal(r.status, 200);
  assert.equal(await r.text(), 'ok');
});

await step('the hit log rotates to <path>.1 when it passes logMaxBytes', async () => {
  const dir2 = mkdtempSync(join(tmpdir(), 'easypot-rotate-'));
  const lp = join(dir2, 'hits.jsonl');
  writeFileSync(join(dir2, 'cfg.json'), JSON.stringify({ listen: { host: '127.0.0.1', port: PX + 10 }, upstream: `http://127.0.0.1:${UP}`, logPath: lp, logMaxBytes: 400, health: { port: 0 } }));
  const p2 = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'dist/index.js'], { env: { ...process.env, EASYPOT_CONFIG: join(dir2, 'cfg.json') }, stdio: 'ignore' });
  try {
    await wait(600);
    for (let i = 0; i < 8; i++) await fetch(`http://127.0.0.1:${PX + 10}/.env`).then(r => r.text());
    await wait(300);
    assert.ok(existsSync(`${lp}.1`), 'no rotated file');
    assert.ok(readFileSync(lp, 'utf8').length <= 400, 'current log is over the limit');
  } finally { p2.kill(); }
});

await step('refuses to start without an upstream, with a message that says what to set', async () => {
  const dir3 = mkdtempSync(join(tmpdir(), 'easypot-noup-'));
  writeFileSync(join(dir3, 'cfg.json'), '{}');
  const env = { ...process.env, EASYPOT_CONFIG: join(dir3, 'cfg.json') };
  delete env.EASYPOT_UPSTREAM;
  const out = await new Promise(resolve => {
    const p3 = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'dist/index.js'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let o = ''; p3.stdout.on('data', d => { o += d; }); p3.stderr.on('data', d => { o += d; });
    p3.on('exit', code => resolve({ code, o }));
  });
  assert.equal(out.code, 1);
  assert.match(out.o, /no upstream set: point EasyPot at your app with EASYPOT_UPSTREAM/);
});

await step('decoys-only mode: no upstream, decoys answered, every other path is a 404', async () => {
  const dir4 = mkdtempSync(join(tmpdir(), 'easypot-decoysonly-'));
  writeFileSync(join(dir4, 'cfg.json'), JSON.stringify({ listen: { host: '127.0.0.1', port: PX + 20 }, decoysOnly: true, trustProxy: 1, logPath: join(dir4, 'hits.jsonl'), health: { port: 0 } }));
  const env = { ...process.env, EASYPOT_CONFIG: join(dir4, 'cfg.json') };
  delete env.EASYPOT_UPSTREAM;
  const p4 = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'dist/index.js'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let o = ''; p4.stdout.on('data', d => { o += d; }); p4.stderr.on('data', d => { o += d; });
  try {
    for (let i = 0; i < 50 && !o.includes('listening on port'); i++) await wait(100);
    assert.match(o, /decoys only: anything else gets a 404/);
    const get = (path, xff) => fetch(`http://127.0.0.1:${PX + 20}${path}`, { headers: { 'x-forwarded-for': xff } });
    const d = await get('/.env', '198.51.100.7');
    assert.equal(d.status, 200);
    assert.match(await d.text(), /AWS_ACCESS_KEY_ID=/);
    assert.equal((await get('/', '198.51.100.7')).status, 404);
    await wait(200);
    assert.match(readFileSync(join(dir4, 'hits.jsonl'), 'utf8'), /"ip":"198\.51\.100\.7","method":"GET","path":"\/\.env"/);
  } finally { p4.kill(); }
});

await step('EASYPOT_LOG_PATH=- writes each hit as a JSON line on standard output', async () => {
  const dir6 = mkdtempSync(join(tmpdir(), 'easypot-stdout-'));
  writeFileSync(join(dir6, 'cfg.json'), JSON.stringify({ listen: { host: '127.0.0.1', port: PX + 30 }, decoysOnly: true, health: { port: 0 } }));
  const env = { ...process.env, EASYPOT_CONFIG: join(dir6, 'cfg.json'), EASYPOT_LOG_PATH: '-' };
  delete env.EASYPOT_UPSTREAM;
  const p6 = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'dist/index.js'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let o = ''; p6.stdout.on('data', d => { o += d; });
  try {
    for (let i = 0; i < 50 && !o.includes('listening on port'); i++) await wait(100);
    assert.match(o, /logging hits to standard output/);
    await fetch(`http://127.0.0.1:${PX + 30}/.git/config`).then(r => r.text());
    await wait(200);
    const hit = o.split('\n').find(l => l.startsWith('{'));
    assert.equal(JSON.parse(hit).decoy, 'git-config');
  } finally { p6.kill(); }
});

await step('the nginx snippet routes every built-in decoy file to EasyPot, and nothing real', async () => {
  const conf = readFileSync('deploy/nginx/easypot-decoys.conf', 'utf8');
  const files = new RegExp(/^location ~\* (\S+) \{/m.exec(conf)[1], 'i');
  const logins = new RegExp(/^# location ~\* (\S+) \{/m.exec(conf)[1], 'i');
  const { builtinDecoys } = await import('../dist/decoys.js');
  for (const d of builtinDecoys()) for (const path of d.paths) {
    const re = d.id === 'admin-login' ? logins : files;
    assert.ok(re.test(path), `${d.id} path ${path} is not covered by the nginx snippet`);
  }
  for (const real of ['/', '/env', '/.envoy', '/.environment', '/.git/objects/ab/cdef', '/backup', '/backups/', '/admin/users', '/docs/.env.md'])
    assert.ok(!files.test(real) && !logins.test(real), `${real} would be wrongly sent to EasyPot`);
});

await step('decoys-only mode refuses an upstream, so the two modes can\'t be mixed up', async () => {
  const dir5 = mkdtempSync(join(tmpdir(), 'easypot-mixed-'));
  writeFileSync(join(dir5, 'cfg.json'), JSON.stringify({ decoysOnly: true, upstream: 'http://10.0.1.20:3000' }));
  const out = await new Promise(resolve => {
    const p5 = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'dist/index.js'], { env: { ...process.env, EASYPOT_CONFIG: join(dir5, 'cfg.json') }, stdio: ['ignore', 'pipe', 'pipe'] });
    let o = ''; p5.stdout.on('data', d => { o += d; }); p5.stderr.on('data', d => { o += d; });
    p5.on('exit', code => resolve({ code, o }));
  });
  assert.equal(out.code, 1);
  assert.match(out.o, /decoys-only mode never forwards traffic/);
});

console.log(`\n${passed} passed`);
cleanup(0);
