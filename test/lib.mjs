// Tests for EasyPot as a library: the Node middleware and the web-standard handler.
// Run with `npm test`.
import http from 'node:http';
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';
import { easypot } from '../dist/lib/index.js';
import { easypot as easypotWeb } from '../dist/lib/web.js';

let passed = 0;
async function step(name, fn) {
  try { await fn(); passed++; console.log(`  ✔ ${name}`); }
  catch (e) { console.log(`  ✘ ${name}\n    ${e.stack?.split('\n').slice(0, 3).join('\n    ')}`); process.exit(1); }
}
const listen = handler => new Promise(resolve => { const s = http.createServer(handler).listen(0, '127.0.0.1', () => resolve(s)); });
const url = (s, path) => `http://127.0.0.1:${s.address().port}${path}`;
console.log('EasyPot as a library');

await step('node:http: a decoy path is answered by EasyPot, everything else reaches the app', async () => {
  const hits = [];
  const decoys = easypot({ onHit: h => hits.push(h), trustProxy: 1 });
  const s = await listen((req, res) => { if (decoys(req, res)) return; res.end('app'); });
  try {
    const env = await fetch(url(s, '/.env'), { headers: { 'x-forwarded-for': '198.51.100.9', 'user-agent': 'scanner/1' } });
    assert.equal(env.status, 200);
    assert.match(await env.text(), /AWS_SECRET_ACCESS_KEY=/);
    assert.equal(env.headers.get('cache-control'), 'no-store');
    assert.equal(await (await fetch(url(s, '/pricing'))).text(), 'app');
    assert.equal(await (await fetch(url(s, '/.git/config?x=1'))).status, 200, 'query strings are ignored for matching');
    assert.equal(hits.length, 2);
    assert.deepEqual({ ip: hits[0].ip, path: hits[0].path, decoy: hits[0].decoy, ua: hits[0].user_agent }, { ip: '198.51.100.9', path: '/.env', decoy: 'env-file', ua: 'scanner/1' });
  } finally { s.close(); }
});

await step('Express-style use: calls next() for real paths and uses req.ip when set', async () => {
  const hits = [];
  const mw = easypot({ onHit: h => hits.push(h) });
  const s = await listen((req, res) => {
    req.ip = '203.0.113.77';          // what Express sets from its own trust proxy setting
    req.originalUrl = req.url;
    mw(req, res, () => res.end('next called'));
  });
  try {
    assert.equal(await (await fetch(url(s, '/'))).text(), 'next called');
    assert.equal((await fetch(url(s, '/backup.sql'))).status, 200);
    assert.equal(hits[0].ip, '203.0.113.77');
  } finally { s.close(); }
});

await step('the fake admin login is off by default and on with { logins: true }', async () => {
  const off = easypot({ onHit: () => {} });
  const on = easypot({ onHit: () => {}, logins: true });
  const s1 = await listen((req, res) => { if (off(req, res)) return; res.end('real admin'); });
  const s2 = await listen((req, res) => { if (on(req, res)) return; res.end('real admin'); });
  try {
    assert.equal(await (await fetch(url(s1, '/admin'))).text(), 'real admin');
    assert.match(await (await fetch(url(s2, '/admin'))).text(), /Admin sign in/);
  } finally { s1.close(); s2.close(); }
});

await step('custom decoys, prefixes and exclude work as documented', async () => {
  const decoys = easypot({ onHit: () => {}, exclude: ['/.env.local'],
    decoys: [{ id: 'internal-api', paths: ['/api/internal/*'], status: 401, contentType: 'application/json', body: '{"error":"unauthorized"}' }] });
  const s = await listen((req, res) => { if (decoys(req, res)) return; res.end('app'); });
  try {
    const r = await fetch(url(s, '/api/internal/users'));
    assert.equal(r.status, 401);
    assert.equal(r.headers.get('content-type'), 'application/json');
    assert.equal(await (await fetch(url(s, '/.env.local'))).text(), 'app');
  } finally { s.close(); }
  assert.throws(() => easypot({ decoys: [{ id: 'x', paths: [] }] }), /every decoy needs/);
});

await step('a HEAD request gets the headers without a body', async () => {
  const decoys = easypot({ onHit: () => {} });
  const s = await listen((req, res) => { if (decoys(req, res)) return; res.end('app'); });
  try {
    const r = await fetch(url(s, '/.env'), { method: 'HEAD' });
    assert.equal(r.status, 200);
    assert.equal(await r.text(), '');
  } finally { s.close(); }
});

await step('a failing onHit never breaks the response', async () => {
  const decoys = easypot({ onHit: () => { throw new Error('log sink down'); } });
  const s = await listen((req, res) => { if (decoys(req, res)) return; res.end('app'); });
  try { assert.equal((await fetch(url(s, '/.env'))).status, 200); } finally { s.close(); }
});

await step('by default each hit is one JSON line on the console, tagged source=easypot', async () => {
  const lines = [];
  const orig = console.log;
  console.log = l => lines.push(l);
  try {
    const decoys = easypot();
    const s = await listen((req, res) => { if (decoys(req, res)) return; res.end('app'); });
    await fetch(url(s, '/.aws/credentials'));
    s.close();
  } finally { console.log = orig; }
  const hit = JSON.parse(lines[0]);
  assert.equal(hit.source, 'easypot');
  assert.equal(hit.decoy, 'aws-credentials');
});

await step('web handler: Response for a decoy, undefined for anything else', async () => {
  const hits = [];
  const decoys = easypotWeb({ onHit: h => hits.push(h) });
  const r = decoys(new Request('https://example.com/.env', { headers: { 'x-forwarded-for': '10.0.0.1, 198.51.100.20' } }));
  assert.ok(r instanceof Response);
  assert.equal(r.status, 200);
  assert.match(await r.text(), /DB_PASSWORD=/);
  assert.equal(decoys(new Request('https://example.com/')), undefined);
  assert.equal(decoys(new Request('https://example.com/admin')), undefined, 'logins off by default');
  assert.equal(hits[0].ip, '198.51.100.20', 'last X-Forwarded-For entry, as set by the platform');
  decoys(new Request('https://example.com/.git/HEAD', { headers: { 'cf-connecting-ip': '198.51.100.30' } }));
  assert.equal(hits[1].ip, '198.51.100.30');
  const head = decoys(new Request('https://example.com/.env', { method: 'HEAD' }));
  assert.equal(await head.text(), '');
});

await step('CommonJS: require() works for both entry points', async () => {
  const require = createRequire(import.meta.url);
  const node = require('../dist/cjs/lib/index.js');
  const web = require('../dist/cjs/lib/web.js');
  assert.equal(typeof node.easypot, 'function');
  assert.equal(typeof node.default, 'function');
  assert.equal(typeof web.easypot, 'function');
  const r = web.easypot({ onHit: () => {} })(new Request('https://example.com/.env'));
  assert.equal(r.status, 200);
});

console.log(`\n${passed} passed`);
