// Tests for canaries: the generator, discovery from robots.txt and sitemaps, the live check, the
// `easypot canaries` command, and the server loading a canary file. Run with `npm test`.
import http from 'node:http';
import { gzipSync } from 'node:zlib';
import { spawn, execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import assert from 'node:assert/strict';
import { generateCanaries } from '../dist/canaries.js';

const run = promisify(execFile);
let passed = 0;
const cleanups = [];
async function step(name, fn) {
  try { await fn(); passed++; console.log(`  ✔ ${name}`); }
  catch (e) { console.log(`  ✘ ${name}\n    ${e.stack?.split('\n').slice(0, 4).join('\n    ')}`); cleanups.forEach(f => f()); process.exit(1); }
}
const wait = ms => new Promise(r => setTimeout(r, ms));
console.log('EasyPot canaries');

await step('generator: look-alikes around real API routes, files and sections', async () => {
  const paths = generateCanaries([
    '/api/v1/orders', '/api/v1/users/123', '/api/v1/users/9f8e7d6c-1a2b-4c3d-8e9f-001122334455/settings',
    '/config.php', '/pricing', '/dashboard', '/logo.png', '/assets/app.js', '/',
  ], { max: 100 }).map(d => d.paths[0]);
  for (const want of ['/api/v1/admin/orders', '/api/internal/v1/orders', '/api/v1/orders/export', '/api/v0/orders',
    '/api/v1/admin/users', '/api/v1/users/export', '/config.php.bak', '/config.php~', '/dashboard-staging', '/pricing-old'])
    assert.ok(paths.includes(want) || (want === '/api/internal/v1/orders' && paths.includes('/api/internal/orders')), `missing ${want}\n${paths.join('\n')}`);
  assert.ok(!paths.some(p => /\.(png|js)/.test(p) || p.startsWith('/logo') || p.startsWith('/assets')), 'static files must not seed canaries');
  assert.ok(!paths.some(p => /123|9f8e7d6c/.test(p)), 'IDs must not leak into canaries');
});

await step('generator: never a real path, never a parent of real paths, IDs and big sitemaps collapse', async () => {
  const real = ['/api/v1/orders', '/api/v1/admin/orders', '/dashboard', '/dashboard/admin/users'];
  const paths = generateCanaries(real, { max: 100 }).map(d => d.paths[0].toLowerCase());
  assert.ok(!paths.includes('/api/v1/admin/orders'), 'equals a real path');
  assert.ok(!paths.includes('/dashboard/admin'), 'has real paths underneath it');
  const blog = Array.from({ length: 5000 }, (_, i) => `/blog/post-number-${i}`);
  const fromBlog = generateCanaries(blog, { max: 100 }).map(d => d.paths[0]);
  assert.ok(fromBlog.length <= 4 && fromBlog.every(p => p.startsWith('/blog')), `5,000 posts should make one section: ${fromBlog.join(', ')}`);
  assert.equal(generateCanaries(Array.from({ length: 200 }, (_, i) => `/api/v1/r${i}`)).length, 40, 'default cap of 40');
  const api = generateCanaries(['/api/v1/orders'])[0];
  assert.equal(api.status, 401);
  assert.equal(api.contentType, 'application/json');
  assert.match(api.id, /^canary:\//);
});

// A stand-in for the customer's site.
const deployed = new Set();
const sitemapA = `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://SITE/pricing</loc></url><url><loc>https://SITE/blog/hello-world</loc></url>
  <url><loc>https://SITE/index.php</loc></url><url><loc>https://other.example/not-ours</loc></url></urlset>`;
const sitemapB = `<?xml version="1.0"?><urlset><url><loc>https://SITE/dashboard</loc></url></urlset>`;
const site = http.createServer((req, res) => {
  const host = `127.0.0.1:${site.address().port}`;
  const p = new URL(req.url, 'http://x').pathname;
  const send = (status, type, body) => { res.writeHead(status, { 'content-type': type }); res.end(body); };
  if (p === '/robots.txt') return send(200, 'text/plain', `User-agent: *\nDisallow: /internal-tools/\nDisallow: /search*\nSitemap: http://${host}/sitemap_index.xml\n`);
  if (p === '/sitemap_index.xml') return send(200, 'application/xml', `<sitemapindex><sitemap><loc>http://${host}/sitemap-a.xml</loc></sitemap><sitemap><loc>http://${host}/sitemap-b.xml.gz</loc></sitemap></sitemapindex>`);
  if (p === '/sitemap-a.xml') return send(200, 'application/xml', sitemapA.replaceAll('https://SITE', `http://${host}`));
  if (p === '/sitemap-b.xml.gz') { res.writeHead(200, { 'content-type': 'application/x-gzip' }); return res.end(gzipSync(sitemapB.replaceAll('https://SITE', `http://${host}`))); }
  if (['/pricing', '/dashboard', '/blog/hello-world', '/index.php'].includes(p)) return send(200, 'text/html', '<h1>real</h1>');
  if (p === '/api/v1/admin/orders') return send(401, 'application/json', '{"error":"real auth wall"}');   // a real route nobody listed
  if (deployed.has(p)) return send(401, 'application/json', '{"error":"unauthorized"}');               // as if EasyPot answered it
  return send(404, 'text/html', 'Not Found');
});
await new Promise(r => site.listen(0, '127.0.0.1', r));
cleanups.push(() => site.close());
const SITE = `http://127.0.0.1:${site.address().port}`;
const dir = mkdtempSync(join(tmpdir(), 'easypot-canaries-'));
const out = join(dir, 'canaries.json');
const nginx = join(dir, 'canaries.conf');

let first;
await step('`easypot canaries` maps robots.txt + sitemap index + gzipped sitemap, and writes canaries', async () => {
  const { stdout } = await run(process.execPath, ['dist/cli.js', 'canaries', SITE, '--path', '/api/v1/orders', '--out', out, '--nginx', nginx]);
  assert.match(stdout, /real path\(s\) from robots\.txt, 2 sitemaps, 1 path\(s\) you gave/);
  first = JSON.parse(readFileSync(out, 'utf8'));
  const paths = first.decoys.map(d => d.paths[0]);
  assert.equal(first.generatedFrom, SITE);
  assert.ok(paths.includes('/api/v1/orders/export') && paths.includes('/dashboard-staging') && paths.includes('/index.php.bak'), paths.join(', '));
  assert.ok(paths.some(p => p.startsWith('/internal-tools')), 'robots.txt Disallow paths seed canaries too');
  assert.ok(!paths.some(p => p.includes('not-ours')), 'other sites in a sitemap are ignored');
});

await step('the live check leaves out a real route that no sitemap lists', async () => {
  const paths = first.decoys.map(d => d.paths[0]);
  assert.ok(!paths.includes('/api/v1/admin/orders'), 'a real (401) route was turned into a canary');
});

await step('the nginx rules are exact-match locations for every canary', async () => {
  const conf = readFileSync(nginx, 'utf8');
  for (const d of first.decoys) assert.ok(conf.includes(`location = ${d.paths[0]} {`), `no rule for ${d.paths[0]}`);
  assert.match(conf, /location @easypot_canary_unavailable \{\s+return 404;/);
});

await step('running it again keeps canaries that are already live, instead of mistaking them for real routes', async () => {
  for (const d of first.decoys) deployed.add(d.paths[0]);
  await run(process.execPath, ['dist/cli.js', 'canaries', SITE, '--path', '/api/v1/orders', '--out', out]);
  const again = JSON.parse(readFileSync(out, 'utf8')).decoys.map(d => d.paths[0]);
  assert.deepEqual(again.sort(), first.decoys.map(d => d.paths[0]).sort());
});

await step('a site that can\'t be reached says so, instead of claiming it has no sitemap', async () => {
  const dead = http.createServer().listen(0, '127.0.0.1');
  await new Promise(r => dead.on('listening', r));
  const port = dead.address().port;
  dead.close();
  const env = { ...process.env }; delete env.HTTPS_PROXY; delete env.https_proxy;
  const e = await run(process.execPath, ['dist/cli.js', 'canaries', `http://127.0.0.1:${port}`, '--out', join(dir, 'y.json')], { env }).catch(err => err);
  assert.match(e.stderr, new RegExp(`couldn't reach http://127\\.0\\.0\\.1:${port} \\(ECONNREFUSED\\)`));
  assert.doesNotMatch(e.stderr, /found no robots\.txt/);
});

await step('a site with nothing to map gets a clear message, not an empty file', async () => {
  const empty = http.createServer((req, res) => { res.writeHead(404); res.end(); });
  await new Promise(r => empty.listen(0, '127.0.0.1', r));
  try {
    await run(process.execPath, ['dist/cli.js', 'canaries', `http://127.0.0.1:${empty.address().port}`, '--out', join(dir, 'x.json')]);
    assert.fail('should have failed');
  } catch (e) {
    assert.match(e.stderr, /found no robots\.txt or sitemap/);
    assert.match(e.stderr, /--path \/api\/v1\/orders/);
  } finally { empty.close(); }
});

await step('the server loads EASYPOT_CANARIES_FILE and logs canary hits', async () => {
  const PORT = 39811;
  const log = join(dir, 'hits.jsonl');
  const env = { ...process.env, EASYPOT_CONFIG: join(dir, 'none.json'), EASYPOT_DECOYS_ONLY: 'true', EASYPOT_CANARIES_FILE: out, EASYPOT_PORT: String(PORT), EASYPOT_HOST: '127.0.0.1', EASYPOT_HEALTH_PORT: '0', EASYPOT_LOG_PATH: log };
  delete env.EASYPOT_UPSTREAM;
  const p = spawn(process.execPath, ['dist/index.js'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  cleanups.push(() => p.kill());
  let o = ''; p.stdout.on('data', d => { o += d; }); p.stderr.on('data', d => { o += d; });
  for (let i = 0; i < 50 && !o.includes('listening on port'); i++) await wait(100);
  assert.match(o, new RegExp(`${first.decoys.length + 6} decoy\\(s\\) active`), o);
  const r = await fetch(`http://127.0.0.1:${PORT}/api/v1/orders/export`);
  assert.equal(r.status, 401);
  assert.equal(r.headers.get('content-type'), 'application/json');
  await wait(200);
  assert.match(readFileSync(log, 'utf8'), /"decoy":"canary:\/api\/v1\/orders\/export"/);
  p.kill();
  writeFileSync(join(dir, 'bad.json'), '{"nope":1}');
  const bad = await run(process.execPath, ['dist/index.js'], { env: { ...env, EASYPOT_CANARIES_FILE: join(dir, 'bad.json') } }).catch(e => e);
  assert.match(bad.stderr, /has no "decoys" list/);
});

cleanups.forEach(f => f());
console.log(`\n${passed} passed`);
