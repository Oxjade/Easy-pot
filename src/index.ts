import http from 'node:http';
import https from 'node:https';
import { ConfigError, loadConfig } from './config.js';
import { Store } from './store.js';
import { Engine } from './engine.js';
import { Detectors } from './detectors.js';
import { Honeytokens } from './honeytokens.js';
import { BUILTIN_DECOYS, DecoyRouter, cveAdvertising, loadCvePack } from './decoys/index.js';
import { Proxy } from './proxy.js';
import { startAdmin } from './admin/server.js';
import { wireOutputs } from './integrations/outputs.js';
import { SessionReporter } from './integrations/sessions.js';
import { Runs } from './playground/runs.js';
import { startPlayground } from './playground/server.js';
import { startTarget } from './playground/target.js';

/**
 * Before enabling decoys, make sure none of them shadow a real page on the protected site.
 * Compares each decoy path against how the upstream answers a path that can't exist (soft-404 aware).
 */
async function probeUpstream(upstream: string, router: DecoyRouter): Promise<void> {
  const base = new URL(upstream);
  const lib = base.protocol === 'https:' ? https : http;
  const get = (path: string) => new Promise<{ status: number; len: number } | null>(resolve => {
    const r = lib.request(new URL(path, base), { method: 'GET', timeout: 4000, headers: { 'user-agent': 'easypot-probe' } }, res => {
      let len = 0;
      res.on('data', c => { len += c.length; });
      res.on('end', () => resolve({ status: res.statusCode ?? 0, len }));
    });
    r.on('error', () => resolve(null));
    r.on('timeout', () => { r.destroy(); resolve(null); });
    r.end();
  });
  const baseline = await get(`/easypot-probe-${Date.now().toString(36)}-does-not-exist`);
  if (!baseline) { console.warn('[easypot] upstream unreachable at startup; skipping decoy collision probe'); return; }
  const disabled: string[] = [];
  for (const path of router.probePaths()) {
    const r = await get(path);
    if (!r || r.status === 404 || r.status === 410) continue;
    const softNotFound = r.status === baseline.status && Math.abs(r.len - baseline.len) < 64;
    if (r.status >= 200 && r.status < 400 && !softNotFound) { router.disablePath(path); disabled.push(path); }
  }
  if (disabled.length) console.warn(`[easypot] ${disabled.length} decoy path(s) exist on the real site and were disabled: ${disabled.join(', ')}`);
}

/**
 * Works out which decoys fit the protected site from how its home page answers, so pointing
 * EasyPot at a site needs no configuration. Falls back to generic decoys if it can't tell.
 */
async function detectStack(upstream: string, extra: string[]): Promise<string[]> {
  const found = new Set(['generic', ...extra]);
  try {
    const r = await fetch(upstream, { signal: AbortSignal.timeout(4000), headers: { 'user-agent': 'easypot-probe' }, redirect: 'follow' });
    const body = (await r.text()).slice(0, 300_000);
    const h = (k: string) => (r.headers.get(k) ?? '').toLowerCase();
    const cookies = h('set-cookie');
    if (/wp-content|wp-includes|wp-json/.test(body)) found.add('wordpress').add('php');
    if (/\/_next\/|__NEXT_DATA__|self\.__next_f/.test(body) || h('x-powered-by').includes('next.js')) found.add('nextjs').add('node');
    if (/laravel_session|xsrf-token/.test(cookies)) found.add('laravel').add('php');
    if (h('x-powered-by').includes('php') || /phpsessid/.test(cookies)) found.add('php');
    if (h('x-powered-by').includes('express') || /connect\.sid/.test(cookies)) found.add('node');
    if (/jsessionid/.test(cookies) || /whitelabel error page/i.test(body)) found.add('spring');
  } catch { console.warn('[easypot] could not reach the upstream to detect its stack; using generic decoys'); }
  return [...found];
}

async function main(): Promise<void> {
  const cfg = loadConfig();
  // Playground mode: a public attack range. Agents attack a built-in fake app, never a real site.
  // Decoy host: `upstream: "builtin"` serves a fake app, so any hostname pointed here is a pure honeypot.
  const builtin = cfg.upstream === 'builtin' || (cfg.playground.enabled && cfg.playground.builtinTarget);
  const target = builtin || cfg.decoyHosts.length ? await startTarget(cfg.siteName) : null;
  // A fake app has nothing to protect from an outside scanner, so it advertises vulnerable versions by default.
  const decoyBanners = cfg.decoys.advertise.length ? cfg.decoys.advertise : ['CVE-2021-41773', 'CVE-2025-29927'];
  if (builtin && target) {
    cfg.upstream = target.url;
    cfg.decoys.advertise = decoyBanners;
  }
  if (cfg.stack.includes('auto')) cfg.stack = await detectStack(cfg.upstream, cfg.stack.filter(s => s !== 'auto'));
  if (cfg.playground.enabled && !cfg.trustProxy) console.warn('[easypot] playground: trustProxy is off, so every visitor behind your load balancer shares one address');
  const store = new Store(cfg.dataDir);
  const engine = new Engine(cfg, store);
  const detectors = new Detectors();
  const tokens = new Honeytokens(store, cfg.siteName);
  const sessions = new SessionReporter(cfg, engine, tokens);
  const decoys = new DecoyRouter([...BUILTIN_DECOYS, ...loadCvePack(cfg.decoys.cvePack)], cfg.stack, cfg.decoys.exclude);
  wireOutputs(cfg, engine);

  if (cfg.decoys.enabled && cfg.decoys.probeUpstream) await probeUpstream(cfg.upstream, decoys);

  const advertise = cveAdvertising(cfg.decoys.cvePack, cfg.decoys.advertise);
  const decoyHost = target && cfg.decoyHosts.length ? { url: target.url, advertise: cveAdvertising(cfg.decoys.cvePack, decoyBanners) } : undefined;
  const proxy = new Proxy({ cfg, engine, detectors, tokens, decoys, store, advertise, decoyHost });
  const server = http.createServer({ requestTimeout: 120_000, headersTimeout: 30_000 }, proxy.handler);
  server.on('upgrade', proxy.upgradeHandler);
  server.listen(cfg.listen.port, cfg.listen.host, () => {
    console.log(`[easypot] protecting ${cfg.upstream} on http://${cfg.listen.host}:${cfg.listen.port}`);
    console.log(`[easypot] ${decoys.all.length} decoys active (${decoys.all.filter(d => d.category === 'cve').length} CVE), stacks: ${cfg.stack.join(', ')}`);
    if (decoyHost) console.log(`[easypot] decoy hosts (built-in fake app): ${cfg.decoyHosts.join(', ')}`);
    if (advertise.ids.length) console.log(`[easypot] advertising vulnerable versions for ${advertise.ids.join(', ')}`);
  });
  const admin = startAdmin({ cfg, engine, store, decoys, startedAt: Date.now() });
  const playground = cfg.playground.enabled
    ? startPlayground(cfg, new Runs(engine, tokens, cfg.playground))
    : null;

  const prune = setInterval(() => store.prune(cfg.retentionDays), 3_600_000);
  prune.unref();

  const shutdown = () => {
    console.log('[easypot] shutting down');
    sessions.flushAll();
    server.close();
    admin.close();
    playground?.close();
    target?.close();
    store.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch(err => {
  if (err instanceof ConfigError) console.error(`[easypot] config error: ${err.message}`);
  else console.error('[easypot] fatal:', err);
  process.exit(1);
});
