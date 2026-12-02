import http from 'node:http';
import https from 'node:https';
import type { DecoyDef } from './types.js';
import type { DecoyRouter } from './decoys.js';

type Answer = { status: number; len: number } | null;

function get(base: URL, path: string): Promise<Answer> {
  const lib = base.protocol === 'https:' ? https : http;
  return new Promise(resolve => {
    const r = lib.request(new URL(path, base), { method: 'GET', timeout: 5000, headers: { 'user-agent': 'easypot-startup-check' } }, res => {
      let len = 0;
      res.on('data', c => { len += c.length; });
      res.on('end', () => resolve({ status: res.statusCode ?? 0, len }));
    });
    r.on('error', () => resolve(null));
    r.on('timeout', () => { r.destroy(); resolve(null); });
    r.end();
  });
}

/**
 * Built-in decoys must never hide a real page: a WordPress site has a real /wp-login.php, many apps
 * have a real /admin. EasyPot asks your app for each built-in decoy path and switches the decoy off
 * wherever the app answers with a real page. A path answered the same way as one that can't exist
 * (a "soft 404", common in single-page apps) is not a real page.
 *
 * It fails safe: the fake login pages, the decoys most likely to share a path with a real page, stay
 * off until the check has run. If your app can't be reached yet (it's still starting, DNS hiccup),
 * the check keeps retrying in the background, and re-runs every few hours to catch pages added later.
 * File decoys (.env, .git, …) are served from the start: no real site serves those publicly.
 */
export function guardRealPages(upstream: string, builtins: DecoyDef[], router: DecoyRouter,
  timing = { fastRetryMs: 2000, fastForMs: 30_000, slowRetryMs: 30_000, recheckMs: 6 * 3_600_000 }): void {
  const base = new URL(upstream);
  const isLogin = (d: DecoyDef) => d.id === 'admin-login';
  const logins = builtins.filter(isLogin).flatMap(d => d.paths);
  for (const d of builtins.filter(isLogin)) for (const p of d.paths) router.disablePath(p, d);

  const started = Date.now();
  let warned = false;
  let checkedOnce = false;
  const run = async (): Promise<void> => {
    const baseline = await get(base, `/easypot-startup-check-${Date.now().toString(36)}`);
    if (!baseline) {
      if (!checkedOnce && !warned) {
        warned = true;
        console.warn(`[easypot] can't reach ${upstream} yet to check built-in decoys against real pages; the fake login pages (${logins.join(', ')}) stay off until it can, retrying`);
      }
      const delay = checkedOnce ? timing.recheckMs : Date.now() - started < timing.fastForMs ? timing.fastRetryMs : timing.slowRetryMs;
      setTimeout(() => void run(), delay).unref();
      return;
    }
    const real: string[] = [];
    const on: string[] = [];
    for (const d of builtins) {
      for (const path of d.paths) {
        if (path.endsWith('*')) continue;
        const r = await get(base, path);
        const isReal = !!r && r.status < 400 && !(r.status === baseline.status && Math.abs(r.len - baseline.len) < 64);
        if (isReal) { router.disablePath(path, d); real.push(path); }
        else if (r) { router.enablePath(path, d); if (isLogin(d)) on.push(path); }
        else router.disablePath(path, d);   // no answer for this path: leave it alone until the next check
      }
    }
    if (!checkedOnce || real.length) {
      console.log(`[easypot] checked ${upstream}: ${real.length ? `${real.length} built-in decoy path(s) are real pages on your site and were left alone: ${real.join(', ')}` : 'no built-in decoy covers a real page'}${on.length ? `; fake login pages on: ${on.join(', ')}` : ''}`);
    }
    checkedOnce = true;
    setTimeout(() => void run(), timing.recheckMs).unref();
  };
  void run();
}
