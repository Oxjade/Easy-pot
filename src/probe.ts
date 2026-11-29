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
 * Built-in decoys must never hide a real page: a WordPress site has a real /wp-login.php, many
 * apps have a real /admin. At startup, ask the upstream for each built-in decoy path and switch the
 * decoy off wherever the app answers with a real page. A path that gets the same answer as one
 * that can't exist (a "soft 404", common in single-page apps) is not a real page.
 *
 * Waits up to waitMs for the upstream to come up, since in Docker Compose it often starts later.
 */
export async function skipRealPages(upstream: string, builtins: DecoyDef[], router: DecoyRouter, waitMs = 30_000): Promise<void> {
  const base = new URL(upstream);
  const missing = `/easypot-startup-check-${Date.now().toString(36)}`;
  let baseline: Answer = null;
  const deadline = Date.now() + waitMs;
  while (!(baseline = await get(base, missing)) && Date.now() < deadline) await new Promise(r => setTimeout(r, 2000));
  if (!baseline) {
    console.warn(`[easypot] couldn't reach ${upstream} at startup, so built-in decoys weren't checked against real pages; set "exclude" for any real page they cover`);
    return;
  }
  const real: string[] = [];
  for (const d of builtins) {
    for (const path of d.paths) {
      if (path.endsWith('*')) continue;
      const r = await get(base, path);
      if (!r || r.status >= 400) continue;
      const soft404 = r.status === baseline.status && Math.abs(r.len - baseline.len) < 64;
      if (!soft404) { router.disablePath(path, d); real.push(path); }
    }
  }
  if (real.length) console.log(`[easypot] ${real.length} built-in decoy path(s) are real pages on your site and were left alone: ${real.join(', ')}`);
}
