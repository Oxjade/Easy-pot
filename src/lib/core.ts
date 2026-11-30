import { DecoyRouter, builtinDecoys } from '../decoys.js';
import type { DecoyDef, Hit } from '../types.js';

export interface EasyPotOptions {
  /** Also answer /admin, /wp-admin and /wp-login.php with a fake login page. Off by default, since many apps have a real /admin. */
  logins?: boolean;
  /** Your own decoys, added to the built-in ones. */
  decoys?: DecoyDef[];
  /** Set to false to serve only your own decoys. */
  builtins?: boolean;
  /** Paths that must never be answered with a decoy (exact, case-insensitive). */
  exclude?: string[];
  /** Called once per decoy hit. Default: one JSON line on the console, tagged "source":"easypot". */
  onHit?: (hit: Hit) => void;
}

export interface DecoyAnswer { status: number; headers: Record<string, string>; body: string }

/** Builds the matcher shared by the Node middleware and the web handler. */
export function createMatcher(opts: EasyPotOptions = {}) {
  for (const d of opts.decoys ?? []) {
    if (!d || !d.id || !Array.isArray(d.paths) || !d.paths.length || typeof d.body !== 'string') {
      throw new TypeError(`easypot: every decoy needs an "id", a non-empty "paths" array and a "body" string: ${JSON.stringify(d)}`);
    }
  }
  const builtins = opts.builtins === false ? [] : builtinDecoys().filter(d => opts.logins || d.id !== 'admin-login');
  const router = new DecoyRouter([...builtins, ...(opts.decoys ?? [])], opts.exclude ?? []);
  const onHit = opts.onHit ?? ((hit: Hit) => console.log(JSON.stringify({ source: 'easypot', ...hit })));

  return function match(method: string, path: string, ip: () => string, ua: string): DecoyAnswer | undefined {
    const ts = Date.now();
    const m = router.match({ ts, method, url: path, path, ip: '', ua });
    if (!m) return undefined;
    try {
      onHit({ ts: new Date(ts).toISOString(), ip: ip(), method, path, decoy: m.decoy.id, user_agent: ua });
    } catch { /* a logging problem must never break the app's response */ }
    return {
      status: m.decoy.status ?? 200,
      headers: { 'content-type': m.decoy.contentType ?? 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...m.decoy.headers },
      body: m.decoy.body,
    };
  };
}
