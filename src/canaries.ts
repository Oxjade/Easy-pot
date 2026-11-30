import type { DecoyDef } from './types.js';

/**
 * Canaries: fake endpoints that look like they belong to *your* site, generated from its real
 * paths. /api/v1/orders gets /api/v1/admin/orders, /api/internal/orders, /api/v1/orders/export…
 * No page links to them, so nobody but someone enumerating your site ever requests one.
 *
 * Pure and dependency-free: runs in Node, edge runtimes and the CLI alike.
 */

const ASSET = /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|txt|xml|gz|zip|json)$/i;
const ID = /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{22,})$/i;
const VERSION = /^v(\d+)$/i;
const SCRIPT_EXT = /\.(?:php|aspx?|jsp|cgi|pl|py|rb|cfm|html?)$/i;

export type CanaryKind = 'api' | 'backup' | 'page';
export interface CanaryOptions {
  /** At most this many canaries in total (default 40). */
  max?: number;
  /** At most this many per real endpoint or section (default 4). */
  perSeed?: number;
}

/** Path only, no query, no trailing slash (except "/"), "%xx" decoded where safe. */
export function normalizePath(raw: string): string {
  let p = raw.split(/[?#]/)[0] || '/';
  try { p = decodeURI(p); } catch { /* keep as is */ }
  p = p.replace(/\/{2,}/g, '/');
  if (!p.startsWith('/')) p = '/' + p;
  if (p.length > 1) p = p.replace(/\/+$/, '');
  return p;
}

const segs = (p: string) => p.split('/').filter(Boolean);

/** Rand helpers on Web Crypto, so this runs everywhere. */
const rand = (n: number) => Array.from(globalThis.crypto.getRandomValues(new Uint8Array(n)), b => 'abcdefghjkmnpqrstuvwxyz23456789'[b % 31]).join('');

interface Seed { kind: CanaryKind; base: string }

/** Turns raw discovered paths into the endpoints, files and sections that canaries are built around. */
function seedsOf(paths: string[]): Seed[] {
  const seeds = new Map<string, Seed>();
  for (const raw of paths) {
    const p = normalizePath(raw);
    if (p === '/' || ASSET.test(p)) continue;
    const parts = segs(p);
    const isApi = parts.some(s => /^(?:api|graphql|rest)$/i.test(s) || VERSION.test(s));
    if (isApi) {
      // /api/v1/users/123/orders -> /api/v1/users ; ids end the resource
      const kept: string[] = [];
      for (const s of parts) { if (ID.test(s)) break; kept.push(s); }
      const base = '/' + kept.join('/');
      if (kept.length && !/^(?:api|graphql|rest)$/i.test(kept[kept.length - 1]!) && !VERSION.test(kept[kept.length - 1]!)) {
        seeds.set(`api:${base.toLowerCase()}`, { kind: 'api', base });
      }
    } else if (SCRIPT_EXT.test(parts[parts.length - 1] ?? '')) {
      seeds.set(`backup:${p.toLowerCase()}`, { kind: 'backup', base: p });
    } else {
      // Pages collapse to their top-level section: 5,000 blog posts make one "/blog" seed.
      const section = '/' + parts[0];
      if (!ID.test(parts[0]!)) seeds.set(`page:${section.toLowerCase()}`, { kind: 'page', base: section });
    }
  }
  const order: Record<CanaryKind, number> = { api: 0, backup: 1, page: 2 };
  return [...seeds.values()].sort((a, b) => order[a.kind] - order[b.kind] || a.base.localeCompare(b.base));
}

function candidates(seed: Seed): string[] {
  const parts = segs(seed.base);
  if (seed.kind === 'api') {
    const out: string[] = [];
    const vi = parts.findIndex(s => VERSION.test(s));
    const ai = parts.findIndex(s => /^(?:api|graphql|rest)$/i.test(s));
    const head = vi >= 0 ? parts.slice(0, vi + 1) : ai >= 0 ? parts.slice(0, ai + 1) : [];
    const tail = parts.slice(head.length);
    const join = (...p: string[][]) => '/' + p.flat().join('/');
    out.push(join(head, ['admin'], tail));
    if (ai >= 0) out.push(join(parts.slice(0, ai + 1), ['internal'], tail));
    out.push(join(parts, ['export']));
    if (vi >= 0) {
      const n = Number(VERSION.exec(parts[vi]!)![1]);
      const other = n === 0 ? 1 : n - 1;   // an older version, or v1 next to a v0
      out.push(join(parts.slice(0, vi), [`v${other}`], tail));
    }
    out.push(join(parts, ['all']));
    return out;
  }
  if (seed.kind === 'backup') return [`${seed.base}.bak`, `${seed.base}.old`, `${seed.base}~`, `${seed.base}.save`];
  return [`${seed.base}-staging`, `${seed.base}-old`, `${seed.base}/admin`, `${seed.base}/debug`];
}

function canaryResponse(kind: CanaryKind, path: string): Pick<DecoyDef, 'status' | 'contentType' | 'body'> {
  if (kind === 'api') {
    return { status: 401, contentType: 'application/json', body: JSON.stringify({ error: 'unauthorized', message: 'Missing or invalid credentials' }) };
  }
  if (kind === 'backup') {
    const pass = rand(14);
    const body = /\.php/i.test(path)
      ? `<?php\n// ${path.replace(/^.*\//, '').replace(/(\.bak|\.old|~|\.save)$/, '')} (backup)\n$db_host = 'db-prod.internal';\n$db_name = 'app_prod';\n$db_user = 'app';\n$db_pass = '${pass}';\n$debug = false;\n`
      : `# backup ${path}\nDB_HOST=db-prod.internal\nDB_USER=app\nDB_PASSWORD=${pass}\n`;
    return { status: 200, contentType: 'text/plain; charset=utf-8', body };
  }
  return {
    status: 403, contentType: 'text/html; charset=utf-8',
    body: '<!DOCTYPE html><html><head><meta charset="utf-8"><title>403 Forbidden</title></head><body><h1>Forbidden</h1><p>You don\'t have permission to access this resource.</p></body></html>',
  };
}

/**
 * Builds canaries around the given real paths. A canary never equals a real path, and never
 * sits on a path that has real paths underneath it.
 */
export function generateCanaries(realPaths: string[], opts: CanaryOptions = {}): DecoyDef[] {
  const max = opts.max ?? 40;
  const perSeed = opts.perSeed ?? 4;
  const real = realPaths.map(p => normalizePath(p).toLowerCase());
  const realSet = new Set(real);
  const clashes = (c: string) => realSet.has(c) || real.some(r => r.startsWith(c + '/'));
  const out: DecoyDef[] = [];
  const taken = new Set<string>();
  for (const seed of seedsOf(realPaths)) {
    let n = 0;
    for (const c of candidates(seed)) {
      const key = c.toLowerCase();
      if (n >= perSeed || out.length >= max) break;
      if (taken.has(key) || clashes(key)) continue;
      taken.add(key);
      out.push({ id: `canary:${c}`, paths: [c], ...canaryResponse(seed.kind, c) });
      n++;
    }
    if (out.length >= max) break;
  }
  return out;
}
