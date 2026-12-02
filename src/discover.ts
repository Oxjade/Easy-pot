import { gunzipSync } from 'node:zlib';

/**
 * Finds your site's real paths from what it publishes about itself: robots.txt (its Allow and
 * Disallow rules and Sitemap lines) and its sitemaps, including sitemap indexes and gzipped ones.
 * Only paths on the same site are kept. Node only: used by the CLI, never at request time.
 */

const UA = 'easypot-canaries (+https://github.com/Oxjade/Easy-pot)';
const MAX_SITEMAPS = 25;
const MAX_URLS = 50_000;

export interface Discovery { paths: string[]; sources: string[]; sitemaps: number; reachable: boolean; error?: string }

let lastError = '';
async function get(url: string): Promise<{ status: number; body: string } | null> {
  try {
    const r = await fetch(url, { headers: { 'user-agent': UA }, redirect: 'follow', signal: AbortSignal.timeout(15_000) });
    const buf = Buffer.from(await r.arrayBuffer());
    const gz = buf[0] === 0x1f && buf[1] === 0x8b;
    return { status: r.status, body: (gz ? gunzipSync(buf) : buf).toString('utf8') };
  } catch (e) {
    const err = e as Error & { cause?: { code?: string; message?: string } };
    lastError = err.cause?.code ?? err.cause?.message ?? err.message;
    return null;
  }
}

const sameSite = (a: URL, b: URL) => a.hostname.replace(/^www\./, '') === b.hostname.replace(/^www\./, '');

export async function discover(site: string): Promise<Discovery> {
  const base = new URL(site);
  const paths = new Set<string>();
  const sources: string[] = [];
  const sitemapQueue: string[] = [];

  lastError = '';
  const robots = await get(new URL('/robots.txt', base).href);
  let reachable = robots !== null;
  if (robots && robots.status === 200 && !/<html/i.test(robots.body)) {
    sources.push('robots.txt');
    for (const line of robots.body.split(/\r?\n/)) {
      const m = /^\s*(allow|disallow|sitemap)\s*:\s*(\S+)/i.exec(line);
      if (!m) continue;
      if (m[1]!.toLowerCase() === 'sitemap') { sitemapQueue.push(m[2]!); continue; }
      // Robots patterns: keep the literal part before any wildcard.
      const p = m[2]!.split(/[*$]/)[0]!;
      if (p.startsWith('/') && p.length > 1) paths.add(p);
    }
  }
  if (!sitemapQueue.length) sitemapQueue.push(new URL('/sitemap.xml', base).href);

  const seen = new Set<string>();
  let sitemaps = 0;
  while (sitemapQueue.length && seen.size < MAX_SITEMAPS && paths.size < MAX_URLS) {
    const url = sitemapQueue.shift()!;
    if (seen.has(url)) continue;
    seen.add(url);
    const r = await get(url);
    if (r) reachable = true;
    if (!r || r.status !== 200 || !/<(urlset|sitemapindex)/i.test(r.body)) continue;
    const isIndex = /<sitemapindex/i.test(r.body);
    if (!isIndex) sitemaps++;
    for (const m of r.body.matchAll(/<loc>\s*(?:<!\[CDATA\[)?\s*([^<\]\s]+)/gi)) {
      let u: URL;
      try { u = new URL(m[1]!.replace(/&amp;/g, '&')); } catch { continue; }
      if (!sameSite(u, base)) continue;
      if (isIndex) sitemapQueue.push(u.href);
      else if (paths.size < MAX_URLS) paths.add(u.pathname);
    }
  }
  if (sitemaps) sources.push(sitemaps === 1 ? 'sitemap' : `${sitemaps} sitemaps`);
  return { paths: [...paths], sources, sitemaps, reachable, error: reachable ? undefined : lastError || 'no response' };
}

/**
 * Asks the live site for each candidate and keeps only the ones it answers exactly like a path that
 * can't exist. Anything else (a 200, a redirect, a 401) might be a real, unlisted route.
 */
export async function keepUnused(site: string, candidates: string[], keepWithoutProbe: Set<string> = new Set()): Promise<{ kept: string[]; dropped: string[] }> {
  const base = new URL(site);
  const fingerprint = async (path: string) => {
    try {
      const r = await fetch(new URL(path, base), { headers: { 'user-agent': UA }, redirect: 'manual', signal: AbortSignal.timeout(10_000) });
      const len = (await r.arrayBuffer()).byteLength;
      return { status: r.status, len };
    } catch { return null; }
  };
  const missing = await fingerprint(`/easypot-check-${Date.now().toString(36)}-does-not-exist`);
  const kept: string[] = [];
  const dropped: string[] = [];
  const queue = [...candidates];
  const worker = async () => {
    for (let c = queue.shift(); c !== undefined; c = queue.shift()) {
      if (keepWithoutProbe.has(c.toLowerCase())) { kept.push(c); continue; }
      const r = await fingerprint(c);
      const looksMissing = !!r && !!missing && (r.status === 404 || r.status === 410 ||
        (r.status === missing.status && Math.abs(r.len - missing.len) < 64));
      (looksMissing ? kept : dropped).push(c);
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);
  return { kept, dropped };
}
