#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { generateCanaries, normalizePath } from './canaries.js';
import { discover, keepUnused } from './discover.js';
import type { DecoyDef } from './types.js';

const HELP = `Usage: easypot canaries <your-site-url> [options]

Maps your site from its robots.txt and sitemap, then writes canaries: fake endpoints that
look like they belong to your site, for EasyPot to answer and log.

Options:
  --out <file>          Canary file to write (default: easypot-canaries.json)
  --nginx <file>        Also write nginx rules that send the canaries to EasyPot
  --path <path>         A real path you know about, e.g. an API route (repeatable)
  --paths-file <file>   Real paths, one per line (from your route list or access logs)
  --max <n>             At most this many canaries (default 40)
  --no-check            Don't check candidates against the live site first
  -h, --help            Show this help

Only run it against sites you own.`;

function fail(msg: string): never {
  console.error(`easypot: ${msg}`);
  process.exit(1);
}

function parse(argv: string[]) {
  const o = { site: '', out: 'easypot-canaries.json', nginx: '', paths: [] as string[], max: 40, check: true };
  const rest = [...argv];
  const value = (flag: string) => { const v = rest.shift(); if (!v || v.startsWith('--')) fail(`${flag} needs a value`); return v; };
  while (rest.length) {
    const a = rest.shift()!;
    if (a === '-h' || a === '--help') { console.log(HELP); process.exit(0); }
    else if (a === '--out') o.out = value(a);
    else if (a === '--nginx') o.nginx = value(a);
    else if (a === '--path') o.paths.push(value(a));
    else if (a === '--paths-file') {
      const f = value(a);
      if (!existsSync(f)) fail(`${f} doesn't exist`);
      o.paths.push(...readFileSync(f, 'utf8').split(/\r?\n/).map(l => l.trim()).filter(l => l.startsWith('/')));
    }
    else if (a === '--max') { o.max = Number(value(a)); if (!Number.isInteger(o.max) || o.max < 1) fail('--max must be a whole number above 0'); }
    else if (a === '--no-check') o.check = false;
    else if (a.startsWith('-')) fail(`unknown option ${a}\n\n${HELP}`);
    else if (!o.site) o.site = a;
    else fail(`unexpected argument ${a}`);
  }
  return o;
}

function nginxRules(site: string, decoys: DecoyDef[]): string {
  const block = (path: string) => `location = ${path} {
    proxy_pass http://easypot;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_connect_timeout 2s;
    error_page 502 503 504 = @easypot_canary_unavailable;
}`;
  return `# EasyPot canaries for ${site}, generated ${new Date().toISOString().slice(0, 10)} by \`easypot canaries\`.
# Include inside the same server {} block as easypot-decoys.conf. Uses the "easypot" upstream
# from easypot-upstream.conf. Exact-match locations, so they take priority over your other rules.

${decoys.map(d => block(d.paths[0]!)).join('\n\n')}

location @easypot_canary_unavailable {
    return 404;
}
`;
}

async function canaries(o: ReturnType<typeof parse>) {
  if (!o.site) fail(`which site? e.g. easypot canaries https://example.com\n\n${HELP}`);
  let url: URL;
  try { url = new URL(o.site); } catch { fail(`"${o.site}" isn't a URL, e.g. https://example.com`); }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') fail('the site must start with https:// or http://');
  const site = url.origin;

  console.log(`Mapping ${site} …`);
  const found = await discover(site);
  if (!found.reachable) {
    const behindProxy = !!(process.env.HTTPS_PROXY || process.env.https_proxy);
    fail(`couldn't reach ${site} (${found.error}). Check the address and that this machine can open it${behindProxy ? '. You are behind a proxy (HTTPS_PROXY is set): this needs Node 22.21 or later to use it' : ''}.`);
  }
  const real = [...new Set([...found.paths, ...o.paths.map(normalizePath)])];
  const from = [...found.sources, ...(o.paths.length ? [`${o.paths.length} path(s) you gave`] : [])];
  if (!real.length) {
    fail(`found no robots.txt or sitemap at ${site}. Give EasyPot some real paths to work from:\n  easypot canaries ${site} --path /api/v1/orders --path /dashboard\n  easypot canaries ${site} --paths-file routes.txt`);
  }
  console.log(`  ${real.length} real path(s) from ${from.join(', ')}`);

  // Generate spares, since the live check may rule some out.
  let decoys = generateCanaries(real, { max: o.max * 2 });
  if (o.check && decoys.length) {
    let previous = new Set<string>();
    if (existsSync(o.out)) {
      try { previous = new Set((JSON.parse(readFileSync(o.out, 'utf8')).decoys ?? []).flatMap((d: DecoyDef) => d.paths.map(p => p.toLowerCase()))); } catch { /* ignore */ }
    }
    console.log(`  checking ${decoys.length} candidate(s) against the live site …`);
    const { kept, dropped } = await keepUnused(site, decoys.map(d => d.paths[0]!), previous);
    if (!kept.length && dropped.length === decoys.length) {
      fail(`every candidate looked like a real page, or ${site} couldn't be reached. If the site is up, run again with --no-check.`);
    }
    const keep = new Set(kept);
    decoys = decoys.filter(d => keep.has(d.paths[0]!));
    if (dropped.length) console.log(`  left out ${dropped.length} that your site already answers: ${dropped.slice(0, 5).join(', ')}${dropped.length > 5 ? ', …' : ''}`);
  }
  decoys = decoys.slice(0, o.max);
  if (!decoys.length) fail('no canaries could be generated from those paths. Add API routes with --path.');

  writeFileSync(o.out, JSON.stringify({ generatedFrom: site, generatedAt: new Date().toISOString(), decoys }, null, 2) + '\n');
  console.log(`\n${decoys.length} canaries written to ${o.out}:`);
  for (const d of decoys.slice(0, 12)) console.log(`  ${d.paths[0]}`);
  if (decoys.length > 12) console.log(`  … and ${decoys.length - 12} more`);
  if (o.nginx) {
    writeFileSync(o.nginx, nginxRules(site, decoys));
    console.log(`\nnginx rules written to ${o.nginx}`);
  }
  console.log(`\nUse them:
  In your app:   easypot({ decoys: canaries.decoys })   (load ${o.out} as canaries)
  As a service:  mount ${o.out} and set EASYPOT_CANARIES_FILE to its path${o.nginx ? `\n  nginx:         include ${o.nginx} next to easypot-decoys.conf` : ''}`);
}

// Node's fetch ignores HTTPS_PROXY unless NODE_USE_ENV_PROXY is set (Node 22.21+). Behind a proxy,
// run again with it on, so mapping works on corporate networks without extra steps.
if ((process.env.HTTPS_PROXY || process.env.https_proxy) && !process.env.NODE_USE_ENV_PROXY) {
  const { spawnSync } = await import('node:child_process');
  const r = spawnSync(process.execPath, ['--disable-warning=UNDICI-EHPA', ...process.execArgv, ...process.argv.slice(1)], { stdio: 'inherit', env: { ...process.env, NODE_USE_ENV_PROXY: '1' } });
  process.exit(r.status ?? 1);
}

const [command, ...args] = process.argv.slice(2);
if (!command || command === '-h' || command === '--help') { console.log(HELP); process.exit(0); }
if (command !== 'canaries') fail(`unknown command "${command}"\n\n${HELP}`);
canaries(parse(args)).catch(err => fail((err as Error).message));
