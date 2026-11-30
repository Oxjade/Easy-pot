import { readFileSync, existsSync, statSync } from 'node:fs';
import type { DecoyDef } from './types.js';

export interface Config {
  listen: { host: string; port: number };
  /** Your real app. Everything that isn't a decoy path is forwarded here unchanged. */
  upstream: string;
  /**
   * Decoys-only mode: EasyPot sits beside your existing proxy or load balancer, which sends it only
   * the decoy paths. Nothing is forwarded, no upstream is needed, and any other path gets a 404.
   */
  decoysOnly: boolean;
  /** Rewrite the Host header to match upstream instead of passing through the one the client sent. */
  preserveHost: boolean;
  /** How many reverse proxies in front of EasyPot are trusted to append to X-Forwarded-For. */
  trustProxy: boolean | number;
  /** Where every decoy hit is appended as a JSON line. "-" writes to standard output; empty disables logging. */
  logPath: string;
  /** When the hit log passes this size it is moved to <logPath>.1 (replacing any older one) and a new file is started. 0 disables rotation. */
  logMaxBytes: number;
  /** Ship with half a dozen common decoys (.env, .git/config, an admin login, a database backup) already defined. */
  useBuiltinDecoys: boolean;
  /** Your own decoy endpoints, on top of (or instead of) the built-in ones. */
  decoys: DecoyDef[];
  /** A canary file written by `easypot canaries`; its decoys are added to the others. */
  canariesFile: string;
  /** Paths that must always reach your app, never a decoy, e.g. a real "/admin". */
  exclude: string[];
  /** At startup, switch off any built-in decoy whose path is a real page on your app. */
  checkRealPages: boolean;
  /** A plain health endpoint for load balancers and Docker, with no other data. Set host/port to disable. */
  health: { host: string; port: number };
}

export class ConfigError extends Error {}

const defaults: Config = {
  listen: { host: '0.0.0.0', port: 8080 },
  upstream: '',
  decoysOnly: false,
  preserveHost: false,
  trustProxy: false,
  logPath: './easypot-hits.jsonl',
  logMaxBytes: 50 * 1024 * 1024,
  useBuiltinDecoys: true,
  decoys: [],
  canariesFile: '',
  exclude: [],
  checkRealPages: true,
  health: { host: '127.0.0.1', port: 8081 },
};

function merge<T>(base: T, patch: unknown): T {
  if (typeof patch !== 'object' || patch === null || Array.isArray(patch)) return (patch ?? base) as T;
  const out: Record<string, unknown> = { ...(base as Record<string, unknown>) };
  for (const [k, v] of Object.entries(patch as Record<string, unknown>)) {
    out[k] = k in out && typeof out[k] === 'object' && !Array.isArray(out[k]) ? merge(out[k], v) : v;
  }
  return out as T;
}

export function loadConfig(path = process.env.EASYPOT_CONFIG ?? './easypot.config.json'): Config {
  let fileCfg: unknown = {};
  if (existsSync(path)) {
    if (statSync(path).isDirectory()) {
      throw new ConfigError(`${path} is a directory, not a config file. Copy easypot.config.example.json to easypot.config.json first.`);
    }
    try { fileCfg = JSON.parse(readFileSync(path, 'utf8')); }
    catch (e) { throw new ConfigError(`${path} is not valid JSON: ${(e as Error).message}`); }
  }
  const cfg = merge(defaults, fileCfg);

  const env = process.env;
  if (env.EASYPOT_UPSTREAM) cfg.upstream = env.EASYPOT_UPSTREAM;
  if (env.EASYPOT_DECOYS_ONLY) cfg.decoysOnly = env.EASYPOT_DECOYS_ONLY === 'true';
  if (env.EASYPOT_PORT) cfg.listen.port = Number(env.EASYPOT_PORT);
  if (env.EASYPOT_HOST) cfg.listen.host = env.EASYPOT_HOST;
  if (env.EASYPOT_TRUST_PROXY) cfg.trustProxy = /^\d+$/.test(env.EASYPOT_TRUST_PROXY) ? Number(env.EASYPOT_TRUST_PROXY) : env.EASYPOT_TRUST_PROXY === 'true';
  if (env.EASYPOT_LOG_PATH) cfg.logPath = env.EASYPOT_LOG_PATH;
  if (env.EASYPOT_LOG_MAX_MB) cfg.logMaxBytes = Number(env.EASYPOT_LOG_MAX_MB) * 1024 * 1024;
  if (env.EASYPOT_HEALTH_PORT) cfg.health.port = Number(env.EASYPOT_HEALTH_PORT);
  if (env.EASYPOT_HEALTH_HOST) cfg.health.host = env.EASYPOT_HEALTH_HOST;
  if (env.EASYPOT_CANARIES_FILE) cfg.canariesFile = env.EASYPOT_CANARIES_FILE;
  if (env.EASYPOT_EXCLUDE) cfg.exclude = env.EASYPOT_EXCLUDE.split(',').map(s => s.trim()).filter(Boolean);

  if (cfg.canariesFile) {
    if (!existsSync(cfg.canariesFile)) throw new ConfigError(`canary file ${cfg.canariesFile} doesn't exist: create it with \`easypot canaries https://your-site\``);
    let parsed: { decoys?: unknown };
    try { parsed = JSON.parse(readFileSync(cfg.canariesFile, 'utf8')); } catch (e) { throw new ConfigError(`${cfg.canariesFile} is not valid JSON: ${(e as Error).message}`); }
    if (!Array.isArray(parsed.decoys)) throw new ConfigError(`${cfg.canariesFile} has no "decoys" list: create it with \`easypot canaries https://your-site\``);
    cfg.decoys = [...cfg.decoys, ...(parsed.decoys as DecoyDef[])];
  }
  for (const d of cfg.decoys) {
    if (!d.id || !Array.isArray(d.paths) || !d.paths.length || typeof d.body !== 'string') {
      throw new ConfigError(`every entry in "decoys" needs an "id", a non-empty "paths" array and a "body" string: ${JSON.stringify(d)}`);
    }
  }
  if (cfg.decoysOnly) {
    if (cfg.upstream) throw new ConfigError('decoys-only mode never forwards traffic, so remove EASYPOT_UPSTREAM (or "upstream"), or turn decoys-only off');
    return cfg;
  }
  if (!cfg.upstream) throw new ConfigError('no upstream set: point EasyPot at your app with EASYPOT_UPSTREAM, or set EASYPOT_DECOYS_ONLY=true if your existing proxy will send it only the decoy paths');
  let u: URL;
  try { u = new URL(cfg.upstream); } catch { throw new ConfigError(`upstream "${cfg.upstream}" is not a URL, e.g. http://app:3000`); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new ConfigError(`upstream must start with http:// or https://, got "${cfg.upstream}"`);
  return cfg;
}
