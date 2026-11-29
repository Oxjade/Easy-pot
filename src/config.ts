import { readFileSync, existsSync, statSync } from 'node:fs';
import type { DecoyDef } from './types.js';

export interface Config {
  listen: { host: string; port: number };
  /** Your real app. Everything that isn't a decoy path is forwarded here unchanged. */
  upstream: string;
  /** Rewrite the Host header to match upstream instead of passing through the one the client sent. */
  preserveHost: boolean;
  /** How many reverse proxies in front of EasyPot are trusted to append to X-Forwarded-For. */
  trustProxy: boolean | number;
  /** Where every decoy hit is appended as a JSON line. Empty disables logging. */
  logPath: string;
  /** Ship with half a dozen common decoys (.env, .git/config, an admin login, a database backup) already defined. */
  useBuiltinDecoys: boolean;
  /** Your own decoy endpoints, on top of (or instead of) the built-in ones. */
  decoys: DecoyDef[];
  /** A plain health endpoint for load balancers and Docker, with no other data. Set host/port to disable. */
  health: { host: string; port: number };
}

export class ConfigError extends Error {}

const defaults: Config = {
  listen: { host: '0.0.0.0', port: 8080 },
  upstream: 'http://127.0.0.1:3000',
  preserveHost: false,
  trustProxy: false,
  logPath: './easypot-hits.jsonl',
  useBuiltinDecoys: true,
  decoys: [],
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
  if (env.EASYPOT_PORT) cfg.listen.port = Number(env.EASYPOT_PORT);
  if (env.EASYPOT_HOST) cfg.listen.host = env.EASYPOT_HOST;
  if (env.EASYPOT_TRUST_PROXY) cfg.trustProxy = /^\d+$/.test(env.EASYPOT_TRUST_PROXY) ? Number(env.EASYPOT_TRUST_PROXY) : env.EASYPOT_TRUST_PROXY === 'true';
  if (env.EASYPOT_LOG_PATH) cfg.logPath = env.EASYPOT_LOG_PATH;
  if (env.EASYPOT_HEALTH_PORT) cfg.health.port = Number(env.EASYPOT_HEALTH_PORT);
  if (env.EASYPOT_HEALTH_HOST) cfg.health.host = env.EASYPOT_HEALTH_HOST;

  for (const d of cfg.decoys) {
    if (!d.id || !Array.isArray(d.paths) || !d.paths.length || typeof d.body !== 'string') {
      throw new ConfigError(`every entry in "decoys" needs an "id", a non-empty "paths" array and a "body" string: ${JSON.stringify(d)}`);
    }
  }
  try { new URL(cfg.upstream); } catch { throw new ConfigError(`upstream "${cfg.upstream}" is not a URL, e.g. http://127.0.0.1:3000`); }
  return cfg;
}
