import type { IncomingMessage, ServerResponse } from 'node:http';
import { clientIp } from '../util.js';
import { createMatcher, type EasyPotOptions } from './core.js';

export type { EasyPotOptions } from './core.js';
export type { DecoyDef, Hit } from '../types.js';

export interface NodeOptions extends EasyPotOptions {
  /**
   * How many proxies in front of your app append to X-Forwarded-For. Leave unset on Express if you
   * already use app.set('trust proxy', …): EasyPot then uses req.ip.
   */
  trustProxy?: number;
}

type Req = IncomingMessage & { ip?: string; originalUrl?: string };

/**
 * EasyPot as Node middleware: Express, Connect, or a plain node:http server.
 *
 *   app.use(easypot());                                    // Express
 *   http.createServer((req, res) => {                      // plain node:http
 *     if (decoys(req, res)) return;
 *     ...your app...
 *   });
 *
 * Returns true when it answered the request with a decoy.
 */
export function easypot(opts: NodeOptions = {}) {
  const match = createMatcher(opts);
  return function easypotMiddleware(req: Req, res: ServerResponse, next?: (err?: unknown) => void): boolean {
    const path = (req.originalUrl ?? req.url ?? '/').split('?')[0]!;
    const ip = () => opts.trustProxy !== undefined ? clientIp(req, opts.trustProxy) : (req.ip ?? clientIp(req, false));
    const answer = match(req.method ?? 'GET', path, ip, String(req.headers['user-agent'] ?? ''));
    if (!answer) { next?.(); return false; }
    req.resume();
    res.writeHead(answer.status, { ...answer.headers, 'content-length': String(Buffer.byteLength(answer.body)) });
    res.end(req.method === 'HEAD' ? undefined : answer.body);
    return true;
  };
}

export default easypot;
