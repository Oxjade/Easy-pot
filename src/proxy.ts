import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import https from 'node:https';
import { URL } from 'node:url';
import type { Config } from './config.js';
import type { DecoyRouter } from './decoys.js';
import type { HitLogger } from './logger.js';
import type { ReqCtx } from './types.js';
import { clientIp } from './util.js';

// Headers that only make sense hop-to-hop and must never be forwarded as-is.
const HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host']);

export class Proxy {
  private upstream: URL | null;
  private agent: http.Agent | https.Agent;

  constructor(private cfg: Config, private decoys: DecoyRouter, private logger: HitLogger) {
    this.upstream = cfg.decoysOnly ? null : new URL(cfg.upstream);
    this.agent = this.upstream?.protocol === 'https:'
      ? new https.Agent({ keepAlive: true, maxSockets: 256 })
      : new http.Agent({ keepAlive: true, maxSockets: 256 });
  }

  readonly handler = (req: IncomingMessage, res: ServerResponse): void => {
    this.handle(req, res).catch(err => {
      console.error('[easypot] request error:', (err as Error).message);
      if (!res.headersSent) { res.writeHead(502, { 'content-type': 'text/plain' }); res.end('Bad gateway'); }
      else res.destroy();
    });
  };

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://x');
    const ctx: ReqCtx = {
      ts: Date.now(), method: req.method ?? 'GET', url: req.url ?? '/', path: url.pathname,
      ip: clientIp(req, this.cfg.trustProxy), ua: String(req.headers['user-agent'] ?? ''),
    };

    const m = this.decoys.match(ctx);
    if (m) {
      req.resume(); // drain any request body without acting on it
      this.logger.log({ ts: new Date(ctx.ts).toISOString(), ip: ctx.ip, method: ctx.method, path: ctx.path, decoy: m.decoy.id, user_agent: ctx.ua });
      const body = Buffer.from(m.decoy.body, 'utf8');
      res.writeHead(m.decoy.status ?? 200, {
        'content-type': m.decoy.contentType ?? 'text/plain; charset=utf-8', 'cache-control': 'no-store',
        'content-length': body.length, ...m.decoy.headers,
      });
      res.end(req.method === 'HEAD' ? undefined : body);
      return;
    }

    if (!this.upstream) {
      // Decoys-only: the proxy in front should only send decoy paths; anything else is not ours.
      req.resume();
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end(req.method === 'HEAD' ? undefined : 'Not Found');
      return;
    }
    return this.forward(ctx, req, res, this.upstream);
  }

  private forward(ctx: ReqCtx, req: IncomingMessage, res: ServerResponse, upstream: URL): Promise<void> {
    return new Promise((resolve, reject) => {
      const lib = upstream.protocol === 'https:' ? https : http;
      const headers: http.OutgoingHttpHeaders = {};
      for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k) && v !== undefined) headers[k] = v;
      if (!this.cfg.preserveHost) headers.host = upstream.host;
      const prior = req.headers['x-forwarded-for'];
      headers['x-forwarded-for'] = prior ? `${prior}, ${ctx.ip}` : ctx.ip;
      headers['x-forwarded-proto'] = String(req.headers['x-forwarded-proto'] ?? 'http');
      headers['x-real-ip'] = ctx.ip;

      const up = lib.request({
        protocol: upstream.protocol, hostname: upstream.hostname, port: upstream.port || undefined,
        method: req.method, path: req.url, headers, agent: this.agent, servername: upstream.hostname,
      }, upRes => {
        const outHeaders: http.OutgoingHttpHeaders = {};
        for (const [k, v] of Object.entries(upRes.headers)) if (!HOP.has(k) && v !== undefined) outHeaders[k] = v;
        res.writeHead(upRes.statusCode ?? 502, outHeaders);
        upRes.pipe(res);
        upRes.on('end', () => resolve());
        upRes.on('error', () => { res.destroy(); resolve(); });
      });
      up.on('error', err => {
        if (!res.headersSent) { res.writeHead(502, { 'content-type': 'text/plain' }); res.end('Bad gateway'); }
        console.error('[easypot] upstream error:', err.message);
        resolve();
      });
      req.pipe(up);
      req.on('error', () => { up.destroy(); reject(new Error('client connection error')); });
    });
  }
}
