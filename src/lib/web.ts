import { createMatcher, type EasyPotOptions } from './core.js';

export type { EasyPotOptions } from './core.js';
export type { DecoyDef, Hit } from '../types.js';

export interface WebOptions extends EasyPotOptions {
  /**
   * How to find the visitor's address. Default: CF-Connecting-IP, then X-Real-IP, then the last
   * X-Forwarded-For entry: the headers Cloudflare, Vercel, Netlify and most load balancers set.
   */
  ip?: (request: Request) => string;
}

/**
 * EasyPot for runtimes built on the web-standard Request and Response: Next.js middleware,
 * Cloudflare Workers, Hono, Bun, Deno. Returns a Response for a decoy path, undefined otherwise.
 *
 *   const decoys = easypot();
 *   export function middleware(request) { return decoys(request) ?? NextResponse.next(); }
 */
export function easypot(opts: WebOptions = {}) {
  const match = createMatcher(opts);
  const ipOf = opts.ip ?? defaultIp;
  return function easypotHandler(request: Request): Response | undefined {
    const path = new URL(request.url).pathname;
    const answer = match(request.method, path, () => ipOf(request), request.headers.get('user-agent') ?? '');
    if (!answer) return undefined;
    return new Response(request.method === 'HEAD' ? null : answer.body, { status: answer.status, headers: answer.headers });
  };
}

function defaultIp(request: Request): string {
  const h = request.headers;
  const xff = (h.get('x-forwarded-for') ?? '').split(',').map(s => s.trim()).filter(Boolean);
  return h.get('cf-connecting-ip') ?? h.get('x-real-ip') ?? xff[xff.length - 1] ?? '';
}

export default easypot;
