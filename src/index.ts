import http from 'node:http';
import { ConfigError, loadConfig } from './config.js';
import { DecoyRouter, builtinDecoys } from './decoys.js';
import { HitLogger } from './logger.js';
import { Proxy } from './proxy.js';
import { skipRealPages } from './probe.js';

async function main(): Promise<void> {
  const cfg = loadConfig();
  const builtins = cfg.useBuiltinDecoys ? builtinDecoys() : [];
  const decoys = new DecoyRouter([...builtins, ...cfg.decoys], cfg.exclude);
  if (builtins.length && cfg.checkRealPages && !cfg.decoysOnly) await skipRealPages(cfg.upstream, builtins, decoys);
  const logger = new HitLogger(cfg.logPath, cfg.logMaxBytes);
  const proxy = new Proxy(cfg, decoys, logger);

  const server = http.createServer({ requestTimeout: 120_000, headersTimeout: 30_000 }, proxy.handler);
  server.listen(cfg.listen.port, cfg.listen.host, () => {
    console.log(cfg.decoysOnly
      ? `[easypot] listening on port ${cfg.listen.port}, decoys only: anything else gets a 404`
      : `[easypot] listening on port ${cfg.listen.port}, forwarding to ${cfg.upstream}`);
    console.log(`[easypot] ${decoys.all.length} decoy(s) active${cfg.logPath === '-' ? ', logging hits to standard output' : cfg.logPath ? `, logging hits to ${cfg.logPath}` : ''}`);
  });

  const health = cfg.health.port
    ? http.createServer((_req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok'); })
    : null;
  health?.listen(cfg.health.port, cfg.health.host, () => {
    console.log(`[easypot] health check on port ${cfg.health.port}`);
  });

  const shutdown = () => {
    console.log('[easypot] shutting down');
    server.close();
    health?.close();
    setTimeout(() => process.exit(0), 200).unref();
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

main().catch(err => {
  if (err instanceof ConfigError) { console.error(`[easypot] ${err.message}`); process.exit(1); }
  console.error('[easypot] fatal:', err);
  process.exit(1);
});
