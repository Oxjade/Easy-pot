import http from 'node:http';
import { ConfigError, loadConfig } from './config.js';
import { DecoyRouter, builtinDecoys } from './decoys.js';
import { HitLogger } from './logger.js';
import { Proxy } from './proxy.js';

async function main(): Promise<void> {
  const cfg = loadConfig();
  const decoys = new DecoyRouter([...(cfg.useBuiltinDecoys ? builtinDecoys() : []), ...cfg.decoys]);
  const logger = new HitLogger(cfg.logPath);
  const proxy = new Proxy(cfg, decoys, logger);

  const server = http.createServer({ requestTimeout: 120_000, headersTimeout: 30_000 }, proxy.handler);
  server.listen(cfg.listen.port, cfg.listen.host, () => {
    console.log(`[easypot] protecting ${cfg.upstream} on http://${cfg.listen.host}:${cfg.listen.port}`);
    console.log(`[easypot] ${decoys.all.length} decoy(s) active${cfg.logPath ? `, logging hits to ${cfg.logPath}` : ''}`);
  });

  const health = cfg.health.port
    ? http.createServer((_req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok'); })
    : null;
  health?.listen(cfg.health.port, cfg.health.host, () => {
    console.log(`[easypot] health check → http://${cfg.health.host}:${cfg.health.port}`);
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
