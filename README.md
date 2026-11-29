# EasyPot

**A reverse proxy that serves fake decoy endpoints instead of your real app, and logs who touched them.**

Point EasyPot at your site. Requests to a handful of classic attacker paths — `.env`, `.git/config`, an admin login, a database backup, AWS credentials — get a convincing fake response and never reach your app. Everything else passes straight through. Every hit is appended to a log file: who, when, what path, what decoy.

```
 visitor →  EasyPot  → your app
               │
               └─ known decoy path? → fake response, logged, never forwarded
```

This is the free, open-source, self-hosted tool. It does one job: create and serve fake endpoints. It does not score visitors, block anyone, read the hit log back to you, or send alerts anywhere — see [EasyPot Pro](#easypot-pro) below if you want that.

## Quick start

```bash
npm install
npm run build
cp easypot.config.example.json easypot.config.json   # set upstream
npm start
```

- Public traffic goes to **:8080** and is proxied to `upstream`.
- A plain health check (no data) is on **:8081**, for load balancers and Docker.
- Six built-in decoys are active immediately; add your own in `easypot.config.json`.

Docker:

```bash
docker build -t easypot .
docker run -d -p 8080:8080 -p 127.0.0.1:8081:8081 \
  -e EASYPOT_UPSTREAM=http://host.docker.internal:3000 \
  -v easypot-data:/var/lib/easypot \
  -e EASYPOT_LOG_PATH=/var/lib/easypot/easypot-hits.jsonl \
  easypot
```

**Fastest full deploy:** [`deploy/protect`](deploy/protect/README.md) runs Caddy (automatic HTTPS) in front of EasyPot — point DNS at a server, set your app's address in `.env`, `docker compose up -d`. For the full walkthrough, from an empty server to verifying it's live, see [**docs/SELF_HOSTING.md**](docs/SELF_HOSTING.md).

## Deploying in front of a site

EasyPot is a reverse proxy. Put it wherever your traffic already flows:

- **Behind Cloudflare, a load balancer or nginx:** set `trustProxy` to the number of proxies in front of EasyPot: `1` for one, `2` for two in a row. EasyPot reads the client address that many entries from the right of `X-Forwarded-For`; set it too high and visitors can spoof their address.
- **Directly on the edge:** terminate TLS in front of it (Caddy, nginx, or a cloud load balancer) and forward to `:8080`.

## Writing your own decoys

```json
{
  "decoys": [
    { "id": "backup-zip", "paths": ["/site-backup.zip"], "contentType": "application/zip", "body": "not a real archive" },
    { "id": "internal-api", "paths": ["/api/internal/*"], "status": 401, "contentType": "application/json", "body": "{\"error\":\"unauthorized\"}" }
  ]
}
```

- `paths` is exact matches, or a path ending in `*` for a prefix (`"/api/internal/*"` matches anything underneath it).
- `status`, `contentType` and `headers` are optional (default: `200`, `text/plain`).
- Set `"useBuiltinDecoys": false` to replace the built-in six entirely with your own.

See [`easypot.config.example.json`](easypot.config.example.json) for the full shape.

## Reading the hit log

One JSON line per decoy hit, appended to `logPath`:

```json
{"ts":"2026-11-29T04:20:35.784Z","ip":"203.0.113.9","method":"GET","path":"/.env","decoy":"env-file","user_agent":"python-httpx/0.27.0"}
```

Feed it to whatever you already use to watch logs (`tail -f`, a log shipper, a cron job that greps it). EasyPot itself does nothing further with it — no scoring, no blocking, no dashboard.

## Limits

This is deliberately a small, single-purpose tool:

- No risk scoring or classification — every visitor is treated the same, decoy or not.
- No blocking — a visitor that reads `.env` is not stopped from trying `/admin` next.
- No dashboard, no Slack/webhook/SIEM output, no honeytokens, no CVE bait, no prompt-injection tripwires for AI agents, no token-exhaustion trap.

## EasyPot Pro

The hosted product adds the full detection engine on top of this: risk scoring that blocks repeat offenders automatically, a dashboard, Slack and SIEM alerts, unique per-visitor honeytokens with replay detection, a data-driven CVE bait pack, prompt-injection tripwires that get AI agents to identify themselves, and a token-exhaustion trap that wastes an agent's time and tokens before blocking it.

- **Free:** none of that — this repo, self-hosted, is free forever. Clone it, star it, run it.
- **Hosted — $10/month or $100/year:** we run EasyPot Pro for you. No server to manage, email support, we handle setup with you.

[Get hosted →](https://github.com/Oxjade/Easy-pot/issues/new?title=Hosted%20EasyPot)

## Development

```bash
npm test
```

One test file (`test/basic.mjs`): config loading, built-in and custom decoys, prefix matching, forwarding, `trustProxy`, the health check.

## License

UNLICENSED — see the repository for current terms.
