# EasyPot

**A reverse proxy that serves fake decoy endpoints instead of your real app, and logs who touched them.**

Point EasyPot at your site. Requests to a handful of classic attacker paths — `.env`, `.git/config`, an admin login, a database backup, AWS credentials — get a convincing fake response and never reach your app. Everything else passes straight through. Every hit is appended to a log file: who, when, what path, what decoy.

```
 visitor →  EasyPot  → your app
               │
               └─ known decoy path? → fake response, logged, never forwarded
```

This is the free, open-source, self-hosted tool. It does one job: create and serve fake endpoints. It does not score visitors, block anyone, read the hit log back to you, or send alerts anywhere — see [EasyPot Pro](#easypot-pro) below if you want that.

## Add it to your app

The easiest way: one package, one line, shipped with your next deploy. No server, no Docker, no DNS or proxy changes.

```bash
npm install github:Oxjade/Easy-pot
```

```js
// Express
import { easypot } from 'easypot';
app.use(easypot());
```

```js
// Next.js middleware.js (also Cloudflare Workers, Hono, Bun, Deno via easypot/web)
import { NextResponse } from 'next/server';
import { easypot } from 'easypot/web';

const decoys = easypot();
export function middleware(request) {
  return decoys(request) ?? NextResponse.next();
}
```

Decoy hits land in your app's logs as one JSON line each, or wherever you send them with `onHit`. The fake admin login is off by default so it can't cover a real `/admin`; turn it on with `easypot({ logins: true })`. See the [production guide](docs/SELF_HOSTING.md#in-your-apps-code) for all options.

## Canaries for your site

Fake endpoints that look like they belong to *your* site, generated from its real paths: `/api/v1/admin/orders` next to `/api/v1/orders`, `/checkout.php.bak` next to `/checkout.php`. Only someone enumerating your site ever requests one.

```bash
npx easypot canaries https://example.com --path /api/v1/orders --nginx easypot-canaries.conf
```

It maps your site from `robots.txt` and sitemaps (plus any routes you name), checks every candidate against the live site so a canary never replaces a real route, and writes `easypot-canaries.json` for `easypot({ decoys })`, `EASYPOT_CANARIES_FILE`, or nginx. See [Canaries for your site](docs/SELF_HOSTING.md#canaries-for-your-site).

## Run it as a service

For apps in other languages, or if you'd rather not touch application code.

**Beside your existing setup** (recommended for live sites). Nothing about your infrastructure changes: run EasyPot anywhere on your private network, then add one rule to the nginx, load balancer or ingress you already have, sending only the decoy paths to it.

```bash
git clone https://github.com/Oxjade/Easy-pot.git && cd Easy-pot
docker build -t easypot .
docker run -d --name easypot --restart unless-stopped \
  -p 10.0.1.30:8080:8080 \
  -e EASYPOT_DECOYS_ONLY=true -e EASYPOT_TRUST_PROXY=1 \
  -v easypot-data:/var/lib/easypot easypot
```

No Docker? The same thing as a systemd service. `install.sh` installs Node.js if it's missing, and from then on `git pull` updates and restarts it:

```bash
git clone https://github.com/Oxjade/Easy-pot.git && cd Easy-pot
./install.sh && sudo ./install.sh --service beside --listen 10.0.1.30
```

Then, for nginx, include [`deploy/nginx/easypot-decoys.conf`](deploy/nginx/easypot-decoys.conf) in your `server {}` block. Real traffic never touches EasyPot, and if it's ever down, the decoy paths just return 404.

**In front of your app**, for new or small sites: [`deploy/protect`](deploy/protect) runs Caddy (automatic HTTPS) in front of EasyPot in front of your app. Point your domain at the server, set your app's address in `.env`, then `docker compose up -d`, or without Docker `./install.sh && sudo ./install.sh --service protect` (installs Caddy too).

**Read the [production guide](docs/SELF_HOSTING.md)** for both, step by step: nginx, AWS load balancers and Kubernetes; Docker Compose and single-server setups; Cloudflare; custom decoys; updates and troubleshooting. The same guide is on the website's Docs page.

## Configuration

Everything can be set with environment variables, or in `easypot.config.json` (see [`easypot.config.example.json`](easypot.config.example.json)).

| Variable | Config key | Default | |
|---|---|---|---|
| `EASYPOT_UPSTREAM` | `upstream` | *(required in front of your app)* | Your app, e.g. `http://app:3000` |
| `EASYPOT_DECOYS_ONLY` | `decoysOnly` | `false` | Beside your existing proxy: answer decoys only, 404 everything else, no upstream |
| `EASYPOT_TRUST_PROXY` | `trustProxy` | `false` | Number of proxies in front of EasyPot that append to `X-Forwarded-For` |
| `EASYPOT_LOG_PATH` | `logPath` | `/var/lib/easypot/easypot-hits.jsonl` in Docker | Where decoy hits are written; `-` for standard output |
| `EASYPOT_LOG_MAX_MB` | `logMaxBytes` | 50 MB | Rotate the hit log to `.1` past this size |
| `EASYPOT_CANARIES_FILE` | `canariesFile` | none | A file written by `easypot canaries`; its canaries are added |
| `EASYPOT_EXCLUDE` | `exclude` | none | Comma-separated paths that always reach your app |
| `EASYPOT_PORT` | `listen.port` | `8080` | Port for traffic |
| `EASYPOT_HEALTH_PORT` | `health.port` | `8081` | Health check, used by Docker |

**`trustProxy` matters.** EasyPot reads the visitor's address that many entries from the right of `X-Forwarded-For` and ignores anything further left, which visitors can forge. Behind Caddy alone it's `1`; with Cloudflare in front of Caddy it's `2` (see the guide). Set it too high and visitors can choose the address that gets logged.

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
- `exclude` lists paths that must always reach your app.
- Set `"useBuiltinDecoys": false` to replace the built-in decoys entirely with your own.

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
npm install
npm test        # build, run test/basic.mjs, and check the website's docs page is up to date
npm run docs    # regenerate site/docs.html after editing docs/SELF_HOSTING.md
```

## License

UNLICENSED — see the repository for current terms.
