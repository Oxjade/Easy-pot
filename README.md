# EasyPot

**A reverse proxy that serves fake decoy endpoints instead of your real app, and logs who touched them.**

Point EasyPot at your site. Requests to a handful of classic attacker paths — `.env`, `.git/config`, an admin login, a database backup, AWS credentials — get a convincing fake response and never reach your app. Everything else passes straight through. Every hit is appended to a log file: who, when, what path, what decoy.

```
 visitor →  EasyPot  → your app
               │
               └─ known decoy path? → fake response, logged, never forwarded
```

This is the free, open-source, self-hosted tool. It does one job: create and serve fake endpoints. It does not score visitors, block anyone, read the hit log back to you, or send alerts anywhere — see [EasyPot Pro](#easypot-pro) below if you want that.

## Run it in production

On a server with Docker, with your domain's DNS pointing at it:

```bash
git clone https://github.com/Oxjade/Easy-pot.git
cd Easy-pot/deploy/protect
cp .env.example .env     # set DOMAINS (your domain) and UPSTREAM (your app's private address)
docker compose up -d
```

That puts Caddy (automatic HTTPS) in front of EasyPot, in front of your app. The built-in decoys are live on the first request; real pages on your site at the same paths are detected at startup and left alone.

**Read the [production guide](docs/SELF_HOSTING.md)** before pointing real traffic at it. It covers the three common setups (app in Docker Compose, app on another server, app on the same server), locking down your app so nobody can go around EasyPot, running behind Cloudflare, custom decoys, updates and troubleshooting. The same guide is on the website's Docs page.

## Configuration

Everything can be set with environment variables, or in `easypot.config.json` (see [`easypot.config.example.json`](easypot.config.example.json)).

| Variable | Config key | Default | |
|---|---|---|---|
| `EASYPOT_UPSTREAM` | `upstream` | *(required)* | Your app, e.g. `http://app:3000` |
| `EASYPOT_TRUST_PROXY` | `trustProxy` | `false` | Number of proxies in front of EasyPot that append to `X-Forwarded-For` |
| `EASYPOT_LOG_PATH` | `logPath` | `/var/lib/easypot/easypot-hits.jsonl` in Docker | Where decoy hits are written |
| `EASYPOT_LOG_MAX_MB` | `logMaxBytes` | 50 MB | Rotate the hit log to `.1` past this size |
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
