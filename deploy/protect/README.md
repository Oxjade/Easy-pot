# deploy/protect

A ready-made Docker Compose setup: Caddy (automatic HTTPS) in front of EasyPot, in front of your app.

```
 internet → Caddy (:443, HTTPS) → EasyPot → your app (UPSTREAM)
                                     └─ decoy paths answered here, never forwarded
```

The full walkthrough, including firewalling your app and troubleshooting, is in [**docs/SELF_HOSTING.md**](../../docs/SELF_HOSTING.md). This page is the short reference.

## Run it

```bash
cp .env.example .env     # set DOMAINS and UPSTREAM
docker compose up -d
docker compose ps        # easypot should show "healthy"
```

| `.env` | What it does |
|---|---|
| `DOMAINS` | Every hostname this server answers for, comma separated. Each gets an HTTPS certificate as soon as its DNS points here. |
| `UPSTREAM` | Your real app's private address, e.g. `http://10.0.1.20:3000`. If the app runs on this same server outside Docker, `http://host.docker.internal:3000`. |

## Your own decoys

Write `easypot.config.json` next to `docker-compose.yml` (see [`easypot.config.example.json`](../../easypot.config.example.json)), uncomment its line under `volumes:` and run `docker compose up -d` again.

## The hit log

```bash
docker compose exec easypot tail -f /var/lib/easypot/easypot-hits.jsonl
```

One JSON line per decoy hit. It rotates to `easypot-hits.jsonl.1` at 50 MB (`EASYPOT_LOG_MAX_MB` to change).

Want scoring, blocking, a dashboard, Slack and SIEM alerts or honeytokens? That's [EasyPot Pro](../../README.md#easypot-pro).
