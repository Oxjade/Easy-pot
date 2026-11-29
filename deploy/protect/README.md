# Point DNS at EasyPot

Puts EasyPot in front of your site with automatic HTTPS. No config file needed for the built-in decoys: everything is in `.env`.

This page is the quick reference. For a full narrated walkthrough — picking a server, installing Docker, troubleshooting — see [**docs/SELF_HOSTING.md**](../../docs/SELF_HOSTING.md).

```
 internet → Caddy (HTTPS, :443) → EasyPot (:8080) → your app (UPSTREAM)
                                       └─ decoy paths served here, never reaching your app
```

## Steps

1. A Linux server with Docker. Open ports 80 and 443.
2. DNS: an A/AAAA record for every hostname in `DOMAINS`, pointing at the server.
3. Configure:
   ```bash
   cp .env.example .env
   # DOMAINS and UPSTREAM
   ```
4. Start:
   ```bash
   docker compose up -d
   docker compose logs -f easypot   # "protecting …", "N decoy(s) active"
   ```

Caddy requests a certificate for each hostname the moment its DNS resolves here, and EasyPot starts serving its built-in decoys (`.env`, `.git/config`, an admin login, a database backup, AWS credentials) immediately — nothing else to set up.

## Settings

| `.env` | What it does |
|---|---|
| `DOMAINS` | Every hostname this server answers for, comma separated. |
| `UPSTREAM` | Your real app. On this server: `http://host.docker.internal:3000`. Elsewhere: its private address. |

## Your own decoy endpoints

To add paths beyond the built-in set, write `easypot.config.json` next to this file (see [`../../easypot.config.example.json`](../../easypot.config.example.json)), then uncomment its volume mount and set `EASYPOT_CONFIG` in `docker-compose.yml`.

## Lock down the origin

If your app is reachable directly, visitors can go around EasyPot. Firewall the app so it only accepts traffic from this server (or run it on this server bound to localhost/the Docker gateway).

## Seeing what got touched

Every decoy hit is appended as a JSON line (`ts`, `ip`, `method`, `path`, `decoy`, `user_agent`) to the file at `EASYPOT_LOG_PATH`, inside the `easypot-data` volume by default:

```bash
docker compose exec easypot cat /var/lib/easypot/easypot-hits.jsonl
```

Want risk scoring, blocking, a dashboard, Slack and SIEM alerts, honeytokens, CVE bait or a hosted token trap? That's [EasyPot Pro](../../README.md#easypot-pro).

## Tested

Brought up end to end with `DOMAINS=acme.localhost` (Caddy's local certificates standing in for Let's Encrypt): the real domain forwarded to the app; `.env`, `.git/config` and `/admin` were served as decoys and never reached it; every hit was logged.
