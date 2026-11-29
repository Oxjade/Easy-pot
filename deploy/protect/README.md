# Point DNS at EasyPot

Puts EasyPot in front of your site with automatic HTTPS. No config file: everything is in `.env`.

```
 internet → Caddy (HTTPS, :443) → EasyPot (:8080) → your app (UPSTREAM)
                                       └─ decoy hostnames → built-in fake app
```

## Steps

1. A Linux server with Docker. Open ports 80 and 443.
2. DNS: an A/AAAA record for every hostname you want covered, pointing at the server.
3. Configure:
   ```bash
   cp .env.example .env
   # DOMAINS, UPSTREAM, SITE_NAME, and three secrets: openssl rand -hex 24
   ```
4. Start:
   ```bash
   docker compose up -d
   docker compose logs -f easypot   # "protecting …", "stacks: …", "decoy hosts: …"
   ```

Caddy requests a certificate for each hostname the moment its DNS resolves here. EasyPot reads your app's home page on startup to pick the right decoys (WordPress, Next.js, Laravel, Spring, PHP, Node); set `EASYPOT_STACK` to override.

## Settings

| `.env` | What it does |
|---|---|
| `DOMAINS` | Every hostname this server answers for, comma separated: your site and any decoys. |
| `UPSTREAM` | Your real app. On this server: `http://host.docker.internal:3000`. Elsewhere: its private address. |
| `DECOY_HOSTS` | Hostnames from `DOMAINS` that are pure decoys. They serve a fake app that advertises Apache 2.4.49 and Next.js 14.1.0. Nobody legitimate goes there; whoever does is blocked on your real site too. Good names: `staging`, `dev`, `vpn`, `admin`, `jenkins`, `grafana`. New certificates appear in public Certificate Transparency logs within minutes, so scanners find these quickly. |
| `SLACK_WEBHOOK` | One Slack report per attacking IP, from level 2 (an actual attack) up. Recon is logged but doesn't post. |
| `TOKEN_TRAP` | `true` holds confirmed attackers in endless fake content for 15 minutes before blocking them. |

## Lock down the origin

If your app is reachable directly, attackers can go around EasyPot. Firewall the app so it only accepts traffic from this server (or run it on this server bound to localhost/the Docker gateway).

## Dashboard

On the server at `127.0.0.1:8081`. From your laptop:

```bash
ssh -L 8081:127.0.0.1:8081 you@server   # then open http://localhost:8081, token = EASYPOT_ADMIN_TOKEN
```

## Feeding your firewall, Wazuh and SIEM

The event log is in the `easypot-data` volume (`/var/lib/easypot/events.jsonl`, one JSON object per line with `srcip` and `level`). The blocklist is at `http://127.0.0.1:8081/feeds/blocklist.txt?token=EASYPOT_FEED_TOKEN`. See [integrations/README.md](../../integrations/README.md).

## Tested

With `DOMAINS=acme.localhost, staging.acme.localhost` (Caddy's local certificates standing in for Let's Encrypt): the real domain reached the app and its stack was detected; the decoy hostname served the fake app with the Apache and Next.js banners and a `.env` whose URLs point back at that hostname; the same attacker was then refused (403) on the real domain.
