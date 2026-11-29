# Self-hosting EasyPot: a step-by-step guide

This walks through putting EasyPot in front of a real site on your own server, from an empty VPS to decoys live and logging. If you just want the reference version, see the [main README](../README.md#quick-start) or [`deploy/protect/README.md`](../deploy/protect/README.md); this page is the narrated version with troubleshooting.

## What you need

- A Linux server (Ubuntu 22.04/24.04 is assumed below; any distro with Docker works). 1 vCPU, 1 GB RAM is enough.
- A domain name you control DNS for.
- Ports 80 and 443 open to the internet on that server (for automatic HTTPS).
- Your real app running somewhere EasyPot can reach it — the same server, or a private address.

You don't need: a database, Redis, or anything beyond Docker. EasyPot has zero runtime dependencies and writes one small log file.

## 1. Get a server

Any VPS provider works (DigitalOcean, Hetzner, Linode, AWS Lightsail, etc.) — pick the cheapest Ubuntu box they offer. Note its public IP address.

## 2. Point DNS at it

In your domain's DNS settings, add an **A record** (and **AAAA** if the server has IPv6) for the hostname you want to protect, pointing at the server's IP:

```
example.com.       A    203.0.113.50
www.example.com.   A    203.0.113.50
```

DNS can take anywhere from a minute to a few hours to propagate. You can move on to the next steps while it does — check it's resolved before step 6 with:

```bash
dig +short example.com
```

## 3. Install Docker on the server

SSH in, then:

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
```

Log out and back in (or run `newgrp docker`) so the group change takes effect. Confirm it worked:

```bash
docker run --rm hello-world
```

## 4. Clone the repo and configure

```bash
git clone https://github.com/Oxjade/Easy-pot.git
cd Easy-pot/deploy/protect
cp .env.example .env
```

Edit `.env`:

```bash
DOMAINS=example.com, www.example.com
UPSTREAM=http://host.docker.internal:3000
```

- `DOMAINS`: every hostname this server should answer for, comma separated. Caddy gets a free HTTPS certificate for each one automatically.
- `UPSTREAM`: where your real app is listening.
  - **Your app runs on this same server:** `http://host.docker.internal:3000` (swap in its real port).
  - **Your app runs elsewhere:** its private address, e.g. `http://10.0.1.20:3000` — see step 7 before exposing it.

## 5. Start it

```bash
docker compose up -d
docker compose logs -f easypot
```

You should see:

```
[easypot] protecting http://host.docker.internal:3000 on http://0.0.0.0:8080
[easypot] 6 decoy(s) active, logging hits to /var/lib/easypot/easypot-hits.jsonl
[easypot] health check → http://0.0.0.0:8081
```

`Ctrl-C` to stop following the logs (the containers keep running). Caddy requests a certificate for each domain the moment its DNS resolves — the first request to `https://example.com` can take a few seconds while that happens.

## 6. Verify it's working

From your own machine, not the server:

```bash
curl -I https://example.com/              # your real site — should come straight back
curl https://example.com/.env             # a decoy — fake credentials, not your real config
curl https://example.com/this-path-does-not-exist   # whatever your real app does with a 404
```

Then check the hit was logged:

```bash
docker compose exec easypot cat /var/lib/easypot/easypot-hits.jsonl
```

You should see one JSON line for the `.env` request (and only that one — the real paths you hit aren't decoys, so they're not logged; see [Limits](../README.md#limits)).

## 7. Lock down the origin

If your real app is reachable directly — its own domain, a public IP, a port open on this server — anyone can skip EasyPot entirely and go straight to it. Decoys only protect traffic that actually passes through EasyPot.

- **Same server:** bind your app to `127.0.0.1` (not `0.0.0.0`), so only this machine — including the EasyPot container, via `host.docker.internal` — can reach it.
- **Different server:** firewall it so only this server's IP is allowed in, e.g. with `ufw`:
  ```bash
  sudo ufw allow from <this-server-ip> to any port 3000
  sudo ufw deny 3000
  ```

## 8. Add your own decoys (optional)

Six classics ship built in. To add more, write `easypot.config.json` in `deploy/protect/`:

```json
{
  "decoys": [
    { "id": "staging-api", "paths": ["/api/staging/*"], "status": 401, "contentType": "application/json", "body": "{\"error\":\"unauthorized\"}" }
  ]
}
```

Then uncomment the config volume line in `docker-compose.yml` and restart:

```bash
docker compose up -d
```

See [`easypot.config.example.json`](../easypot.config.example.json) for every option.

## 9. Updating EasyPot later

```bash
cd Easy-pot
git pull
cd deploy/protect
docker compose up -d --build
```

Your `.env` and any `easypot.config.json` aren't touched by `git pull`.

## 10. Stopping or removing it

```bash
docker compose down        # stop both containers, keep the log volume
docker compose down -v     # also delete the hit log and Caddy's certificates
```

## Troubleshooting

**`docker compose logs easypot` shows nothing, and the health check never goes healthy.**
Check `UPSTREAM` is reachable from inside the container: `docker compose exec easypot wget -qO- $UPSTREAM` (substitute the actual value). A typo here, or an app that isn't listening yet, is the most common cause.

**Caddy never gets a certificate / HTTPS times out.**
Almost always one of: DNS hasn't propagated yet (`dig +short yourdomain.com` should show this server's IP), or your cloud provider's firewall — not `ufw` on the box itself — is blocking ports 80/443 from the internet. Check `docker compose logs caddy` for the actual error.

**`permission denied` running `docker` commands.**
You're not in the `docker` group yet, or haven't logged back in since being added to it (step 3).

**A request to a decoy path reaches your real app instead of the decoy.**
Your app answered it before EasyPot's proxy saw a 404 to compare against — this only happens if EasyPot isn't actually in front of that request. Confirm `docker compose logs easypot` shows the "protecting ... on ..." line and that your DNS/load balancer genuinely points at this EasyPot container, not directly at your app.

**I want to see *everything* that hit the server, not just decoys.**
EasyPot deliberately doesn't log normal traffic — see [Limits](../README.md#limits). Use your app's own access log, or a web server like Caddy's, for that.
