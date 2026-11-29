# Running EasyPot in production

This guide takes you from an empty server to EasyPot running in front of your live site, with HTTPS, your app locked down, and decoy hits being logged. Replace `example.com` with your domain throughout.

**What you'll have at the end**

```text
 internet ──HTTPS──▶ Caddy ──▶ EasyPot ──▶ your app
                                  │
                                  └─ /.env, /.git/config, /admin, … answered with fakes and logged
```

- [Before you start](#before-you-start)
- [1. Prepare the server](#1-prepare-the-server)
- [2. Point DNS at it](#2-point-dns-at-it)
- [3. Install EasyPot](#3-install-easypot)
- [4. Check it's working](#4-check-its-working)
- [5. Lock down your app](#5-lock-down-your-app)
- [6. Behind Cloudflare](#6-behind-cloudflare)
- [7. Add your own decoys](#7-add-your-own-decoys)
- [8. Day-to-day operation](#8-day-to-day-operation)
- [Troubleshooting](#troubleshooting)

## Before you start

You need:

- **A Linux server** with a public IP. 1 vCPU and 1 GB of RAM is plenty; EasyPot has no database and no runtime dependencies. Ubuntu 22.04 or 24.04 is assumed below.
- **A domain** whose DNS you can edit.
- **Your app**, already running somewhere EasyPot can reach over a private network or on the same server.

Then pick the layout that matches how your app runs today:

| Your app runs… | Use | EasyPot reaches it at |
|---|---|---|
| **A.** in Docker Compose | Add EasyPot and Caddy to your existing `docker-compose.yml` | its service name, e.g. `http://app:3000` |
| **B.** on another server | A separate EasyPot server, from [`deploy/protect`](../deploy/protect) | its private IP, e.g. `http://10.0.1.20:3000` |
| **C.** on this server, outside Docker (systemd, PM2, …) | [`deploy/protect`](../deploy/protect) on the same server | `http://host.docker.internal:3000` |

Layout A is the simplest to secure: your app never needs a public port at all.

## 1. Prepare the server

**Install Docker** (this also installs Docker Compose and starts Docker on every boot):

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
```

Log out and back in for the group change to apply, then check:

```bash
docker run --rm hello-world
```

**Open only what's needed.** In your cloud provider's firewall (often called a *security group* or *cloud firewall*), allow inbound:

| Port | Why |
|---|---|
| 22/tcp | SSH, ideally only from your own IP |
| 80/tcp | HTTPS certificate issuance and redirects to HTTPS |
| 443/tcp | your site |
| 443/udp | HTTP/3 (optional) |

Everything else stays closed, including your app's port.

## 2. Point DNS at it

At your DNS provider, create an **A record** (and an **AAAA** record if the server has IPv6) for each hostname, pointing at the server's public IP:

```
example.com.       A    203.0.113.50
www.example.com.   A    203.0.113.50
```

Before step 3, confirm it resolves to your server:

```bash
dig +short example.com
```

HTTPS certificates can only be issued once this returns your server's IP. Changes usually take a few minutes, occasionally longer.

## 3. Install EasyPot

### Layout A: your app runs in Docker Compose

In the directory with your app's `docker-compose.yml`:

```bash
git clone https://github.com/Oxjade/Easy-pot.git easypot
```

Add two services and three volumes to your `docker-compose.yml`, and **remove any `ports:` from your app's service** so it can only be reached through EasyPot:

```yaml
services:
  app:
    # Your existing service, unchanged except: no "ports:"
    image: your-app:latest

  easypot:
    build: ./easypot
    restart: unless-stopped
    environment:
      # Your app's service name and the port it listens on
      EASYPOT_UPSTREAM: http://app:3000
      EASYPOT_TRUST_PROXY: "1"
    volumes:
      - easypot-data:/var/lib/easypot
    depends_on: [app]

  caddy:
    image: caddy:2.8
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
      - "443:443/udp"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy-data:/data
      - caddy-config:/config
    depends_on:
      easypot:
        condition: service_healthy

volumes:
  easypot-data:
  caddy-data:
  caddy-config:
```

Create a `Caddyfile` next to it:

```
example.com, www.example.com {
	reverse_proxy easypot:8080
}
```

Start everything:

```bash
docker compose up -d --build
```

### Layouts B and C: EasyPot on its own

On the server that will face the internet:

```bash
git clone https://github.com/Oxjade/Easy-pot.git
cd Easy-pot/deploy/protect
cp .env.example .env
```

Edit `.env`:

```bash
DOMAINS=example.com, www.example.com

# Layout B: your app's private IP and port
UPSTREAM=http://10.0.1.20:3000
# Layout C: your app on this same server, outside Docker
# UPSTREAM=http://host.docker.internal:3000
```

In layout C, your app must listen on all interfaces (`0.0.0.0`), not only on the loopback address, or the EasyPot container can't reach it. Step 5 makes sure that doesn't expose it to the internet.

Start it:

```bash
docker compose up -d
```

## 4. Check it's working

On the server:

```bash
docker compose ps
```

`easypot` should show **(healthy)** and `caddy` **Up**. Then look at EasyPot's startup lines:

```bash
docker compose logs easypot
```

```text
[easypot] listening on port 8080, forwarding to http://app:3000
[easypot] 6 decoy(s) active, logging hits to /var/lib/easypot/easypot-hits.jsonl
[easypot] health check on port 8081
```

If your site has real pages at any of the built-in decoy paths (WordPress has a real `/wp-login.php`, for example), EasyPot finds them at startup and leaves them alone. You'll see a line listing them.

Now, **from your own computer** (not the server):

```bash
# Your real site, through EasyPot
curl -I https://example.com/

# A decoy: fake credentials, not your real config
curl https://example.com/.env
```

Back on the server, the decoy hit is in the log with your computer's IP:

```bash
docker compose exec easypot cat /var/lib/easypot/easypot-hits.jsonl
```

```json
{"ts":"2026-11-29T09:14:02.511Z","ip":"198.51.100.24","method":"GET","path":"/.env","decoy":"env-file","user_agent":"curl/8.5.0"}
```

Only decoy hits are logged. Requests to your real pages pass straight through and aren't recorded by EasyPot.

## 5. Lock down your app

Decoys only work on traffic that goes through EasyPot. If your app can be reached directly, attackers can skip EasyPot entirely. Do this step even if everything above works.

**Layout A.** Your app has no `ports:` entry, so nothing outside Docker can reach it. Nothing else to do.

**Layout B.** Only the EasyPot server may connect to your app's port. Best done in your cloud firewall: allow your app's port only from the EasyPot server's private IP. If you use `ufw` on the app server instead:

```bash
# Allow SSH first, or enabling ufw will lock you out
sudo ufw allow OpenSSH
# 10.0.1.10 is the EasyPot server's private IP
sudo ufw allow from 10.0.1.10 to any port 3000 proto tcp
sudo ufw deny 3000/tcp
sudo ufw enable
```

If your app runs in Docker on that server, publish its port on the private interface only (`ports: ["10.0.1.20:3000:3000"]`): ports Docker publishes are not covered by `ufw`.

**Layout C.** Keep your app's port closed in your cloud firewall (step 1 already did this). If you rely on `ufw` instead, allow Docker's private network range before denying the port, so EasyPot can still reach your app:

```bash
sudo ufw allow OpenSSH
sudo ufw allow from 172.16.0.0/12 to any port 3000 proto tcp
sudo ufw deny 3000/tcp
sudo ufw enable
```

**Check it**, from your own computer. This should time out or be refused:

```bash
curl --max-time 5 http://203.0.113.50:3000/
```

## 6. Behind Cloudflare

Skip this unless Cloudflare proxies your domain (orange cloud). With Cloudflare in front, two things change.

**Real visitor IPs.** Without this, every hit is logged with a Cloudflare address. Tell Caddy to trust Cloudflare and EasyPot to look one hop further:

1. Add a global block at the top of your `Caddyfile`, listing every range from [cloudflare.com/ips](https://www.cloudflare.com/ips/):
   ```
   {
   	servers {
   		trusted_proxies static 173.245.48.0/20 103.21.244.0/22 …every Cloudflare IPv4 and IPv6 range…
   	}
   }
   ```
2. Set `EASYPOT_TRUST_PROXY` to `"2"` (layout A), or `TRUST_PROXY=2` in `.env` (layouts B and C).
3. `docker compose up -d` to apply.

**Certificates.** Use a Cloudflare Origin Certificate rather than having Caddy request one. In Cloudflare, go to **SSL/TLS → Origin Server → Create Certificate** and save the certificate and key on the server as `certs/origin.pem` and `certs/origin-key.pem`. Then:

- mount them into Caddy: add `- ./certs:/certs:ro` under the `caddy` service's `volumes:`
- point your site block at them:
  ```
  example.com, www.example.com {
  	tls /certs/origin.pem /certs/origin-key.pem
  	reverse_proxy easypot:8080
  }
  ```
- set **SSL/TLS → Overview** to **Full (strict)**.

Finally, in your cloud firewall, allow port 443 only from Cloudflare's ranges, so nobody who finds your server's IP can go around Cloudflare. Port 80 isn't needed with an Origin Certificate.

## 7. Add your own decoys

Six decoys are built in: `.env` files, `.git/config` and `.git/HEAD`, `.aws/credentials`, database dumps, and admin logins. To add your own, create `easypot.config.json`:

```json
{
  "decoys": [
    { "id": "site-backup", "paths": ["/site-backup.zip"], "contentType": "application/zip", "body": "PK" },
    { "id": "internal-api", "paths": ["/api/internal/*"], "status": 401, "contentType": "application/json", "body": "{\"error\":\"unauthorized\"}" }
  ],
  "exclude": ["/admin"]
}
```

- `paths` are exact matches, or end in `*` to cover everything underneath.
- `status` defaults to `200` and `contentType` to `text/plain`; `headers` adds extra response headers.
- `exclude` lists paths that must always reach your app. Use it for real pages the startup check can't spot, such as client-side routes in a single-page app, which return the same page for every URL.
- `"useBuiltinDecoys": false` turns the built-in decoys off.

Mount the file into the container:

- **Layout A:** add `- ./easypot.config.json:/etc/easypot/easypot.config.json:ro` under the `easypot` service's `volumes:`.
- **Layouts B and C:** put the file in `deploy/protect/` and uncomment the matching line in its `docker-compose.yml`.

Then `docker compose up -d`. EasyPot refuses to start if the file has a mistake, and says which entry is wrong.

## 8. Day-to-day operation

**Watch decoy hits live:**

```bash
docker compose exec easypot tail -f /var/lib/easypot/easypot-hits.jsonl
```

Each line is one JSON object (`ts`, `ip`, `method`, `path`, `decoy`, `user_agent`), so any log shipper (Vector, Fluent Bit, Promtail, the Datadog agent…) can forward it to the tool you already use. The log rotates to `easypot-hits.jsonl.1` when it reaches 50 MB; set `EASYPOT_LOG_MAX_MB` to change that.

**Update EasyPot:**

Layout A, in your app's directory:

```bash
git -C easypot pull
docker compose up -d --build
```

Layouts B and C, in `Easy-pot/deploy/protect`:

```bash
git pull
docker compose up -d --build
```

Your `.env`, `Caddyfile` and `easypot.config.json` are never touched by an update.

**Restarts and reboots** are handled for you: every service has `restart: unless-stopped`, and Docker starts on boot.

**Backups:** there's nothing critical to back up. The hit log is in the `easypot-data` volume; certificates are in `caddy-data` and are re-issued automatically if lost.

**Remove EasyPot:**

```bash
# Stop, keeping the hit log and certificates
docker compose down

# Stop and delete them too
docker compose down -v
```

In layout A, also remove the `easypot` and `caddy` services and give your app back its `ports:` (or put your previous reverse proxy back).

## Troubleshooting

**`easypot` keeps restarting.** Run `docker compose logs easypot`. EasyPot refuses to start on a configuration mistake and says what's wrong: no upstream set, an upstream that isn't an `http://` or `https://` URL, or a malformed decoy in `easypot.config.json`.

**Your site returns "Bad gateway".** EasyPot is running but can't reach your app. Test from inside the container, using your `UPSTREAM` value:

```bash
docker compose exec easypot wget -qO- -T 5 http://app:3000/
```

If that fails: check the service name or IP and the port; in layout C, make sure the app listens on `0.0.0.0`; in layout B, make sure the app server's firewall allows the EasyPot server.

**No HTTPS, or a certificate error.** Run `docker compose logs caddy`. Almost always, either DNS doesn't point at this server yet (`dig +short example.com`), or ports 80 and 443 are closed in your cloud firewall.

**Every hit has the same IP.**
- If you're testing from the server itself, you'll see a Docker network address. Test from another machine.
- If Cloudflare or another CDN is in front, follow [step 6](#6-behind-cloudflare).

**A real page on your site now shows a fake login or file.** Add its path to `exclude` (see [step 7](#7-add-your-own-decoys)) and run `docker compose up -d`. EasyPot already skips real pages it can detect at startup. If your app wasn't reachable during startup, the startup log says the check was skipped; restarting EasyPot once the app is up runs it again.
