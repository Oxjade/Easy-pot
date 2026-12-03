# Running EasyPot in production

EasyPot answers requests for paths that no real visitor ever asks for (`/.env`, `/.git/config`, `/backup.sql`, …) with convincing fakes, and logs who asked. This guide covers the three ways to add it to a live site. Replace `example.com` with your domain throughout.

## How it fits in

Pick by how your site runs today. Most teams want the first.

**In your app's code (easiest).** Install a package and add one line. No server, no Docker, no proxy or DNS changes: it ships with your next deploy. Works with Express and other Node frameworks, Next.js, Cloudflare Workers, Hono, Bun and Deno.

```text
visitors ─▶ your app ─▶ easypot() ─▶ /.env, /.git/config, … get fakes, logged
                             └─────▶ everything else continues to your routes
```

**Beside your existing proxy.** For apps in other languages, or when you'd rather not touch application code. Your DNS, CDN, load balancer and app stay exactly as they are. You add one routing rule to the nginx, load balancer or ingress you already run, sending only the decoy paths to EasyPot.

```text
visitors ─▶ your CDN / load balancer / nginx ─▶ your app       (unchanged)
                         └─ /.env, /.git/config, … ─▶ EasyPot  (fakes, logged)
```

- Real traffic never touches EasyPot: no added latency, nothing to scale with your user count.
- If EasyPot is down, only the decoy paths are affected; they return an ordinary 404.
- EasyPot only sees scanner traffic, so the smallest instance you have is plenty.

**In front of your app.** For new or small sites without a proxy of their own. EasyPot sits in front of all traffic, with Caddy for automatic HTTPS, and forwards real visitors to your app. Pointing your domain at a new server is part of the setup.

```text
visitors ─HTTPS─▶ Caddy ─▶ EasyPot ─▶ your app
                              └─ /.env, /.git/config, … get fakes, logged
```

## In your app's code

### 1. Install

```bash
npm install github:Oxjade/Easy-pot
```

It installs under the name `easypot` and builds itself on install. It has no dependencies and works on Node 20 or later.

### 2. Add one line

**Express** (and Connect-style frameworks). Add it before your routes:

```js
import express from 'express';
import { easypot } from 'easypot';

const app = express();
app.set('trust proxy', 1);   // if you're behind a load balancer: lets EasyPot log the visitor's real IP
app.use(easypot());
```

CommonJS works too: `const { easypot } = require('easypot');`.

**Next.js.** In `middleware.js` (or `middleware.ts`) at the root of your project:

```js
import { NextResponse } from 'next/server';
import { easypot } from 'easypot/web';

const decoys = easypot();

export function middleware(request) {
  return decoys(request) ?? NextResponse.next();
}

export const config = { matcher: '/((?!_next/static|_next/image|favicon.ico).*)' };
```

If you already have a middleware, add the `decoys(request)` check at the top of it.

**Cloudflare Workers, Hono, Bun, Deno.** `easypot/web` takes a standard `Request` and returns a `Response` for a decoy path, or `undefined` for anything else. In a Worker on your site's route:

```js
import { easypot } from 'easypot/web';

const decoys = easypot();

export default {
  async fetch(request) {
    return decoys(request) ?? fetch(request);
  },
};
```

**Plain Node `http` server:**

```js
import { easypot } from 'easypot';

const decoys = easypot({ trustProxy: 1 });

http.createServer((req, res) => {
  if (decoys(req, res)) return;
  // …your app…
});
```

### 3. Deploy and check

Deploy as you normally do. Then, from your own computer:

```bash
# Your real site, unchanged
curl -I https://example.com/

# A decoy, answered by EasyPot
curl https://example.com/.env
```

The hit shows up in your app's normal logs as one JSON line:

```json
{"source":"easypot","ts":"2026-11-29T09:14:02.511Z","ip":"198.51.100.24","method":"GET","path":"/.env","decoy":"env-file","user_agent":"curl/8.5.0"}
```

### Options

```js
easypot({
  logins: true,                       // also fake /admin, /wp-admin, /wp-login.php (off by default)
  decoys: [                           // your own, see "Your own decoys"
    { id: 'internal-api', paths: ['/api/internal/*'], status: 401, contentType: 'application/json', body: '{"error":"unauthorized"}' },
  ],
  exclude: ['/.env.local'],           // paths that must always reach your app
  onHit: hit => logger.warn(hit),     // send hits to your own logger instead of the console
})
```

- Leave `logins` off if your app has a real `/admin`, `/wp-admin` or `/wp-login.php`: the decoy would answer before your route does.
- `onHit` receives `{ ts, ip, method, path, decoy, user_agent }`. If it throws, the request still completes normally.
- **Visitor IPs.** In Express, EasyPot uses `req.ip`, so set Express's `trust proxy` to the number of proxies in front of your app. On plain Node, pass `trustProxy`. `easypot/web` reads `CF-Connecting-IP`, then `X-Real-IP`, then the last `X-Forwarded-For` entry, which Cloudflare, Vercel and Netlify set for you. On other setups, pass `ip: request => …` to say where to find it.

## Beside your existing proxy

### 1. Run EasyPot

On any server or container platform that your proxy or load balancer can reach over your private network. With Docker:

```bash
git clone https://github.com/Oxjade/Easy-pot.git
cd Easy-pot
docker build -t easypot .

docker run -d --name easypot --restart unless-stopped \
  -p 10.0.1.30:8080:8080 \
  -p 10.0.1.30:8081:8081 \
  -e EASYPOT_DECOYS_ONLY=true \
  -e EASYPOT_TRUST_PROXY=1 \
  -v easypot-data:/var/lib/easypot \
  easypot
```

- `10.0.1.30` is this server's private IP. Publishing on it, rather than on every interface, keeps EasyPot off the public internet.
- Port 8080 receives the decoy requests. Port 8081 is a health check for your load balancer, if it needs one.
- `EASYPOT_DECOYS_ONLY=true` means EasyPot never forwards anything: it answers decoy paths and returns 404 for anything else.
- `EASYPOT_TRUST_PROXY` is the number of proxies that add to `X-Forwarded-For` before a request reaches EasyPot: `1` for nginx or a load balancer on its own, `2` when a CDN such as Cloudflare or CloudFront sits in front of it. Getting this right is what makes the log show the visitor's address.

**Without Docker**, as a systemd service. `install.sh` installs Node.js if the server doesn't have it, creates an `easypot` system user and starts EasyPot at boot. From then on, `git pull` in the clone rebuilds and restarts it:

```bash
git clone https://github.com/Oxjade/Easy-pot.git
cd Easy-pot
./install.sh
sudo ./install.sh --service beside --listen 10.0.1.30 --trust-proxy 1
```

`--listen` is the same private IP as above; leave it out when nginx runs on this same server (EasyPot then listens on `127.0.0.1`).

Check it started:

```bash
docker logs easypot            # with Docker
journalctl -u easypot          # without
```

```text
[easypot] listening on port 8080, decoys only: anything else gets a 404
[easypot] 6 decoy(s) active, logging hits to /var/lib/easypot/easypot-hits.jsonl
[easypot] health check on port 8081
```

### 2. Send the decoy paths to it

Add the rule to whichever of these you already run.

**nginx.** Two ready-made files are in [`deploy/nginx`](../deploy/nginx):

1. Copy `easypot-upstream.conf` to `/etc/nginx/conf.d/` and set EasyPot's private address in it.
2. Copy `easypot-decoys.conf` to `/etc/nginx/snippets/`.
3. Inside each `server { }` block you want covered, add this line **above your other `location ~` blocks** (nginx uses the first regex location that matches):
   ```nginx
   include /etc/nginx/snippets/easypot-decoys.conf;
   ```
4. Test and reload:
   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

Any existing rule such as `location ~ /\. { deny all; }` keeps working for every other dotfile. The fake admin-login decoys are commented out in `easypot-decoys.conf`: turn them on only if your site has no real `/admin`, `/wp-admin` or `/wp-login.php`.

**AWS Application Load Balancer.**

1. Create a target group: protocol HTTP, port 8080, targets = EasyPot. In its health check settings, override the port to 8081 and use path `/`.
2. On your HTTPS listener, add rules that forward the decoy paths to that target group. Give them a higher priority (a lower number) than your existing rules. The paths:
   `/.env`, `/.env.local`, `/.env.production`, `/.env.backup`, `/.git/config`, `/.git/HEAD`, `/.aws/credentials`, `/backup.sql`, `/db.sql`, `/dump.sql`, `/backup.zip`
   A single rule only accepts a few path patterns, so spread the list over several rules.
3. In EasyPot's security group, allow ports 8080 and 8081 only from the load balancer's security group.

The load balancer adds the visitor's address to `X-Forwarded-For`, so `EASYPOT_TRUST_PROXY=1`, or `2` if CloudFront is in front.

**Kubernetes (ingress-nginx).** Build the image from this repository, push it to your registry, and apply:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: easypot
spec:
  replicas: 1
  selector:
    matchLabels: { app: easypot }
  template:
    metadata:
      labels: { app: easypot }
    spec:
      containers:
        - name: easypot
          image: registry.example.com/easypot:latest
          env:
            - { name: EASYPOT_DECOYS_ONLY, value: "true" }
            - { name: EASYPOT_TRUST_PROXY, value: "1" }
            - { name: EASYPOT_LOG_PATH, value: "-" }
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet: { path: /, port: 8081 }
---
apiVersion: v1
kind: Service
metadata:
  name: easypot
spec:
  selector: { app: easypot }
  ports:
    - { port: 8080, targetPort: 8080 }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: easypot-decoys
spec:
  ingressClassName: nginx
  rules:
    - host: example.com
      http:
        paths:
          - { path: /.env, pathType: Exact, backend: { service: { name: easypot, port: { number: 8080 } } } }
          - { path: /.env.local, pathType: Exact, backend: { service: { name: easypot, port: { number: 8080 } } } }
          - { path: /.env.production, pathType: Exact, backend: { service: { name: easypot, port: { number: 8080 } } } }
          - { path: /.git/config, pathType: Exact, backend: { service: { name: easypot, port: { number: 8080 } } } }
          - { path: /.aws/credentials, pathType: Exact, backend: { service: { name: easypot, port: { number: 8080 } } } }
          - { path: /backup.sql, pathType: Exact, backend: { service: { name: easypot, port: { number: 8080 } } } }
```

This is a second Ingress for the same host as your app. Exact paths take priority over your app's `/` prefix, so nothing else changes. `EASYPOT_LOG_PATH=-` sends each hit to the container's output, where your cluster's log collection picks it up.

The visitor's address only reaches EasyPot if your ingress passes it on. If the log shows addresses from inside your cluster, enable your ingress controller's real-client-IP settings: for ingress-nginx behind a cloud load balancer, that's `use-forwarded-headers` or the PROXY protocol.

### 3. Check it's working

From your own computer:

```bash
# Your real site, exactly as before
curl -I https://example.com/

# A decoy: fake credentials, served by EasyPot
curl https://example.com/.env
```

Then look at EasyPot's log. The `.env` request should be there with your computer's IP:

```bash
docker exec easypot cat /var/lib/easypot/easypot-hits.jsonl
```

```json
{"ts":"2026-11-29T09:14:02.511Z","ip":"198.51.100.24","method":"GET","path":"/.env","decoy":"env-file","user_agent":"curl/8.5.0"}
```

If the IP is your proxy's or load balancer's address instead of yours, adjust `EASYPOT_TRUST_PROXY` (see step 1).

## In front of your app

### Before you start

You need:

- **A Linux server** with a public IP. 1 vCPU and 1 GB of RAM is plenty. Ubuntu 22.04 or 24.04 is assumed below.
- **A domain** whose DNS you can edit.
- **Your app**, already running somewhere EasyPot can reach over a private network or on the same server.

Then pick the layout that matches how your app runs:

| Your app runs… | Use | EasyPot reaches it at |
|---|---|---|
| **A.** in Docker Compose | Add EasyPot and Caddy to your existing `docker-compose.yml` | its service name, e.g. `http://app:3000` |
| **B.** on another server | A separate EasyPot server, from [`deploy/protect`](../deploy/protect) | its private IP, e.g. `http://10.0.1.20:3000` |
| **C.** on this server, outside Docker (systemd, PM2, …) | [`deploy/protect`](../deploy/protect) on the same server | `http://host.docker.internal:3000` (without Docker: `http://127.0.0.1:3000`) |

Layouts B and C also run without Docker: see the end of step 3.

Layout A is the simplest to secure: your app never needs a public port at all.

### 1. Prepare the server

Install Docker (this also installs Docker Compose and starts Docker on every boot). Skip this if you'll use layout B or C without Docker:

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
```

Log out and back in for the group change to apply, then check with `docker run --rm hello-world`.

In your cloud provider's firewall (often called a *security group* or *cloud firewall*), allow inbound:

| Port | Why |
|---|---|
| 22/tcp | SSH, ideally only from your own IP |
| 80/tcp | HTTPS certificate issuance and redirects to HTTPS |
| 443/tcp | your site |
| 443/udp | HTTP/3 (optional) |

Everything else stays closed, including your app's port.

### 2. Point DNS at it

At your DNS provider, create an **A record** (and an **AAAA** record if the server has IPv6) for each hostname, pointing at the server's public IP:

```
example.com.       A    203.0.113.50
www.example.com.   A    203.0.113.50
```

Before going on, confirm it resolves to your server. HTTPS certificates can only be issued once it does:

```bash
dig +short example.com
```

### 3. Install EasyPot

**Layout A: your app runs in Docker Compose.** In the directory with your app's `docker-compose.yml`:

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

Then start everything with `docker compose up -d --build`.

**Layouts B and C: EasyPot on its own.** On the server that will face the internet:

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

Then start it with `docker compose up -d`.

**Layouts B and C without Docker.** After editing `.env` as above:

```bash
cd ../..                               # the Easy-pot directory
./install.sh                           # Node.js if missing, build, and auto-update on git pull
sudo ./install.sh --service protect    # EasyPot and Caddy as systemd services
```

This installs Caddy if it isn't there, writes its configuration from your `.env`, and runs both as services that start at boot. EasyPot listens on `127.0.0.1:8080` only, so nothing reaches it except through Caddy. In layout C your app can keep listening on `127.0.0.1`. If nginx or a load balancer already handles HTTPS on this server, add `--no-caddy` and point it at `127.0.0.1:8080`. Check it with `./install.sh --status` and `journalctl -u easypot`.

### 4. Check it's working

On the server, `docker compose ps` should show `easypot` as **(healthy)** and `caddy` as **Up**. EasyPot's startup lines (`docker compose logs easypot`):

```text
[easypot] listening on port 8080, forwarding to http://app:3000
[easypot] 6 decoy(s) active, logging hits to /var/lib/easypot/easypot-hits.jsonl
[easypot] health check on port 8081
```

Right after, EasyPot checks your app for real pages at the built-in decoy paths (WordPress has a real `/wp-login.php`, for example), leaves any it finds alone, and logs a `checked …` line listing them. The fake login pages (`/admin`, `/wp-admin`, `/wp-login.php`) only switch on after that check, so if your app is still starting, they stay off and EasyPot keeps retrying until it can check. The check runs again every 6 hours, so pages your site adds later are left alone too.

Then, from your own computer:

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

### 5. Lock down your app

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

## Behind Cloudflare

Skip this unless Cloudflare proxies your domain (orange cloud).

**In your app's code.** `easypot/web` reads Cloudflare's `CF-Connecting-IP` header by itself. With Express, count Cloudflare in `trust proxy` (for example `2` for Cloudflare plus a load balancer).

**Beside your existing proxy.** Set `EASYPOT_TRUST_PROXY=2`: Cloudflare and then your nginx or load balancer each add to `X-Forwarded-For`. Also allow ports 80 and 443 on your origin only from [Cloudflare's ranges](https://www.cloudflare.com/ips/), so nobody can reach it directly and claim to be someone else.

**In front of your app.** Two things change.

*Real visitor IPs.* Without this, every hit is logged with a Cloudflare address. Tell Caddy to trust Cloudflare and EasyPot to look one hop further:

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

*Certificates.* Use a Cloudflare Origin Certificate rather than having Caddy request one. In Cloudflare, go to **SSL/TLS → Origin Server → Create Certificate** and save the certificate and key on the server as `certs/origin.pem` and `certs/origin-key.pem`. Then:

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

## Canaries for your site

The built-in decoys are paths every scanner on the internet tries. Canaries are fake endpoints that look like they belong to **your** site, generated from your real paths: next to `/api/v1/orders` you get `/api/v1/admin/orders`, `/api/internal/orders` and `/api/v1/orders/export`; next to `/checkout.php` you get `/checkout.php.bak`. No page links to them, so the only people who ever request one are enumerating your site.

Run this from your own computer (any machine with Node 20 or later), against your own site:

```bash
npx easypot canaries https://example.com --nginx easypot-canaries.conf
```

```text
Mapping https://example.com …
  9 real path(s) from robots.txt, sitemap
  checking 28 candidate(s) against the live site …

28 canaries written to easypot-canaries.json:
  /api/v2/admin/payments
  /api/internal/payments
  /checkout.php.bak
  …
```

- It reads your `robots.txt` and sitemaps to find your real paths, generates canaries around them, then checks each one against your live site and leaves out anything your site already answers. A canary never replaces a real route.
- APIs rarely appear in sitemaps, so name your API routes too: `--path /api/v1/orders` (repeatable), or `--paths-file routes.txt` with one path per line, from your router or your access logs.
- At most 40 canaries by default (`--max` to change). Re-run it whenever your site changes: canaries that are already live are kept.

Then load the file wherever EasyPot runs:

- **In your app's code:**
  ```js
  import { readFileSync } from 'node:fs';
  const canaries = JSON.parse(readFileSync('./easypot-canaries.json', 'utf8'));
  app.use(easypot({ decoys: canaries.decoys }));
  ```
  In Next.js, `import canaries from './easypot-canaries.json'` and pass `canaries.decoys` the same way.
- **Beside your existing proxy:** mount the file into the container and set `EASYPOT_CANARIES_FILE`:
  ```bash
  -v /path/to/easypot-canaries.json:/etc/easypot/canaries.json:ro -e EASYPOT_CANARIES_FILE=/etc/easypot/canaries.json
  ```
  Then copy `easypot-canaries.conf` to `/etc/nginx/snippets/` and include it next to `easypot-decoys.conf`. Its rules are exact-match locations, so they work wherever you put them in the `server { }` block.
- **In front of your app:** mount the file the same way, under the `easypot` service's `volumes:`, and set `EASYPOT_CANARIES_FILE` in its `environment:`.

API canaries answer `401` with a JSON error, backup files answer with a fake config file, and section canaries answer `403`. EasyPot Pro maps your site on its own, including crawling your pages, your OpenAPI spec and your JavaScript, keeps the canaries current as your site changes, and answers each one in the same format as the real endpoint next to it.

## Your own decoys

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

Mount the file at `/etc/easypot/easypot.config.json` in the container:

- **In your app's code:** pass them to `easypot({ decoys: [...] })` instead; no file needed.
- **Beside your existing proxy:** add `-v /path/to/easypot.config.json:/etc/easypot/easypot.config.json:ro` to `docker run`, and add your new paths to your nginx, load balancer or ingress rule too.
- **In front of your app, layout A:** add `- ./easypot.config.json:/etc/easypot/easypot.config.json:ro` under the `easypot` service's `volumes:`.
- **In front of your app, layouts B and C:** put the file in `deploy/protect/` and uncomment the matching line in its `docker-compose.yml`.
- **Without Docker:** put the file in the root of your clone, then `sudo systemctl restart easypot`.

EasyPot refuses to start if the file has a mistake, and says which entry is wrong.

## Day-to-day operation

**The hit log.** Each decoy hit is one JSON line (`ts`, `ip`, `method`, `path`, `decoy`, `user_agent`). In your app's code, it goes to your app's logs (or `onHit`). Run as a container, it goes to `/var/lib/easypot/easypot-hits.jsonl`. Watch that live:

```bash
# Beside your existing proxy
docker exec easypot tail -f /var/lib/easypot/easypot-hits.jsonl

# In front of your app
docker compose exec easypot tail -f /var/lib/easypot/easypot-hits.jsonl

# Without Docker
sudo tail -f /var/lib/easypot/easypot-hits.jsonl
```

Any log shipper (Vector, Fluent Bit, Promtail, the Datadog agent…) can forward it to the tool you already use. Or set `EASYPOT_LOG_PATH=-` to write hits to the container's output instead. The file rotates to `easypot-hits.jsonl.1` when it reaches 50 MB; set `EASYPOT_LOG_MAX_MB` to change that.

**Update EasyPot.**

- **In your app's code:** `npm install github:Oxjade/Easy-pot` again, then deploy.
- **Beside your existing proxy:** `git pull` in your clone, `docker build -t easypot .`, then `docker rm -f easypot` and run the same `docker run` command again. The hit log is kept in its volume.
- **In front of your app, layout A:** `git -C easypot pull`, then `docker compose up -d --build`.
- **In front of your app, layouts B and C:** `git pull` in `Easy-pot/deploy/protect`, then `docker compose up -d --build`.
- **Without Docker:** `git pull` in your clone. That's all: it rebuilds and restarts the service by itself (if your user can't `sudo` without a password, it asks you to run `sudo ./install.sh --update`).

Your `.env`, `Caddyfile`, nginx files and `easypot.config.json` are never touched by an update.

**Restarts and reboots** are handled for you: with Docker everything runs with `restart: unless-stopped` and Docker starts on boot; without Docker, systemd restarts EasyPot if it stops and starts it on boot.

**Backups:** there's nothing critical to back up. The hit log is in the `easypot-data` volume; in front of your app, certificates are in `caddy-data` and are re-issued automatically if lost.

**Remove EasyPot.**

- **In your app's code:** remove the line and `npm uninstall easypot`.
- **Beside your existing proxy:** remove the routing rule (or the `include` line) and reload, then `docker rm -f easypot`.
- **Without Docker:** `sudo ./install.sh --uninstall`, plus the routing rule if you're beside your proxy. The hit log stays in `/var/lib/easypot` until you delete it.
- **In front of your app:** `docker compose down` (add `-v` to delete the hit log and certificates too). In layout A, also remove the `easypot` and `caddy` services and give your app back its `ports:`.

## Troubleshooting

**`easypot` keeps restarting.** Check its logs (`docker logs easypot` or `docker compose logs easypot`). EasyPot refuses to start on a configuration mistake and says what's wrong: no upstream set (in front of your app), an upstream set in decoys-only mode (beside your proxy), an upstream that isn't an `http://` or `https://` URL, or a malformed decoy in `easypot.config.json`.

**A decoy path shows your site's own 403 or 404 page.** In your app's code, `easypot()` must be added before your other routes and middleware. Beside your proxy, the rule isn't reaching EasyPot: in nginx, the `include` must come before any other regex `location` that matches dotfiles, such as `location ~ /\.`. On a load balancer, the EasyPot rules need a higher priority than your existing ones.

**Your site returns "Bad gateway" (in front of your app).** EasyPot is running but can't reach your app. Test from inside the container, using your `UPSTREAM` value:

```bash
docker compose exec easypot wget -qO- -T 5 http://app:3000/
```

If that fails: check the service name or IP and the port; in layout C, make sure the app listens on `0.0.0.0`; in layout B, make sure the app server's firewall allows the EasyPot server.

**No HTTPS, or a certificate error (in front of your app).** Run `docker compose logs caddy`. Almost always, either DNS doesn't point at this server yet (`dig +short example.com`), or ports 80 and 443 are closed in your cloud firewall.

**Every hit has the same IP.**
- If you're testing from the server itself, you'll see a local or Docker network address. Test from another machine.
- Otherwise the number of trusted proxies is wrong: Express's `trust proxy`, `trustProxy`, or `EASYPOT_TRUST_PROXY`, depending on how you run it. See [Behind Cloudflare](#behind-cloudflare) if a CDN is involved.

**A real page on your site now shows a fake login or file.** In your app's code, turn `logins` off or add the path to `exclude`. In front of your app, add its path to `exclude` (see [Your own decoys](#your-own-decoys)) and run `docker compose up -d`. EasyPot already leaves alone every real page it can detect, and keeps the fake login pages off until it has checked; pages it can't detect, such as client-side routes in a single-page app, need `exclude`.
