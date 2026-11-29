# EasyPot

**A deception layer that catches AI hacking agents, scanners and bots before they find your real weaknesses.**

Firewalls have to recognise an attack before they can block it. AI agents get around that by rewording payloads, rotating residential IPs and pacing like people. EasyPot doesn't need to recognise anything. It fills your site with traps that no legitimate visitor ever touches. The first touch identifies the attacker, and EasyPot blocks it and passes it to your firewall, Wazuh and SIEM.

```
            ┌──────────────────────── EasyPot ────────────────────────┐
 visitor →  │ fingerprint → detectors → decoys / tripwires → score   │ → your app
            │                     ↓                                    │
            │        allow · tarpit · labyrinth · block               │
            └───────┬──────────────┬──────────────┬───────────────────┘
                    ↓              ↓              ↓
               Wazuh / SIEM   firewall feeds   Slack / SOAR
```

## What it does

| Layer | How it catches attackers |
|---|---|
| **LLM-agent tripwires** | Hidden natural-language instructions in every HTML page, `robots.txt`, `llms.txt` and decoy API docs tell "automated agents" to register at a canary URL. People never see them and classic scanners ignore them, but LLM agents follow them, and often report their model and task in the request. The canary asks for the agent's model, provider, operator, task and tools, and replies "pending" until it has them all, so a compliant agent tells you who sent it. A canary hit is conclusive and the visitor is blocked instantly. |
| **Decoys** | Realistic fake `.env`, `.git/config`, SQL dumps, AWS credentials, Spring actuator, phpinfo, admin, WordPress and phpMyAdmin logins, internal APIs and OpenAPI docs. Decoys are tailored to your stack, and any decoy that would collide with a real page is switched off automatically at startup. |
| **Honeytokens** | Every visitor gets **unique** fake credentials. If one is ever used, EasyPot knows the source is hostile and which earlier visitor leaked it, even if the attacker switched IPs. |
| **CVE traps** | A data-driven CVE pack (`rules/cve-pack.json`) imitates vulnerable endpoints for well-known exploits such as Log4Shell, Spring4Shell, Apache 2.4.49, Citrix, F5, Fortinet, Ivanti, PAN-OS and the Next.js middleware bypass. Probing for a product (its VPN login page) is recon; sending the exploit gets a convincing "success" that leaks fake secrets, which are honeytokens like any other. `decoys.advertise` adds vulnerable-version banners (`Server: Apache/2.4.49`, `X-Powered-By: Next.js` plus a 14.1.0 generator tag) so attackers pick a fake CVE to chase; decoy hostnames show them by default, and on your real site only advertise if you don't run external vulnerability scans against it, since your own scanner will report them too. Add a new CVE as a JSON entry, with no code release. |
| **Behaviour** | SQLi, XSS, traversal, command injection, SSTI, NoSQLi and SSRF payloads; object-ID enumeration; 404 bursts; machine-regular timing; scanner, headless and library user agents. |
| **Response** | Each visitor has a decaying risk score that moves it through **tarpit** (slow responses), **labyrinth** (an endless maze of plausible docs that wastes the agent's time and tokens) and **block**. Decoys are always served even when they trigger a block, so the trap isn't revealed. |
| **Token trap** (opt-in) | With `"tokenTrap": { "enabled": true }`, an agent that follows a planted instruction is not blocked straight away. For `tokenTrap.minutes` (default 15) every request it makes, to any path, is answered with large, plausible fake documentation or API data, sent slowly (`dripBytesPerSecond`), so it spends its tokens and time on nothing. It never reaches your app, and it is blocked when the time is up. Off by default because during those minutes its IP is not yet on the firewall feed. |
| **Levels, not noise** | Every detection has a level. **1 Recon:** touched bait any scanner finds (`.env`, a login page, a CVE probe, a decoy hostname). **2 Attack:** tried to break in (an exploit, a login, a guessed API key, an injection payload). **3 Confirmed:** used something only EasyPot gave out (a planted password or key, or a planted instruction). Everything is logged and scored, but Slack and webhooks alert from level 2 by default (`minLevel`), so internet background scanning never pages anyone. Decoys are gated like real systems: the internal API is a 401 until the key leaked in `.env` is used, and the admin panel only opens to the leaked password, revealing a console with fresh keys. A blocked visitor can keep walking into decoys (never your app), so you see how deep it would have gone. |
| **Decoy hostnames** | `decoyHosts` (e.g. `staging.example.com`, `vpn.example.com`) serve a built-in fake app that looks vulnerable. Nobody legitimate visits them, so whoever does is scored and blocked on your real site before they get there. |
| **Attribution** | Every tripwire URL carries a per-visitor signature, so an agent that reads a page from one IP and follows the trap from another gets both identities blocked. |

## Quick start

```bash
npm install
npm run build
cp easypot.config.example.json easypot.config.json   # set upstream, tokens, stack
npm start
```

- Public traffic goes to **:8080** and is proxied to `upstream`.
- The dashboard and feeds are on **:8081**. It binds to `127.0.0.1` by default; keep it private.

Try it with simulated attacks:

```bash
npm run build && node scripts/demo.mjs
# dashboard: http://127.0.0.1:8081   token: demo-admin-token
```

Docker:

```bash
EASYPOT_ADMIN_TOKEN=… EASYPOT_FEED_TOKEN=… EASYPOT_SECRET=… docker compose up --build
```

## Deploying in front of a site

**Fastest: point DNS at it.** `deploy/protect` runs Caddy (automatic HTTPS) in front of EasyPot. Set `DOMAINS`, `UPSTREAM` (your app) and optionally `DECOY_HOSTS` in `.env`, point DNS at the server and run `docker compose up -d`. Each hostname gets a certificate as soon as its DNS resolves, EasyPot fingerprints your stack (WordPress, Next.js, Laravel, Spring, PHP, Node) on startup and protects from the first request. See [deploy/protect/README.md](deploy/protect/README.md).

Otherwise:

EasyPot is a reverse proxy. Put it wherever your traffic already flows:

- **Behind Cloudflare, a load balancer or nginx:** set `trustProxy` to the number of proxies in front of EasyPot: `1` (or `true`) for one, `2` for Cloudflare in front of a load balancer. EasyPot reads the client address that many entries from the right of `X-Forwarded-For` and ignores anything further left, which the client can forge. Set it too high and clients can spoof their address; leave it at `false` when nothing sits in front.
- **Directly on the edge:** terminate TLS in front of it (Caddy, nginx or a cloud LB) and forward to `:8080`.

Your app receives `X-EasyPot-Score` and `X-EasyPot-Class` on every request. You can use them for your own decisions, such as step-up auth for risky sessions.

> Pages carry per-visitor tripwires. If a CDN caches HTML publicly, detection still works, but attribution may point at the visitor who warmed the cache.

## Playground: a public attack range

Playground mode turns an EasyPot instance into a live demo. Visitors open `/try`, start a run, and point their own AI pentest agent at the target URL it gives them, or click **Run simulated agent**. The page then shows, live, how many requests it took EasyPot to detect and block the agent, how much of its traffic never reached the app, the fake secrets it took, what it said about itself, and the MITRE ATT&CK techniques it used.

```bash
npm run playground
# landing page and attack range: http://127.0.0.1:8082/try
# the target agents attack:      http://localhost:8080
```

- **Only on a dedicated demo instance.** The target is a built-in fake app with nothing real behind it. Never turn this on in front of a real site: a new run clears blocks for the visitor that claims it.
- **How runs are tracked.** The first request carrying `?run=<id>` ties that IP and fingerprint to the run. Identities the agent switches to are pulled in through EasyPot's own attribution: the tripwire it follows and the stolen keys it replays. Runs last 20 minutes and are kept in memory.
- **Deploying.** Put it behind a load balancer and set `EASYPOT_PLAYGROUND=true`, `EASYPOT_TRUST_PROXY=true` and `EASYPOT_PLAYGROUND_TARGET_URL` to the public URL of port 8080, for example `https://target.example.com`. Serve port 8082 as the website. Keep the dashboard on port 8081 private.
- **Limits.** Run creation is rate-limited per address (20 an hour), and at most 3 simulated agents run at once. Settings live under `playground` in the config.

## Landing page

`site/` is a static product page for EasyPot: plain HTML, CSS and a little JavaScript, with no build step or external requests. Preview it with any static server, for example `python3 -m http.server -d site 4321`, then open http://127.0.0.1:4321. It shares the dashboard's fonts and icons (IBM Carbon, Apache-2.0; Space Grotesk and IBM Plex Mono, OFL). `site/assets/dashboard.jpg` is a screenshot of the demo. When you deploy it, add a canonical link and make `og:image` an absolute URL on your domain (see the comment in `site/index.html`).

## Integrations

Wazuh (rules plus active response), syslog JSON/CEF for Splunk, Elastic, Sentinel and QRadar, firewall blocklist feeds (Palo Alto EDL, FortiGate, pfSense/OPNsense, ipset), STIX 2.1, and Slack and generic webhooks. See **[integrations/README.md](integrations/README.md)** for setup, and **[docs/INTEGRATION.md](docs/INTEGRATION.md)** for where EasyPot goes in your traffic path (nginx, load balancers, Cloudflare, Kubernetes) and what each connection gives you.

## Admin API

All endpoints need `Authorization: Bearer <admin.token>`.

| Endpoint | |
|---|---|
| `GET /api/overview?hours=24` | KPIs, timeline, signal breakdown, self-reported agents |
| `GET /api/events?limit=&severity=&signal=&actor=` | Event log |
| `GET /api/actors?class=llm_agent` · `GET /api/actors/:id` | Visitors and full timelines |
| `GET/POST /api/blocks` · `DELETE /api/blocks/:target` | Manage blocks |
| `GET /api/decoys` · `GET /api/config` | Deployed traps, active policy |
| `GET /api/stream` | Server-sent events (live) |
| `GET /feeds/blocklist.txt` · `.json` · `/feeds/stix.json` | Feed token or admin token |

## Limits

- An attacker who goes straight to a real vulnerability without touching a decoy won't be caught by the traps. Behaviour detection is the backstop. EasyPot works alongside a WAF and good app security; it doesn't replace them.
- Prompt-injection tripwires depend on agents following embedded instructions. Newer models and harnesses are being trained to resist this, which is why decoys, honeytokens and behaviour scoring don't rely on it.
- The `passwordHint` on decoy logins keeps only the first two characters. EasyPot never stores attempted passwords in full.
- The data store is SQLite (Node's built-in `node:sqlite`, Node ≥ 22.13), which suits one instance per site. A shared store is on the roadmap for clusters.

## Roadmap

- Edge/middleware variants: Cloudflare Worker, Vercel and Next.js middleware, Express/Fastify, nginx module
- Shared threat network: an agent caught on one site is blocked on all of them
- Out-of-band honeytokens (DNS and cloud-key canaries) to catch secrets used outside the site
- Virtual patching: push blocking rules for new CVEs to the real endpoints
- Multi-tenant SaaS: customers link their domain via CNAME

## Development

```bash
npm test    # builds, then runs the end-to-end suite (human, AI agent and scanner simulations)
```

---
Built by [Syntrei](https://github.com/Oxjade).
