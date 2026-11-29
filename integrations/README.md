# Connecting EasyPot to your security stack

EasyPot works in three directions: it **sends detections out** to your SIEM, it **pushes blocks out** to your firewalls, and it **shares threat intel** with other platforms.

## Wazuh

1. Make sure the JSON event log is on in `easypot.config.json`:
   ```json
   "integrations": { "fileLog": { "enabled": true, "path": "/var/lib/easypot/events.jsonl", "minSeverity": "low" } }
   ```
2. On the Wazuh **agent** on the EasyPot host, add the `<localfile>` block from [`wazuh/ossec.conf.snippet.xml`](wazuh/ossec.conf.snippet.xml).
3. On the Wazuh **manager**, copy [`wazuh/easypot_rules.xml`](wazuh/easypot_rules.xml) to `/var/ossec/etc/rules/`. Add the `<active-response>` block from the snippet, then restart the manager.

When EasyPot catches an AI agent, a honeytoken replay or a CVE exploit, Wazuh raises a level 13–14 alert tagged with MITRE ATT&CK. It then runs `firewall-drop` on every agent, so that IP is blocked across all the customer's servers.

| Rule | Level | Fires on |
|---|---|---|
| 100710 | 13 | AI agent followed injected instructions |
| 100711 | 14 | Stolen decoy credential used |
| 100712 | 13 | CVE exploit attempt |
| 100713 | 10 | EasyPot blocked an IP |
| 100714 | 11 | Login attempt on a decoy panel |
| 100715 | 10 | Decoy secrets / DB dump / source retrieved |
| 100730 | 12 | 5+ high-severity events from one IP within 5 minutes |

## Splunk, Elastic, Sentinel, QRadar, and other SIEMs (syslog)

```json
"syslog": { "enabled": true, "host": "siem.internal", "port": 514, "protocol": "udp", "format": "cef", "minSeverity": "low" }
```
- `format: "cef"` for ArcSight, QRadar or Sentinel (CEF connector).
- `format: "json"` for Splunk, Elastic or Graylog.

Messages are framed as RFC 5424 using facility local0. Each event carries MITRE ATT&CK technique IDs.

## Firewalls (pull-based blocklist)

The admin server publishes a live list of blocked IPs, one per line:

```
https://<easypot-admin>/feeds/blocklist.txt?token=<feedToken>
```

| Firewall | Where to add it |
|---|---|
| Palo Alto | Objects → External Dynamic Lists → IP List, then use it in a deny policy |
| FortiGate | Security Fabric → External Connectors → Threat Feeds → IP Address |
| pfSense / OPNsense | Firewall → Aliases → URL Table (IPs) |
| Sophos XG | Hosts and services → IP host list (scheduled import) |
| Linux hosts | [`firewall/easypot-ipset-sync.sh`](firewall/easypot-ipset-sync.sh) from cron |

If the firewall can't add a query string, the feed also accepts the token as an `Authorization: Bearer` header or as the password in HTTP Basic auth.

## Threat intel (STIX 2.1)

```
/feeds/stix.json     STIX 2.1 bundle of IP indicators (MISP, OpenCTI, TAXII ingest)
/feeds/blocklist.json  blocklist with reasons and expiry
```

## Alerts (Slack and webhooks)

```json
"webhooks": [
  { "url": "https://hooks.slack.com/services/…", "type": "slack", "minSeverity": "medium", "minLevel": 2 },
  { "url": "https://soar.example.com/hooks/easypot", "type": "generic", "minSeverity": "medium" }
],
"sessionQuietSeconds": 45,
"sessionMaxMinutes": 10,
"dashboardUrl": "https://easypot.internal:8081"
```

**Alerts follow attacker levels.** Each detection has a `level`: **1 Recon** (touched bait any scanner finds), **2 Attack** (exploit, login, guessed key, injection), **3 Confirmed** (used a credential or instruction EasyPot planted). Webhooks and Slack alert from `minLevel` (default 2), so bots that fetch `/.env` on every IP on the internet are logged, scored and blocked, but never page anyone. Set `"minLevel": 1` to see everything, or `3` for proof-only alerts. The event log and syslog always get every level, with `level` and `level_name` fields.

**Slack gets one report per attacking IP.** EasyPot follows each IP and, once it has been quiet for `sessionQuietSeconds` (or every `sessionMaxMinutes` during a long scan), posts a single message, colour-coded by severity:

- a headline: what it is and what happened ("AI agent blocked on Acme"), and the deepest level it reached;
- the source IP, its reverse DNS hostname, classification, the request it was blocked at, total requests, and how many never reached your app;
- what the agent told us, if it followed a planted instruction: model, provider, operator, task and tools;
- its activity, in order: method, path and what EasyPot did (passed to app, decoy served, tripwire, labyrinth, bait served, blocked);
- decoys taken, fake secrets issued, stolen keys replayed, and how much fake content it read (KB and estimated tokens);
- the MITRE ATT&CK techniques, the visitor id, and a link to the dashboard when `dashboardUrl` is set.

A generic webhook set to `"report": "sessions"` gets the same report as JSON, with `srcip`, `hostname`, `fake_bytes_served` and `est_tokens_wasted`.

IPs that never trip a detection at `minSeverity` or above never produce a report. Everything an attacker controls (agent names, paths, usernames) is escaped, so it can't mention `@channel` or add links.

**Generic webhooks get one JSON record per detection**: the same record that goes to the event log, so they work directly with Shuffle, TheHive, Tines or XSOAR playbooks. These are limited to one per visitor, per signal, every 10 minutes.

Set `"report"` on any webhook to choose: `"sessions"` (one report per IP), `"events"` (one message per detection) or `"both"`. A generic webhook with `"sessions"` receives the per-IP report as JSON (`"type": "session"`) with the full request list.
