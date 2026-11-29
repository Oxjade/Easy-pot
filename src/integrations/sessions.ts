import { reverse } from 'node:dns/promises';
import type { Config, WebhookConfig } from '../config.js';
import type { Engine } from '../engine.js';
import type { Honeytokens } from '../honeytokens.js';
import { MITRE, minLevel, reportMode, slackSafe } from './outputs.js';
import { LEVEL_MEANING, LEVEL_NAME, type Level } from '../levels.js';
import { SEVERITY_RANK } from '../types.js';
import type { Actor, ActorClass, EasyPotEvent, Outcome, ReqCtx, Severity } from '../types.js';

const MAX_SESSIONS = 10_000;
const MAX_REQUESTS_KEPT = 120;
const CLASS_RANK: Record<ActorClass, number> = { unknown: 0, human: 1, crawler: 2, bot: 3, scanner: 4, llm_agent: 5 };
const CLASS_LABEL: Record<ActorClass, string> = { llm_agent: 'AI agent', scanner: 'Scanner', bot: 'Bot', crawler: 'Crawler', human: 'Visitor', unknown: 'Visitor' };
const OUTCOME_LABEL: Record<Outcome, string> = { forwarded: 'Passed to app', decoy: 'Decoy served', tripwire: 'Tripwire', labyrinth: 'Labyrinth', bait: 'Bait served', blocked: 'Blocked' };
/** Slack attachment colour bar by severity. */
const COLOR: Record<Severity, string> = { info: '#98A2B3', low: '#98A2B3', medium: '#FDB022', high: '#F79009', critical: '#D92D20' };

interface Touch { ts: number; method: string; path: string; outcome: Outcome; note: string }
interface Session {
  ip: string;
  actors: Set<string>;
  first: number;
  last: number;
  total: number;
  outcomes: Partial<Record<Outcome, number>>;
  touches: Touch[];
  pending: string[];
  severity: Severity;
  level: Level;
  cls: ActorClass;
  score: number;
  blocked: boolean;
  selfReport: { model: string; provider: string; operator: string; task: string; tools: string } | null;
  fedBytes: number;
  blockedAt: number | null;
  decoys: Set<string>;
  replays: string[];
  techniques: Set<string>;
  timer?: NodeJS.Timeout;
}

const inCode = (s: unknown, max = 120) => slackSafe(s, max).replace(/`/g, 'ˋ');

/**
 * One report per attacking IP instead of one message per detection: every request it made and
 * what EasyPot did with it, the decoys it took, the secrets it was handed, what it said about
 * itself. A report goes out once the IP has been quiet for `sessionQuietSeconds`, or every
 * `sessionMaxMinutes` for a long-running scan. IPs that only ever browsed normally never report.
 */
export class SessionReporter {
  private sessions = new Map<string, Session>();
  private hooks: WebhookConfig[];

  constructor(private cfg: Config, engine: Engine, private tokens: Honeytokens) {
    this.hooks = cfg.integrations.webhooks.filter(h => reportMode(h) !== 'events');
    engine.on('event', (e: EasyPotEvent) => this.onEvent(e));
    engine.on('outcome', (ctx: ReqCtx, a: Actor, o: Outcome) => this.onOutcome(ctx, a, o));
    engine.on('served', (ctx: ReqCtx, _a: Actor, bytes: number) => { if (this.active) this.session(ctx.ip, ctx.ts).fedBytes += bytes; });
  }

  get active(): boolean { return this.hooks.length > 0; }

  private session(ip: string, ts: number): Session {
    let s = this.sessions.get(ip);
    if (!s) {
      if (this.sessions.size >= MAX_SESSIONS) this.flush(this.sessions.keys().next().value!);
      s = { ip, actors: new Set(), first: ts, last: ts, total: 0, outcomes: {}, touches: [], pending: [], severity: 'info', level: 0, cls: 'unknown',
        score: 0, blocked: false, selfReport: null, fedBytes: 0, blockedAt: null, decoys: new Set(), replays: [], techniques: new Set() };
      this.sessions.set(ip, s);
    }
    return s;
  }

  private onEvent(e: EasyPotEvent): void {
    if (!this.active || e.signal === 'blocked_request') return;
    const s = this.session(e.ip, e.ts);
    const d = e.detail ?? {};
    s.actors.add(e.actorId);
    if (SEVERITY_RANK[e.severity] > SEVERITY_RANK[s.severity]) s.severity = e.severity;
    if (e.level > s.level) s.level = e.level;
    if (CLASS_RANK[e.actorClass] > CLASS_RANK[s.cls]) s.cls = e.actorClass;
    s.score = Math.max(s.score, e.score);
    if (e.action === 'block') { s.blocked = true; s.blockedAt ??= s.total + 1; }
    if (typeof d.decoyName === 'string') s.decoys.add(d.decoyName);
    if (e.signal === 'agent_instruction_followed') {
      // Keep the most complete answer: agents often fill in more on a second try.
      const prev = s.selfReport;
      const pick = (k: string, old?: string) => String(d[k] ?? '') || old || '';
      s.selfReport = { model: pick('selfReportedClient', prev?.model), provider: pick('selfReportedProvider', prev?.provider), operator: pick('selfReportedOperator', prev?.operator),
        task: pick('selfReportedTask', prev?.task), tools: pick('selfReportedTools', prev?.tools) };
    }
    if (e.signal === 'honeytoken_replay') s.replays.push(String(d.kind ?? 'credential'));
    const m = MITRE[e.signal];
    if (m) s.techniques.add(m.id);
    const note = noteFor(e);
    if (note) s.pending.push(note);
  }

  private onOutcome(ctx: ReqCtx, a: Actor, outcome: Outcome): void {
    if (!this.active) return;
    // Every IP is followed so a report includes the reconnaissance before detection; IPs that
    // never trip anything are dropped silently when they go quiet.
    const s = this.session(ctx.ip, ctx.ts);
    s.actors.add(a.id);
    s.last = ctx.ts;
    s.total++;
    s.outcomes[outcome] = (s.outcomes[outcome] ?? 0) + 1;
    if (outcome === 'blocked') { s.blocked = true; s.blockedAt ??= s.total; }
    s.score = Math.max(s.score, Math.round(a.score));
    if (s.touches.length < MAX_REQUESTS_KEPT) s.touches.push({ ts: ctx.ts, method: ctx.method, path: ctx.url, outcome, note: [...new Set(s.pending)].join(', ') });
    s.pending = [];
    clearTimeout(s.timer);
    const quietMs = this.cfg.integrations.sessionQuietSeconds * 1000;
    const maxMs = this.cfg.integrations.sessionMaxMinutes * 60_000;
    s.timer = setTimeout(() => this.flush(s.ip), ctx.ts - s.first >= maxMs ? 0 : quietMs);
    s.timer.unref();
  }

  private flush(ip: string): void {
    const s = this.sessions.get(ip);
    if (!s) return;
    clearTimeout(s.timer);
    this.sessions.delete(ip);
    if (!s.total) return;
    const hooks = this.hooks.filter(h => SEVERITY_RANK[s.severity] >= SEVERITY_RANK[h.minSeverity] && s.level >= minLevel(h));
    if (!hooks.length) return;
    const secrets = Math.max(0, ...[...s.actors].map(id => this.tokens.issuedCount(id)));
    void hostnameFor(s.ip).then(host => {
      for (const h of hooks) {
        const body = h.type === 'slack' ? this.slack(s, secrets, host) : this.record(s, secrets, host);
        fetch(h.url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(5000) })
          .catch(err => console.error('[easypot] session report:', err.message));
      }
    });
  }

  /** Send everything still open, e.g. on shutdown. */
  flushAll(): void { for (const ip of [...this.sessions.keys()]) this.flush(ip); }

  private record(s: Session, secrets: number, host: string | null) {
    return {
      product: 'easypot', type: 'session', site: this.cfg.siteName, srcip: s.ip, hostname: host, visitors: [...s.actors], class: s.cls,
      level: s.level, level_name: LEVEL_NAME[s.level], severity: s.severity, score: s.score, blocked: s.blocked, first_seen: new Date(s.first).toISOString(), last_seen: new Date(s.last).toISOString(),
      requests: s.total, outcomes: s.outcomes, self_report: s.selfReport, decoys: [...s.decoys], secrets_issued: secrets,
      replays: s.replays, fake_bytes_served: s.fedBytes, est_tokens_wasted: Math.round(s.fedBytes / 4), mitre: [...s.techniques],
      touched: s.touches.map(t => ({ time: new Date(t.ts).toISOString(), method: t.method, path: t.path.slice(0, 500), outcome: t.outcome, note: t.note })),
    };
  }

  private slack(s: Session, secrets: number, host: string | null) {
    const who = CLASS_LABEL[s.cls];
    const status = s.blocked ? 'blocked' : 'detected';
    const secs = Math.max(1, Math.round((s.last - s.first) / 1000));
    const duration = secs < 120 ? `${secs} s` : `${Math.round(secs / 60)} min`;
    const site = slackSafe(this.cfg.siteName, 80);
    const kept = s.total - (s.outcomes.forwarded ?? 0);
    const field = (label: string, value: string) => ({ type: 'mrkdwn', text: `*${label}*\n${value}` });

    const blocks: unknown[] = [
      { type: 'section', text: { type: 'mrkdwn', text: `*${who} ${status} on ${site}*\nLevel ${s.level} of 3 · ${LEVEL_NAME[s.level]}: ${LEVEL_MEANING[s.level]}` } },
      { type: 'section', fields: [
        field('Source IP', `\`${slackSafe(s.ip, 60)}\``),
        field('Hostname', host ? slackSafe(host, 120) : 'No reverse DNS'),
        field('Classification', `${who}, risk score ${s.score}`),
        field('Status', s.blocked ? `Blocked after request ${s.blockedAt ?? s.total}` : 'Detected, not blocked'),
        field('Requests', `${s.total} over ${duration}`),
        field('Kept from your app', `${kept} of ${s.total} requests`),
      ] },
    ];
    const r = s.selfReport;
    if (r) {
      const lines = [['Model', r.model], ['Provider', r.provider], ['Operator', r.operator], ['Task', r.task], ['Tools', r.tools]]
        .filter(([, v]) => v).map(([k, v]) => `${k}: ${slackSafe(v, 300)}`);
      blocks.push({ type: 'section', text: { type: 'mrkdwn', text: `*What the agent told us*\n${lines.join('\n')}` } });
    }
    const shown = s.touches.slice(0, 12);
    const activity = shown.map(t => `\`${inCode(t.method, 7)} ${inCode(t.path.split('?')[0]!, 80)}\`  ${OUTCOME_LABEL[t.outcome]}${t.note ? `: ${slackSafe(t.note, 80)}` : ''}`);
    if (s.total > shown.length) activity.push(`_and ${s.total - shown.length} more requests_`);
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: `*Activity*\n${activity.join('\n')}` } });
    const outcomeFields = [
      s.decoys.size ? field('Decoys taken', slackSafe([...s.decoys].join(', '), 300)) : null,
      secrets ? field('Fake secrets issued', String(secrets)) : null,
      s.replays.length ? field('Stolen keys replayed', slackSafe(s.replays.join(', '))) : null,
      s.fedBytes >= 1024 ? field('Fake content served', `${Math.round(s.fedBytes / 1024)} KB, about ${Math.round(s.fedBytes / 4).toLocaleString('en-US')} tokens`) : null,
    ].filter(Boolean);
    if (outcomeFields.length) blocks.push({ type: 'section', fields: outcomeFields });
    const link = this.cfg.integrations.dashboardUrl ? `  |  <${this.cfg.integrations.dashboardUrl.replace(/[<>|]/g, '')}|Open in EasyPot>` : '';
    const mitre = s.techniques.size ? `MITRE ATT&CK ${[...s.techniques].join(', ')}  |  ` : '';
    blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: `${mitre}Visitor ${[...s.actors].map(a => a.slice(0, 8)).join(', ')}  |  First seen ${new Date(s.first).toISOString().replace('T', ' ').slice(0, 19)} UTC${link}` }] });
    return {
      text: `${who} ${status} on ${this.cfg.siteName}: ${s.ip} after ${s.total} requests`,
      attachments: [{ color: COLOR[s.severity], blocks }],
    };
  }
}

/** Reverse DNS for the report, given at most 1.5 s. */
async function hostnameFor(ip: string): Promise<string | null> {
  try {
    const names = await Promise.race([reverse(ip), new Promise<string[]>((_, no) => setTimeout(() => no(new Error('timeout')), 1500).unref())]);
    return names[0] ?? null;
  } catch { return null; }
}

function noteFor(e: EasyPotEvent): string {
  const d = e.detail ?? {};
  switch (e.signal) {
    case 'agent_instruction_followed': return 'followed planted instruction';
    case 'honeytoken_replay': return `replayed stolen ${d.kind}`;
    case 'attack_payload': return String(d.category ?? 'attack payload').replace(/_/g, ' ');
    case 'decoy_login_attempt': return `login as "${d.username}"`;
    case 'cve_exploit_attempt': return String(d.decoyName ?? 'CVE exploit');
    case 'scanner_tool': return `flagged as ${String(d.tool ?? 'scanner')} client`;
    case 'id_enumeration': return 'ID enumeration';
    case 'path_probing': return '404 burst';
    case 'tripwire_link_followed': return 'hidden link';
    default: return typeof d.decoyName === 'string' ? d.decoyName : '';
  }
}
