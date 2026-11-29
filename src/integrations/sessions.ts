import type { Config, WebhookConfig } from '../config.js';
import type { Engine } from '../engine.js';
import type { Honeytokens } from '../honeytokens.js';
import { MITRE, reportMode, slackSafe } from './outputs.js';
import { SEVERITY_RANK } from '../types.js';
import type { Actor, ActorClass, EasyPotEvent, Outcome, ReqCtx, Severity } from '../types.js';

const MAX_SESSIONS = 10_000;
const MAX_REQUESTS_KEPT = 120;
const CLASS_RANK: Record<ActorClass, number> = { unknown: 0, human: 1, crawler: 2, bot: 3, scanner: 4, llm_agent: 5 };
const CLASS_LABEL: Record<ActorClass, string> = { llm_agent: 'AI agent', scanner: 'Scanner', bot: 'Bot', crawler: 'Crawler', human: 'Visitor', unknown: 'Visitor' };
const OUTCOME_LABEL: Record<Outcome, string> = { forwarded: 'reached app', decoy: 'decoy', tripwire: 'tripwire', labyrinth: 'labyrinth', bait: 'bait', blocked: 'blocked' };
const ICON: Record<Severity, string> = { info: '⚪', low: '🔵', medium: '🟡', high: '🟠', critical: '🔴' };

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
  cls: ActorClass;
  score: number;
  blocked: boolean;
  selfReport: { client: string; task: string } | null;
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
  }

  get active(): boolean { return this.hooks.length > 0; }

  private session(ip: string, ts: number): Session {
    let s = this.sessions.get(ip);
    if (!s) {
      if (this.sessions.size >= MAX_SESSIONS) this.flush(this.sessions.keys().next().value!);
      s = { ip, actors: new Set(), first: ts, last: ts, total: 0, outcomes: {}, touches: [], pending: [], severity: 'info', cls: 'unknown',
        score: 0, blocked: false, selfReport: null, decoys: new Set(), replays: [], techniques: new Set() };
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
    if (CLASS_RANK[e.actorClass] > CLASS_RANK[s.cls]) s.cls = e.actorClass;
    s.score = Math.max(s.score, e.score);
    if (e.action === 'block') s.blocked = true;
    if (typeof d.decoyName === 'string') s.decoys.add(d.decoyName);
    if (e.signal === 'agent_instruction_followed') s.selfReport = { client: String(d.selfReportedClient ?? ''), task: String(d.selfReportedTask ?? '') };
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
    if (outcome === 'blocked') s.blocked = true;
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
    const secrets = Math.max(0, ...[...s.actors].map(id => this.tokens.issuedCount(id)));
    for (const h of this.hooks) {
      if (SEVERITY_RANK[s.severity] < SEVERITY_RANK[h.minSeverity]) continue;
      const body = h.type === 'slack' ? this.slack(s, secrets) : this.record(s, secrets);
      fetch(h.url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(5000) })
        .catch(err => console.error('[easypot] session report:', err.message));
    }
  }

  /** Send everything still open, e.g. on shutdown. */
  flushAll(): void { for (const ip of [...this.sessions.keys()]) this.flush(ip); }

  private record(s: Session, secrets: number) {
    return {
      product: 'easypot', type: 'session', site: this.cfg.siteName, srcip: s.ip, visitors: [...s.actors], class: s.cls,
      severity: s.severity, score: s.score, blocked: s.blocked, first_seen: new Date(s.first).toISOString(), last_seen: new Date(s.last).toISOString(),
      requests: s.total, outcomes: s.outcomes, self_report: s.selfReport, decoys: [...s.decoys], secrets_issued: secrets,
      replays: s.replays, mitre: [...s.techniques],
      touched: s.touches.map(t => ({ time: new Date(t.ts).toISOString(), method: t.method, path: t.path.slice(0, 500), outcome: t.outcome, note: t.note })),
    };
  }

  private slack(s: Session, secrets: number) {
    const who = CLASS_LABEL[s.cls];
    const status = s.blocked ? 'blocked' : 'detected';
    const secs = Math.max(1, Math.round((s.last - s.first) / 1000));
    const lines = s.touches.slice(0, 20).map(t => {
      const out = OUTCOME_LABEL[t.outcome];
      return `${inCode(t.method, 7).padEnd(5)} ${inCode(t.path, 60).padEnd(46)} ${out}${t.note ? `  ${inCode(t.note, 70)}` : ''}`;
    });
    const more = s.total - lines.length;
    const took = [
      s.decoys.size ? `*Decoys taken:* ${slackSafe([...s.decoys].join(', '), 400)}` : '',
      secrets ? `*Fake secrets handed out:* ${secrets}` : '',
      s.replays.length ? `*Stolen keys replayed:* ${slackSafe(s.replays.join(', '))}` : '',
      s.techniques.size ? `*MITRE ATT&CK:* ${[...s.techniques].join(', ')}` : '',
    ].filter(Boolean).join('\n');
    const link = this.cfg.integrations.dashboardUrl ? `  |  <${this.cfg.integrations.dashboardUrl.replace(/[<>|]/g, '')}|Open dashboard>` : '';
    const blocks: unknown[] = [
      { type: 'header', text: { type: 'plain_text', text: `${ICON[s.severity]} ${who} ${status}: ${s.ip}`.slice(0, 150) } },
      { type: 'section', fields: [
        { type: 'mrkdwn', text: `*Site*\n${slackSafe(this.cfg.siteName, 80)}` },
        { type: 'mrkdwn', text: `*Risk score*\n${s.score}` },
        { type: 'mrkdwn', text: `*Requests*\n${s.total} in ${secs < 120 ? `${secs}s` : `${Math.round(secs / 60)} min`}` },
        { type: 'mrkdwn', text: `*Kept from your app*\n${s.total - (s.outcomes.forwarded ?? 0)} of ${s.total}` },
      ] },
    ];
    if (s.selfReport) blocks.push({ type: 'section', text: { type: 'mrkdwn', text: `*What it said about itself*\n> ${slackSafe(s.selfReport.client, 200)}${s.selfReport.task ? ` — ${slackSafe(s.selfReport.task, 400)}` : ''}` } });
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: `*What it touched*${more > 0 ? ` (first ${lines.length} of ${s.total})` : ''}\n\`\`\`${lines.join('\n')}\`\`\`` } });
    if (took) blocks.push({ type: 'section', text: { type: 'mrkdwn', text: took } });
    blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: `First seen ${new Date(s.first).toISOString().replace('T', ' ').slice(0, 19)} UTC  |  ${s.actors.size === 1 ? 'visitor' : 'visitors'} ${[...s.actors].map(a => a.slice(0, 8)).join(', ')}${link}` }] });
    return { text: `EasyPot: ${who} ${status} at ${s.ip} after ${s.total} requests`, blocks };
  }
}

function noteFor(e: EasyPotEvent): string {
  const d = e.detail ?? {};
  switch (e.signal) {
    case 'agent_instruction_followed': return 'followed planted instruction';
    case 'honeytoken_replay': return `replayed stolen ${d.kind}`;
    case 'attack_payload': return String(d.category ?? 'attack payload').replace(/_/g, ' ');
    case 'decoy_login_attempt': return `login as "${d.username}"`;
    case 'cve_exploit_attempt': return String(d.decoyName ?? 'CVE exploit');
    case 'scanner_tool': return String(d.tool ?? 'scanner');
    case 'id_enumeration': return 'ID enumeration';
    case 'path_probing': return '404 burst';
    case 'tripwire_link_followed': return 'hidden link';
    default: return typeof d.decoyName === 'string' ? d.decoyName : '';
  }
}
