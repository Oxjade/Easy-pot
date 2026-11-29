/**
 * How deep an attacker got. Alerts key off this, so internet background noise (bots that fetch
 * /.env on every IP in the world) is logged but never pages anyone.
 *
 *   1 Recon      touched bait that any scanner would find: decoy files, panels, CVE probes, odd clients
 *   2 Attack     tried to break in: exploit payloads, CVE exploits, logins, guessed API keys
 *   3 Confirmed  used something only we gave them: a planted credential or a planted instruction
 */
export type Level = 0 | 1 | 2 | 3;

const CONFIRMED = new Set(['honeytoken_replay', 'agent_instruction_followed']);
const ATTACK = new Set(['cve_exploit_attempt', 'attack_payload', 'decoy_login_attempt', 'decoy_auth_attempt', 'id_enumeration']);
const INFO = new Set(['blocked_request', 'block_added', 'block_removed']);

export function levelOf(signal: string): Level {
  if (CONFIRMED.has(signal)) return 3;
  if (ATTACK.has(signal)) return 2;
  if (INFO.has(signal)) return 0;
  return 1;
}

export const LEVEL_NAME: Record<Level, string> = { 0: 'Info', 1: 'Recon', 2: 'Attack', 3: 'Confirmed' };
export const LEVEL_MEANING: Record<Level, string> = {
  0: 'informational',
  1: 'touched bait any scanner would find',
  2: 'tried to break in',
  3: 'used a credential or instruction only we gave out',
};
