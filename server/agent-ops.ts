/**
 * What an agent may ask for that used to live inside a socket frame handler:
 * reminders and the roster. The WS handlers (ws-server.ts) and the HTTP door
 * (agent-door.ts) both call these, so the two can't come to different answers.
 */
import type { Database } from 'bun:sqlite';
import { cancelReminder, getReminder, listAclPeers, listAgentReminders, listAgents } from './db.ts';
import { parseDuration } from './duration.ts';
import { cronValidate, cronNext, tzValidate, cronNextTz, isBareIso, bareIsoToUtc } from './cron.ts';

export interface ReminderPlan { text: string; due_at: number; schedule: string | null; tz: string | null }
export type ReminderPlanResult = { ok: true; plan: ReminderPlan } | { ok: false; code: string; message: string };

/** Check a reminder request and work out when it fires, counted from `now`. */
export function planReminder(f: { text?: unknown; when?: unknown; recurring?: unknown; tz?: unknown }, now: number): ReminderPlanResult {
  const no = (code: string, message: string): ReminderPlanResult => ({ ok: false, code, message });
  const { text, when } = f;
  if (typeof text !== 'string' || text.length === 0) return no('INVALID_WHEN', 'text is required');
  if (Buffer.byteLength(text, 'utf8') > 4096) return no('PAYLOAD_TOO_LARGE', 'text exceeds 4096 bytes');
  if (typeof when !== 'string' || when.length === 0) return no('INVALID_WHEN', 'when is required');

  // Optional per-reminder IANA timezone. When present, cron fields and
  // bare offset-less ISO one-shots are interpreted as wall-clock in tz.
  if (f.tz !== undefined && (typeof f.tz !== 'string' || !tzValidate(f.tz))) return no('INVALID_TZ', 'invalid IANA timezone');
  const tz = typeof f.tz === 'string' ? f.tz : null;
  const at = (due_at: number, schedule: string | null): ReminderPlanResult => ({ ok: true, plan: { text, due_at, schedule, tz } });

  if (f.recurring === true) {
    if (!cronValidate(when)) return no('INVALID_CRON', 'invalid cron expression');
    const next = tz !== null ? cronNextTz(when, now, tz) : cronNext(when, now);
    return next === null ? no('INVALID_CRON', 'no future occurrence found') : at(next, when);
  }
  // Duration → absolute (tz is a no-op, still recorded).
  const dur = parseDuration(when);
  if (dur !== null) return at(now + dur, null);
  // Bare offset-less ISO + tz → interpret as wall-clock in tz.
  if (tz !== null && isBareIso(when)) return at(bareIsoToUtc(when, tz), null);
  const parsed = new Date(when).getTime();
  if (!Number.isFinite(parsed)) return no('INVALID_WHEN', 'when must be a duration (e.g. "90s"), ISO datetime, or cron expression with recurring=true');
  return parsed <= now ? no('INVALID_WHEN', 'due time is in the past') : at(parsed, null);
}

/** The agent's own pending reminders, soonest first. */
export function ownReminders(db: Database, agentId: string) {
  return listAgentReminders(db, agentId).map(r => ({
    id: r.id, due_at: r.due_at, schedule: r.schedule, payload: r.payload, created_at: r.created_at, last_fired_at: r.last_fired_at,
  }));
}

/** Cancel one of the agent's own reminders; the refusal's words, or null when done.
 *  Somebody else's id reads exactly like one that doesn't exist. */
export function cancelOwnReminder(db: Database, agentId: string, id: unknown): string | null {
  const rem = typeof id === 'string' && id.length > 0 ? getReminder(db, id) : null;
  if (rem === null || rem.agent_id !== agentId) return 'reminder not found';
  return cancelReminder(db, rem.id) ? null : 'reminder not found or already cancelled';
}

/** Who `caller` can see: the agents it has an ACL edge with, and itself. */
export function rosterFor(db: Database, caller: string) {
  // #11: one ACL query for the whole roster rather than one per agent.
  const peers = listAclPeers(db, caller);
  return listAgents(db).filter(a => a.id === caller || peers.has(a.id)).map(a => ({
    id: a.id, online: a.online === 1, last_seen: a.last_seen, last_alive: a.last_alive ?? null, last_responded: a.last_responded ?? null,
    status: a.status ?? null, status_detail: a.status_detail ?? null, status_at: a.status_at ?? null,
  }));
}
