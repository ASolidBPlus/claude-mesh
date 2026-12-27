/**
 * What an agent may ask for that used to live inside a socket frame handler:
 * reminders, the roster and an agent's own status. The WS handlers (ws-server.ts) and the HTTP door
 * (agent-door.ts) both call these, so the two can't come to different answers.
 */
import type { Database } from 'bun:sqlite';
import { AGENT_STATUSES, addressSet, cancelReminder, clearAgentStatusIfSet, getAgentById, getMessage, getReminder, historyPage, identityOf, listAclPeers, listAgentReminders, listAgents, queryPairMessages, setAgentStatus, touchResponded, POST_COPY_ID_RE, type AgentStatus, type HistoryOpts } from './db.ts';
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

/** Set the agent's own status, or clear it with null; the refusal's words, or null when done. */
export function setOwnStatus(db: Database, agentId: string, status: unknown, detail: unknown): string | null {
  if (status !== null && !(AGENT_STATUSES as readonly unknown[]).includes(status)) {
    return `status must be one of ${AGENT_STATUSES.map(s => JSON.stringify(s)).join(', ')} or null`;
  }
  if (detail !== undefined && detail !== null && typeof detail !== 'string') return 'detail must be a string';
  setAgentStatus(db, agentId, status as AgentStatus | null, detail ?? null);
  return null;
}

/**
 * The agent's loop has acted (`loop_alive` on a socket, `responded` on the door).
 *
 * A LIMITED AGENT THAT IS ACTING IS NO LONGER LIMITED: whatever set the status,
 * this is proof that the limit has lifted. Clearing here rather than waiting for
 * an explicit null makes the clear robust to the one miss that matters: the
 * sender failing to recognise the harness's reset record, which would otherwise
 * leave a working agent labelled limited indefinitely. Conditional, so the
 * per-turn cost is one indexed no-op UPDATE.
 */
export function agentResponded(db: Database, agentId: string): void {
  touchResponded(db, agentId);
  clearAgentStatusIfSet(db, agentId);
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

/** A page ends early once its texts pass this, so that a hundred messages of
 *  1 MB don't hold up everybody else's while they are written out. */
const MAX_PAGE_BYTES = 4 * 1_048_576;

/**
 * What the agent itself sent and received, newest first. Reading changes
 * nothing. A post of its own is one entry that doesn't say who got it: not in
 * `to`, not by when, and not by its id, which whoever chose the key could try
 * names against.
 *
 * It begins after the agent was registered. What an agent of the same name had
 * before it was removed is still stored, and is none of this one's business.
 */
export function ownHistory(db: Database, agentId: string, o: HistoryOpts & { with?: string | undefined }) {
  const born = getAgentById(db, agentId)?.registered_at ?? Infinity;
  const since = Math.max(o.since ?? 0, born + 1);
  const ask = { ...o, since, limit: o.limit + 1 };
  let keys: { id: string; sent_at: number }[];
  if (o.with === undefined) {
    keys = historyPage(db, agentId, ask);
  } else {
    // "Up to and including" is the cursor just after that moment.
    const end = o.until === undefined ? undefined : { sentAt: o.until + 1, id: '' };
    const before = end !== undefined && (o.before === undefined || o.before.sentAt >= end.sentAt) ? end : o.before;
    keys = queryPairMessages(db, addressSet(agentId, false), addressSet(o.with, true), { since, before, limit: ask.limit });
  }
  const messages = [];
  let bytes = 0;
  for (const { id } of keys.slice(0, o.limit)) {
    if (bytes >= MAX_PAGE_BYTES) break;
    const m = getMessage(db, id)!;
    bytes += Buffer.byteLength(m.payload);
    const ownPost = m.topic !== null && identityOf(m.from_agent) === agentId;
    messages.push({
      id: ownPost ? m.id.replace(POST_COPY_ID_RE, '$1') : m.id,
      kind: m.kind === 'topic-publish' ? 'topic' : m.kind,
      from: m.from_agent, to: ownPost ? null : m.to_agent, topic: m.kind === 'topic-publish' ? `${m.to_agent}${m.topic}` : m.topic,
      text: m.payload, content_type: m.content_type, sent_at: m.sent_at,
      delivered_at: ownPost ? null : m.delivered_at, acked_at: ownPost ? null : m.acked_at,
    });
  }
  const last = messages.at(-1);
  return { messages, next_cursor: last !== undefined && messages.length < keys.length ? `${last.sent_at}:${last.id}` : null };
}

/** The moment a `since` or `until` means: a time before `now`, or an ISO date
 *  with or without a time, in UTC unless it says otherwise. Null if neither. */
export function pastMoment(v: string, now: number): number | null {
  const ago = parseDuration(v);
  if (ago !== null) return now - ago;
  if (!/^\d{4}-\d{2}-\d{2}/.test(v)) return null;
  const at = Date.parse(isBareIso(v) ? `${v.replace(' ', 'T')}Z` : v);
  return Number.isFinite(at) ? at : null;
}
