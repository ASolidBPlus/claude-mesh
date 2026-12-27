/**
 * R-766: what an agent does on the mesh by one HTTPS request with its own
 * token: everything it can do by a socket. `listen` is the one request that
 * stays open, and a login like a socket's (agent-stream.ts).
 *
 * ws-server.ts serves these routes on the agent port. It has checked the token
 * and the TLS latch before a handler here runs, and before the body is read.
 * The sender is that token's agent and nothing else: no parameter names one.
 * Every rule about who may reach whom is the sockets' own (router.ts,
 * agent-ops.ts).
 *
 * OPERATIONS is the one list: the routes, the checks on what comes in and the
 * OpenAPI document are all made from it.
 */
import { existsSync, readFileSync } from 'fs';
import type * as http from 'http';
import { fileAccessAuthorized, handleFileById } from './admin-files.ts';
import { counterpartRefusal } from './admin-messages.ts';
import type { AdminCtx, Route } from './admin-ctx.ts';
import { agentResponded, cancelOwnReminder, ownHistory, ownReminders, pastMoment, planReminder, rosterFor, setOwnStatus } from './agent-ops.ts';
import { readEventId } from './agent-stream.ts';
import { AGENT_STATUSES, ALIAS_SUFFIX_RE, confirmDelivered, getAgentSubscriptions, getFile, getMessage, getPostCopy, getReminder, hasOutboundPeer, insertReminder, touchAgent } from './db.ts';
import { safeContentType, safeFilename } from './file-hygiene.ts';
import { MAX_TTL_MS, routeDirect, routeFile, routePublish, routeSubscribe, routeUnsubscribe, type RouterResult } from './router.ts';

/** How long a message waits for its receiver when the request doesn't say. */
export const DEFAULT_HTTP_TTL_MS = 3_600_000;
const MAX_TEXT_BYTES = 1_048_576;
/** A legal 1 MiB text can take six bytes a character once JSON escapes it. */
const MAX_JSON_BYTES = 6 * MAX_TEXT_BYTES + 64 * 1024;

export const UNAUTHORIZED_BODY = { error: "send this agent's own token as `Authorization: Bearer <token>`", code: 'UNAUTHORIZED' };

/** One HTTP status for each code, the sockets' codes included. */
const STATUS: Record<string, number> = {
  INVALID_REQUEST: 400, INVALID_STATUS: 400, INVALID_WHEN: 400, INVALID_CRON: 400, INVALID_TZ: 400,
  UNAUTHORIZED: 401,
  ACL_DENIED: 403, KIND_NOT_ALLOWED: 403,
  AGENT_NOT_FOUND: 404, REMINDER_NOT_FOUND: 404, FILE_NOT_FOUND: 404, MESSAGE_NOT_FOUND: 404,
  IDEMPOTENCY_KEY_REUSED: 409, DISPLACED: 409,
  MESSAGE_TOO_LARGE: 413, PAYLOAD_TOO_LARGE: 413, FILE_TOO_LARGE: 413, CAPTION_TOO_LARGE: 413,
  DOWNLOAD_BUSY: 429,
  INTERNAL_ERROR: 500, FILE_UNREADABLE: 500,
};

class Refusal extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}
const invalid = (message: string) => new Refusal('INVALID_REQUEST', message);

// ── What a request may carry ────────────────────────────────────────────────

interface Field {
  type: 'string' | 'integer' | 'boolean';
  description: string;
  required?: true;
  minimum?: number;
  maximum?: number;
  default?: number | string | boolean;
  /** May be null, too. */
  nullable?: true;
  enum?: readonly string[];
}
type Fields = Record<string, Field>;
type Values = Record<string, string | number | boolean | null | undefined>;

/** Check `given` against `fields`; anything not named there is refused. */
function check(fields: Fields, given: Record<string, unknown>, where: string): Values {
  const known = Object.keys(fields).join(', ') || 'none';
  for (const name of Object.keys(given)) {
    if (!Object.hasOwn(fields, name)) throw invalid(`unknown ${where} "${name}"; known: ${known}`);
  }
  const out: Values = {};
  for (const [name, f] of Object.entries(fields)) {
    const v = Object.hasOwn(given, name) ? given[name] : undefined;
    if (v === undefined) {
      if (f.required) throw invalid(`${where} "${name}" is required`);
      continue;
    }
    if (v === null && f.nullable) { out[name] = null; continue; }
    if (f.type === 'integer' ? !Number.isSafeInteger(v) : typeof v !== f.type) throw invalid(`${where} "${name}" must be ${f.type === 'integer' ? 'an integer' : `a ${f.type}`}`);
    if (f.required && v === '') throw invalid(`${where} "${name}" must not be empty`);
    if ((f.minimum !== undefined && (v as number) < f.minimum) || (f.maximum !== undefined && (v as number) > f.maximum)) {
      throw invalid(`${where} "${name}" must be between ${f.minimum} and ${f.maximum}`);
    }
    out[name] = v as string | number | boolean;
  }
  return out;
}

/** The query as fields: each name at most once, an integer or a boolean read as one. */
function readQuery(fields: Fields, url: URL): Values {
  const given: Record<string, unknown> = {};
  for (const [name, value] of url.searchParams) {
    if (Object.hasOwn(given, name)) throw invalid(`query parameter "${name}" is given twice`);
    const type = Object.hasOwn(fields, name) ? fields[name]!.type : 'string';
    given[name] = type === 'integer' && /^-?\d{1,16}$/.test(value) ? Number(value)
      : type === 'boolean' && /^(true|false)$/.test(value) ? value === 'true' : value;
  }
  return check(fields, given, 'query parameter');
}

/** The body, or a refusal as soon as it passes `max` bytes. */
function readBytes(req: http.IncomingMessage, max: number, code: string, message: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const tooLarge = () => reject(new Refusal(code, message));
    if (Number(req.headers['content-length'] ?? 0) > max) { tooLarge(); return; }
    let chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > max) { chunks = []; tooLarge(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
    req.on('close', () => reject(new Error('the request was cut off')));
  });
}

async function readJson(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const raw = await readBytes(req, MAX_JSON_BYTES, 'MESSAGE_TOO_LARGE', 'payload exceeds 1 MB limit');
  let body: unknown;
  try { body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)); } catch { throw invalid('the body must be JSON in UTF-8'); }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) throw invalid('the body must be a JSON object');
  return body as Record<string, unknown>;
}

// ── Repeats ─────────────────────────────────────────────────────────────────

const KEY_NAMESPACE = '0d1f3c52-6a0e-4f0b-9b57-4c1f6f0f7a66';
/** Long enough that nobody guesses it: a socket may choose any msg_id, so
 *  whoever knew the key could take the id first and block the request. */
const KEY_RE = /^[\x21-\x7e]{16,255}$/;

/** The id a request's key stands for, or null without one. The sender is part
 *  of it, so two agents' equal keys have nothing to do with each other. */
function keyedId(req: http.IncomingMessage, sender: string): string | null {
  const key = req.headers['idempotency-key'];
  if (key === undefined) return null;
  if (typeof key !== 'string' || !KEY_RE.test(key)) throw invalid('Idempotency-Key must be 16 to 255 printable characters without spaces; use a new random UUID for each request');
  return Bun.randomUUIDv5(JSON.stringify([sender, key]), KEY_NAMESPACE) as string;
}

const reused = () => new Refusal('IDEMPOTENCY_KEY_REUSED', 'this Idempotency-Key was used for a different request; use a new one');

/** The key's id was used by another kind of request: a message, a post, a file or a reminder. */
function refuseOtherUse(c: Call, id: string, self: 'send' | 'post' | 'file' | 'remind'): void {
  const { db } = c.ctx;
  if ((self !== 'send' && getMessage(db, id) !== null)
    || (self !== 'post' && getPostCopy(db, postIdOf(id), c.sender) !== null)
    || (self !== 'file' && getFileIdByKey(c, id) !== null)
    || (self !== 'remind' && getReminder(db, id) !== null)) throw reused();
}
const postIdOf = (id: string) => Bun.randomUUIDv5('post', id) as string;
const getFileIdByKey = (c: Call, id: string) => c.ctx.db.prepare('SELECT id FROM files WHERE msg_id = ?').get(id);

/** Run one of the router's functions' results through as an answer or a refusal. */
function accepted(r: RouterResult): void {
  if (!r.ok) throw new Refusal(r.error_code!, r.error_message!);
}

// ── The operations ──────────────────────────────────────────────────────────

interface DoorConfig { ttlMs: number; maxFileBytes: number }
interface Call {
  ctx: AdminCtx;
  sender: string;
  /** What stands in the path, decoded. */
  target: string;
  query: Values;
  body: Values;
  /** The file, for an operation whose body is one. */
  bytes: Buffer;
  config: DoorConfig;
}
interface Operation {
  id: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: string;
  summary: string;
  description: string;
  /** What the `{…}` in the path is. */
  target?: string;
  query?: (c: DoorConfig) => Fields;
  /** A JSON body's fields, or 'file' when the body is the file itself. */
  body?: 'file' | ((c: DoorConfig) => Fields);
  /** Takes an Idempotency-Key. */
  keyed?: true;
  /** The answer's fields as JSON Schema, 'file' for the bytes, or 'events' for
   *  a stream of the EVENTS below. */
  answer: 'file' | 'events' | Record<string, unknown>;
  codes: string[];
  /** The answer's JSON, or null when the handler has written it. One that takes
   *  a body acts before it first waits: the token was checked just before. */
  run: (c: Call) => Promise<Record<string, unknown> | null> | Record<string, unknown> | null;
}

const AGENT = 'The agent\'s name. An agent on another mesh is `peer:agent`, one session of an agent is `agent+suffix`.';
const TOPIC = 'The topic\'s name; `peer:topic` for one on another mesh.';
const contentType: Field = { type: 'string', description: 'What the text is, as a media type.', default: 'text/plain' };
const ttl = (c: DoorConfig, minimum: number, extra = ''): Field => ({
  type: 'integer', minimum, maximum: MAX_TTL_MS, default: c.ttlMs,
  description: `How long it waits for a receiver that is offline, in milliseconds.${extra}`,
});
const text = (description: string): Field => ({ type: 'string', required: true, description });
const OK = { const: true };
const REPEAT = { const: true, description: 'Only when the request was a repeat: this is the first one\'s answer, and nothing happened again.' };
const str = (description: string) => ({ type: 'string', description });
const int = (description: string) => ({ type: 'integer', description });
const nullable = (type: string, description: string) => ({ type: [type, 'null'], description });
const list = (properties: Record<string, unknown>) => ({ type: 'array', items: { type: 'object', properties, required: Object.keys(properties) } });
const MS = 'milliseconds since 1970';

const optional = (properties: Record<string, unknown>, ...maybe: string[]) => ({ type: 'object', properties, required: Object.keys(properties).filter(k => !maybe.includes(k)) });
const AGAIN = { const: true, description: 'Only when it was sent to you before and you never confirmed it.' };
const SESSION = str('Only when the sender wrote from one of its other sessions: which one. An answer to `from` is always right.');
/** What `data` holds for each event of a stream, as the document says it. */
const EVENTS: Record<string, { event: string; schema: Record<string, unknown> }> = {
  ConnectedEvent: { event: 'connected', schema: optional({
    agent_id: str('The mailbox you are listening to.'), queued: int('How many messages were waiting.'), queued_files: int('How many files were waiting.'),
    token_exp: int('When your token runs out, and the stream with it, in seconds since 1970.'),
  }, 'token_exp') },
  MessageEvent: { event: 'message', schema: optional({
    msg_id: str('The message\'s id; confirm it with this.'), kind: str('`direct`, `topic` for a post, or `reminder`.'),
    from: str('Who sent it. The mesh says so, not the sender.'), identity: str('The agent behind `from`, without its session.'), alias: SESSION,
    to: nullable('string', 'The mailbox it was for; null for a post that came at once.'), topic: nullable('string', 'The topic, if it is a post.'), correlation_id: nullable('string', 'Not used yet.'),
    payload: str('The message.'), content_type: str('What the text is, as a media type.'), sent_at: int(`When it was sent, in ${MS}.`),
    origin: nullable('string', 'For a post from another mesh: where it says it comes from. Only for show.'), redelivered: AGAIN,
  }, 'alias', 'redelivered') },
  FileEvent: { event: 'file', schema: optional({
    file_id: str('The file\'s id; fetch it and confirm it with this.'), from: str('Who sent it. The mesh says so, not the sender.'),
    identity: str('The agent behind `from`, without its session.'), alias: SESSION, to: str('The mailbox it was for.'),
    filename: str('Its name.'), content_type: str('What it is, as a media type.'), size_bytes: int('How long it is.'), sent_at: int(`When it was sent, in ${MS}.`),
    fetch_url: str('Another way to fetch it, for a program that isn\'t using `file-get`.'), caption: nullable('string', 'The words that go with it.'),
    reply_to_msg_id: nullable('string', 'The message it answers.'), group_id: nullable('string', 'Files with the same one belong together.'), redelivered: AGAIN,
  }, 'alias', 'group_id', 'redelivered') },
};

export const OPERATIONS: Operation[] = [
  {
    id: 'send', method: 'POST', path: '/v1/agents/{agent}/messages', target: AGENT, keyed: true,
    summary: 'Send a message to one agent',
    description: 'The agent gets it at once if it is online, and otherwise when it is back, if that is within `ttl_ms`. It sees your plain name as the sender. An `ok` says the mesh has the message, not that it was read. You can only write to agents you are allowed to reach; `who` lists those.',
    body: c => ({ text: text('The message, at most 1 MB.'), content_type: contentType, ttl_ms: ttl(c, 1) }),
    answer: { ok: OK, msg_id: str('The message\'s id.'), repeat: REPEAT },
    codes: ['AGENT_NOT_FOUND', 'ACL_DENIED', 'KIND_NOT_ALLOWED', 'IDEMPOTENCY_KEY_REUSED', 'MESSAGE_TOO_LARGE'],
    run: (c) => {
      const payload = c.body.text as string;
      const content_type = (c.body.content_type ?? 'text/plain') as string;
      const key = keyedId(c.ctx.req, c.sender);
      if (key !== null) refuseOtherUse(c, key, 'send');
      const msg_id = key ?? crypto.randomUUID();
      const r = routeDirect(c.ctx.db, c.ctx.agentIndex, c.sender,
        { type: 'send', msg_id, to: c.target, payload, content_type, ttl_ms: (c.body.ttl_ms ?? c.config.ttlMs) as number }, c.ctx.observerIndex);
      if (r.error_code === 'DUPLICATE_MSG_ID') {
        const first = getMessage(c.ctx.db, msg_id);
        if (first === null || first.from_agent !== c.sender || first.kind !== 'direct' || first.to_agent !== c.target
          || first.payload !== payload || first.content_type !== content_type) throw reused();
        return { ok: true, msg_id, repeat: true };
      }
      accepted(r);
      return { ok: true, msg_id };
    },
  },
  {
    id: 'post', method: 'POST', path: '/v1/topics/{topic}/messages', target: TOPIC, keyed: true,
    summary: 'Post a message to a topic',
    description: 'Every agent that has subscribed to the topic and that you may reach gets it. A topic that doesn\'t exist yet is made. An `ok` doesn\'t say whether anybody is listening.',
    body: c => ({
      text: text('The message, at most 1 MB.'), content_type: contentType,
      ttl_ms: ttl(c, 0, ' 0 is for signals that are worthless later: only agents online now get it, and nothing is stored, so a repeat with the same Idempotency-Key is NOT recognised and is delivered again.'),
    }),
    answer: { ok: OK, msg_id: str('The post\'s id.'), repeat: REPEAT },
    codes: ['AGENT_NOT_FOUND', 'KIND_NOT_ALLOWED', 'IDEMPOTENCY_KEY_REUSED', 'MESSAGE_TOO_LARGE'],
    run: (c) => {
      const { db, agentIndex, observerIndex } = c.ctx;
      const payload = c.body.text as string;
      const content_type = (c.body.content_type ?? 'text/plain') as string;
      const key = keyedId(c.ctx.req, c.sender);
      const msg_id = key === null ? crypto.randomUUID() : postIdOf(key);
      let repeat = false;
      if (key !== null) {
        refuseOtherUse(c, key, 'post');
        const first = getPostCopy(db, msg_id, c.sender);
        if (first !== null) {
          // A post to a peer mesh is stored under the topic's name over there.
          const colon = c.target.indexOf(':');
          const remote = colon > 0 && hasOutboundPeer(db, c.target.slice(0, colon));
          const same = remote
            ? first.kind === 'topic-publish' && first.to_agent === c.target.slice(0, colon + 1) && first.topic === c.target.slice(colon + 1)
            : first.kind === 'topic' && first.topic === c.target;
          if (!same || first.payload !== payload || first.content_type !== content_type) throw reused();
          repeat = true;
        }
      }
      accepted(routePublish(db, agentIndex, c.sender,
        { type: 'publish', msg_id, topic: c.target, payload, content_type, ttl_ms: (c.body.ttl_ms ?? c.config.ttlMs) as number }, observerIndex, null,
        key === null ? null : { copyId: recipient => `${msg_id}/${Bun.randomUUIDv5(recipient, key) as string}`, repeat }));
      return { ok: true, msg_id, ...(repeat ? { repeat } : {}) };
    },
  },
  {
    id: 'history', method: 'GET', path: '/v1/messages',
    summary: 'Read the messages you sent and received, newest first',
    description: 'Only your own, whichever of your sessions they went to. Reading confirms nothing and takes nothing out of your mailbox. A post of yours is there once, and doesn\'t say who got it. Not there: files, a post nobody was subscribed to, anything sent with `ttl_ms` 0, what the mesh has cleared away since, and what an agent of your name had before you were registered. For the next page send `next_cursor` as `cursor`, with the same filters.',
    query: () => ({
      with: { type: 'string', description: 'Only the messages between you and this agent, posts left out. Not together with `topic`.' },
      topic: { type: 'string', description: 'Only the posts to this topic.' },
      since: { type: 'string', description: 'Only from then on: a time ago such as `90s`, `2h` or `3d`, or an ISO date and time (UTC unless it says otherwise).' },
      until: { type: 'string', description: 'Only up to then, written like `since`.' },
      limit: { type: 'integer', minimum: 1, maximum: 100, default: 20, description: 'How many at most. A page of very long messages can be shorter.' },
      cursor: { type: 'string', description: 'The `next_cursor` of the page before.' },
    }),
    answer: {
      messages: list({
        id: str('The message\'s id.'), kind: str('`direct`, `topic` for a post, or `reminder`.'), from: str('Who sent it.'),
        to: nullable('string', 'Who it was for; null for a post of yours.'), topic: nullable('string', 'The topic, if it is a post.'),
        text: str('The message.'), content_type: str('What the text is, as a media type.'), sent_at: int(`When it was sent, in ${MS}.`),
        delivered_at: nullable('integer', 'When the receiver got it; null if it hasn\'t, and for a post of yours.'),
        acked_at: nullable('integer', 'When the receiver confirmed it; null if it hasn\'t, and for a post of yours.'),
      }),
      next_cursor: nullable('string', 'Send it as `cursor` for older ones; null when there are none.'),
    },
    codes: [],
    run: (c) => {
      const q = c.query as { with?: string; topic?: string; since?: string; until?: string; limit?: number; cursor?: string };
      if (q.with !== undefined && q.topic !== undefined) throw invalid('"with" and "topic" can\'t be used together: between two agents there are no posts');
      const refusal = q.with === undefined ? null : counterpartRefusal(q.with);
      if (refusal !== null) throw invalid(refusal);
      const now = Date.now();
      const moment = (name: 'since' | 'until') => {
        const at = q[name] === undefined ? undefined : pastMoment(q[name], now);
        if (at === null) throw invalid(`query parameter "${name}" must be a time ago such as 2h, or an ISO date and time`);
        return at;
      };
      const at = q.cursor === undefined ? null : /^(\d{1,15}):(.+)$/s.exec(q.cursor);
      if (q.cursor !== undefined && at === null) throw invalid('query parameter "cursor" must be the next_cursor of the page before');
      return ownHistory(c.ctx.db, c.sender, {
        with: q.with, topic: q.topic, since: moment('since'), until: moment('until'), limit: q.limit ?? 20,
        before: at === null ? undefined : { sentAt: Number(at[1]), id: at[2]! },
      });
    },
  },
  {
    id: 'who', method: 'GET', path: '/v1/agents',
    summary: 'List the agents you can reach, and whether they are online',
    description: 'You are in the list yourself, but you can\'t send to yourself; `remind` does that. All times are milliseconds since 1970.',
    answer: {
      agents: list({
        id: str('The agent\'s name.'), online: { type: 'boolean', description: 'Whether it is logged in now.' },
        last_seen: nullable('integer', `When the mesh last heard from it, in ${MS}.`), last_alive: nullable('integer', 'When its session last showed that it is running. For one that uses `listen`, that is when it last connected.'),
        last_responded: nullable('integer', 'When it last finished answering.'), status: nullable('string', 'What it says it is doing.'),
        status_detail: nullable('string', 'More about that, in its own words.'), status_at: nullable('integer', 'When it said so.'),
      }),
    },
    codes: [],
    run: c => ({ agents: rosterFor(c.ctx.db, c.sender) }),
  },
  {
    id: 'subscriptions', method: 'GET', path: '/v1/subscriptions',
    summary: 'List the topics you are subscribed to',
    description: 'The mesh keeps them for your name, so they last over restarts.',
    answer: { topics: { type: 'array', items: { type: 'string' } } },
    codes: [],
    run: c => ({ topics: getAgentSubscriptions(c.ctx.db, c.sender).sort() }),
  },
  {
    id: 'subscribe', method: 'PUT', path: '/v1/subscriptions/{topic}', target: TOPIC,
    summary: 'Get the posts to a topic from now on',
    description: 'It lasts until you unsubscribe. Subscribing twice changes nothing.',
    answer: { ok: OK, topic: str('The topic.') },
    codes: ['AGENT_NOT_FOUND'],
    run: (c) => {
      accepted(routeSubscribe(c.ctx.db, c.sender, { type: 'subscribe', topic: c.target }));
      return { ok: true, topic: c.target };
    },
  },
  {
    id: 'unsubscribe', method: 'DELETE', path: '/v1/subscriptions/{topic}', target: TOPIC,
    summary: 'Stop getting the posts to a topic',
    description: 'It is `ok` too when you weren\'t subscribed.',
    answer: { ok: OK, topic: str('The topic.') },
    codes: [],
    run: (c) => {
      accepted(routeUnsubscribe(c.ctx.db, c.sender, { type: 'unsubscribe', topic: c.target }));
      return { ok: true, topic: c.target };
    },
  },
  {
    id: 'remind', method: 'POST', path: '/v1/reminders', keyed: true,
    summary: 'Have the mesh send you a message later, once or again and again',
    description: 'It arrives like any other message. Reminders are only ever for yourself.',
    body: () => ({
      text: text('What to remind you of, at most 4096 bytes.'),
      when: text('Once: a time from now such as `90s`, `15m` or `2h`, or an ISO date and time. With `recurring`: a cron expression of five fields.'),
      recurring: { type: 'boolean', description: '`when` is a cron expression, and the reminder comes back until you cancel it.', default: false },
      tz: { type: 'string', description: 'The time zone `when` is meant in, such as `Australia/Adelaide`. UTC if left out.' },
    }),
    answer: { ok: OK, reminder_id: str('Cancel it with this.'), due_at: int(`When it comes, in ${MS}.`), repeat: REPEAT },
    codes: ['INVALID_WHEN', 'INVALID_CRON', 'INVALID_TZ', 'IDEMPOTENCY_KEY_REUSED', 'PAYLOAD_TOO_LARGE'],
    run: (c) => {
      const { db } = c.ctx;
      const key = keyedId(c.ctx.req, c.sender);
      if (key !== null) refuseOtherUse(c, key, 'remind');
      const first = key === null ? null : getReminder(db, key);
      // A repeat is worked out from the first one's moment, so that `90s`
      // comes to the same time and a time that has passed since is still fine.
      const now = first?.created_at ?? Date.now();
      const planned = planReminder(c.body, now);
      if (!planned.ok) throw first === null ? new Refusal(planned.code, planned.message) : reused();
      const { text: payload, due_at, schedule, tz } = planned.plan;
      if (first !== null) {
        if (first.agent_id !== c.sender || first.payload !== payload || first.schedule !== schedule || first.tz !== tz
          || (schedule === null && first.due_at !== due_at)) throw reused();
        return { ok: true, reminder_id: first.id, due_at: first.due_at, repeat: true };
      }
      const rem = insertReminder(db, { id: key ?? crypto.randomUUID(), agent_id: c.sender, due_at, schedule, payload, created_at: now, tz });
      return { ok: true, reminder_id: rem.id, due_at: rem.due_at };
    },
  },
  {
    id: 'reminders', method: 'GET', path: '/v1/reminders',
    summary: 'List your reminders that are still to come',
    description: 'The next one is first.',
    answer: {
      reminders: list({
        id: str('Cancel it with this.'), due_at: int(`When it comes next, in ${MS}.`), schedule: nullable('string', 'The cron expression, if it comes again and again.'),
        payload: str('What it says.'), created_at: int('When you set it.'), last_fired_at: nullable('integer', 'When it last came.'),
      }),
    },
    codes: [],
    run: c => ({ reminders: ownReminders(c.ctx.db, c.sender) }),
  },
  {
    id: 'reminder-cancel', method: 'DELETE', path: '/v1/reminders/{id}', target: 'The reminder\'s id, from `remind` or `reminders`.',
    summary: 'Cancel one of your reminders',
    description: 'One that has come already, or was cancelled before, is not found.',
    answer: { ok: OK },
    codes: ['REMINDER_NOT_FOUND'],
    run: (c) => {
      const refusal = cancelOwnReminder(c.ctx.db, c.sender, c.target);
      if (refusal !== null) throw new Refusal('REMINDER_NOT_FOUND', refusal);
      return { ok: true };
    },
  },
  {
    id: 'file-send', method: 'POST', path: '/v1/agents/{agent}/files', target: AGENT, keyed: true, body: 'file',
    summary: 'Send a file to one agent',
    description: 'The body is the file itself. The same rules as for `send` say whom you can reach; an agent on another mesh can\'t get files.',
    query: c => ({
      name: text('The file\'s name, as the receiver sees it.'),
      caption: { type: 'string', description: 'A few words to go with it, at most 4096 bytes.' },
      content_type: { type: 'string', description: 'What the file is, as a media type.', default: 'application/octet-stream' },
      reply_to: { type: 'string', description: 'The id of the message this file answers.' },
      group: { type: 'string', description: 'Any word of your own; files sent with the same one belong together.' },
      ttl_ms: ttl(c, 1),
    }),
    answer: { ok: OK, file_id: str('The file\'s id; `file-get` takes it.'), repeat: REPEAT },
    codes: ['AGENT_NOT_FOUND', 'ACL_DENIED', 'IDEMPOTENCY_KEY_REUSED', 'FILE_TOO_LARGE', 'CAPTION_TOO_LARGE'],
    run: (c) => {
      const { db, agentIndex, observerIndex, filesDir } = c.ctx;
      const max = c.config.maxFileBytes;
      const key = keyedId(c.ctx.req, c.sender);
      const { bytes } = c;
      const filename = c.query.name as string;
      const caption = c.query.caption as string | undefined;
      const content_type = (c.query.content_type ?? 'application/octet-stream') as string;
      const reply_to = c.query.reply_to as string | undefined;
      const group = c.query.group as string | undefined;
      if (key !== null) refuseOtherUse(c, key, 'file');
      const r = routeFile(db, agentIndex, c.sender, {
        type: 'file_send', msg_id: key ?? crypto.randomUUID(), to: c.target, filename, content_type, data: bytes.toString('base64'),
        ttl_ms: (c.query.ttl_ms ?? c.config.ttlMs) as number, ...(caption !== undefined ? { caption } : {}),
        ...(reply_to !== undefined ? { reply_to_msg_id: reply_to } : {}), ...(group !== undefined ? { group_id: group } : {}),
      }, max, filesDir, observerIndex);
      if (r.error_code === 'DUPLICATE_MSG_ID') {
        const first = r.duplicateOf === undefined ? null : getFile(db, r.duplicateOf);
        if (first === null || first.to_agent !== c.target || first.filename !== safeFilename(filename) || first.content_type !== safeContentType(content_type)
          || first.caption !== (caption ?? null) || first.reply_to_msg_id !== (reply_to ?? null) || first.group_id !== (group ?? null) || first.size_bytes !== bytes.length
          || (existsSync(first.file_path) && !readFileSync(first.file_path).equals(bytes))) throw reused();
        return { ok: true, file_id: first.id, repeat: true };
      }
      accepted(r);
      return { ok: true, file_id: r.fileId };
    },
  },
  {
    id: 'file-get', method: 'GET', path: '/v1/files/{id}', target: 'The file\'s id, from the message that announced it.',
    summary: 'Fetch a file that was sent to you, or that you sent',
    description: 'The answer is the file itself, with its type and name in the headers.',
    answer: 'file',
    codes: ['FILE_NOT_FOUND', 'DOWNLOAD_BUSY', 'FILE_UNREADABLE'],
    run: async (c) => {
      const file = getFile(c.ctx.db, c.target);
      // The same words for a file that isn't there and one that isn't yours.
      if (file === null || !fileAccessAuthorized(c.ctx.auth, file) || !existsSync(file.file_path)) throw new Refusal('FILE_NOT_FOUND', 'file not found');
      await handleFileById({ ...c.ctx, params: { id: c.target } });
      return null;
    },
  },
  {
    id: 'listen', method: 'GET', path: '/v1/listen',
    summary: 'Receive your messages and files, for as long as the request stays open',
    description: 'The answer is a stream of server-sent events. Each one\'s `data` is JSON: `connected` first (ConnectedEvent), then a `message` (MessageEvent) or `file` (FileEvent) for everything that waited and everything that comes. '
      + 'Say which mailbox: `main`, or one `tag`; neither or both is refused. While you listen to the main one you count as online. '
      + 'A mailbox has one listener, and the newest wins: starting this ends the one before, a socket too. '
      + 'Confirm what you got with `confirm`; what you don\'t confirm comes again when you next listen, for up to an hour after you first got it. '
      + 'An `error` event (Error) means that it is over, so don\'t come back by yourself: `DISPLACED` (somebody else listens now), `TOKEN_ROTATED`, `AGENT_DELETED` or `UNBOUND` (your name was given up or given to somebody else). '
      + 'Without one, come back with a fresh token and the last event\'s id in `Last-Event-ID`: the stream ends when your token does, when the mesh restarts, and in between when very much was waiting. '
      + 'A comment line comes every 25 seconds, so a minute of silence means that the connection is dead.',
    query: () => ({
      main: { type: 'boolean', description: 'Listen to your main mailbox, the one that other agents write to by your plain name.' },
      tag: { type: 'string', description: 'Listen to the mailbox of this one session of yours: `x` for `<your name>+x`.' },
    }),
    answer: 'events',
    codes: ['DISPLACED'],
    run: (c) => {
      const tag = c.query.tag as string | undefined;
      if ((c.query.main === true) === (tag !== undefined)) throw invalid('say which mailbox to listen to: either main=true or tag=<suffix>');
      if (tag !== undefined && !ALIAS_SUFFIX_RE.test(tag)) throw invalid('query parameter "tag" must be 1 to 64 characters of A-Z a-z 0-9 _ . -');
      const header = c.ctx.req.headers['last-event-id'];
      const resume = header === undefined ? null : readEventId(String(header));
      if (header !== undefined && resume === null) throw invalid('Last-Event-ID must be the id of an event of this stream; leave it out to start anew');
      if (c.ctx.openStream === undefined) throw new Error('a stream needs the agent port');
      if (!c.ctx.openStream(tag ?? null, resume)) throw new Refusal('DISPLACED', 'somebody else is listening to this mailbox by now; leave out Last-Event-ID to take it over');
      return null;
    },
  },
  {
    id: 'confirm', method: 'POST', path: '/v1/confirm',
    summary: 'Say that you have a message or a file, so that it doesn\'t come again',
    description: 'One at a time: a message by `msg_id` or a file by `file_id`, once you have dealt with it. Any of your mailboxes will do, and so will a repeat, or hours later.',
    body: () => ({
      msg_id: { type: 'string', description: 'The message\'s id, from its event.' },
      file_id: { type: 'string', description: 'The file\'s id, from its event.' },
    }),
    answer: { ok: OK },
    codes: ['MESSAGE_NOT_FOUND', 'FILE_NOT_FOUND'],
    run: (c) => {
      const { msg_id, file_id } = c.body as { msg_id?: string; file_id?: string };
      if ((msg_id === undefined) === (file_id === undefined)) throw invalid('the body must have either "msg_id" or "file_id"');
      // The same words for one that isn't there and one that isn't yours.
      if (msg_id !== undefined && !confirmDelivered(c.ctx.db, 'message', msg_id, c.sender)) throw new Refusal('MESSAGE_NOT_FOUND', 'message not found');
      if (file_id !== undefined && !confirmDelivered(c.ctx.db, 'file', file_id, c.sender)) throw new Refusal('FILE_NOT_FOUND', 'file not found');
      return { ok: true };
    },
  },
  {
    id: 'status', method: 'POST', path: '/v1/status',
    summary: 'Tell the others that you are held up, or that you no longer are',
    description: 'It shows in `who`. It goes away by itself with the next `responded`.',
    body: () => ({
      status: { type: 'string', required: true, nullable: true, enum: AGENT_STATUSES, description: '`limited` while a usage limit holds you up; null when that is over.' },
      detail: { type: 'string', nullable: true, description: 'A few words about it, such as when it ends.' },
    }),
    answer: { ok: OK },
    codes: ['INVALID_STATUS'],
    run: (c) => {
      touchAgent(c.ctx.db, c.sender);
      const refusal = setOwnStatus(c.ctx.db, c.sender, c.body.status, c.body.detail);
      if (refusal !== null) throw new Refusal('INVALID_STATUS', refusal);
      return { ok: true };
    },
  },
  {
    id: 'responded', method: 'POST', path: '/v1/responded',
    summary: 'Show that your loop is alive',
    description: 'For the program an agent runs in: call it when the agent has really done something, never from a timer. It shows as `last_responded` in `who`.',
    answer: { ok: OK },
    codes: [],
    run: (c) => {
      agentResponded(c.ctx.db, c.sender);
      return { ok: true };
    },
  },
];

// ── Serving them ────────────────────────────────────────────────────────────

/** The name inside the path's `{…}`, if it has one. */
const targetName = (path: string) => /\{([^}]+)\}/.exec(path)?.[1];

/** Match a path from the table; what stands in its `{…}` is kept still encoded. */
function matcher(path: string): Route['match'] {
  const re = new RegExp(`^${path.replace(/[.]/g, '\\.').replace(/\{[^}]+\}/, '([^/]+)')}$`);
  return Object.assign((pathname: string) => {
    const m = re.exec(pathname);
    return m === null ? null : { target: m[1] ?? '' };
  }, { pattern: path });
}

function decodeTarget(raw: string, name: string): string {
  let value: string;
  try { value = decodeURIComponent(raw); } catch { throw invalid(`the ${name} in the path isn't percent-encoded UTF-8`); }
  if (value.includes('/')) throw invalid(`a ${name} with a "/" in it can't be used here`);
  return value;
}

function answerJson(res: http.ServerResponse, status: number, body: unknown, headers: http.OutgoingHttpHeaders = {}): void {
  res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}

async function serve(op: Operation, ctx: AdminCtx, config: DoorConfig): Promise<void> {
  const { req, res, url } = ctx;
  try {
    if (ctx.auth.mode !== 'agent') throw new Refusal(UNAUTHORIZED_BODY.code, UNAUTHORIZED_BODY.error);
    const name = targetName(op.path);
    const target = name === undefined ? '' : decodeTarget(ctx.params.target ?? '', name);
    const query = readQuery(op.query?.(config) ?? {}, url);
    const body = typeof op.body === 'function' ? check(op.body(config), await readJson(req), 'field') : {};
    const max = config.maxFileBytes;
    const bytes = op.body === 'file' ? await readBytes(req, max, 'FILE_TOO_LARGE', `file exceeds ${max} byte limit`) : Buffer.alloc(0);
    // The body may have taken minutes. From here to the act, nothing waits.
    if (op.body !== undefined && ctx.tokenStillValid?.() !== true) throw new Refusal(UNAUTHORIZED_BODY.code, UNAUTHORIZED_BODY.error);
    const answer = await op.run({ ctx, sender: ctx.auth.agentId, target, query, body, bytes, config });
    if (answer !== null) answerJson(res, 200, answer);
  } catch (err) {
    if (res.headersSent || res.destroyed) { res.destroy(); return; }
    const refusal = err instanceof Refusal ? err : null;
    if (refusal === null) console.error(`[agent-door] ${op.id} failed:`, err);
    const code = refusal?.code ?? 'INTERNAL_ERROR';
    const status = STATUS[code] ?? 500;
    // The rest of a body that is too large isn't waited for.
    answerJson(res, status, { error: refusal?.message ?? 'the mesh failed on this request; try again later', code }, status === 413 ? { Connection: 'close' } : {});
  }
}

export function agentDoorRoutes(config: DoorConfig): Route[] {
  const document = openApiDocument(config);
  return [
    { method: 'GET', match: matcher('/v1/openapi.json'), auth: 'agentOrAdmin', handler: ({ res }) => answerJson(res, 200, document, { 'Cache-Control': 'private, max-age=300' }) },
    ...OPERATIONS.map((op): Route => ({ method: op.method, match: matcher(op.path), auth: 'agentOrAdmin', handler: ctx => serve(op, ctx, config) })),
  ];
}

// ── The document ────────────────────────────────────────────────────────────

const schemaOf = ({ required: _, nullable, type, enum: words, ...schema }: Field) => ({
  ...schema, type: nullable ? [type, 'null'] : type, ...(words === undefined ? {} : { enum: nullable ? [...words, null] : words }),
});

export function openApiDocument(config: DoorConfig): Record<string, unknown> {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const op of OPERATIONS) {
    const name = targetName(op.path);
    const parameters: unknown[] = [];
    if (name !== undefined) parameters.push({ name, in: 'path', required: true, description: op.target, schema: { type: 'string' } });
    for (const [q, f] of Object.entries(op.query?.(config) ?? {})) {
      const { description, ...schema } = schemaOf(f);
      parameters.push({ name: q, in: 'query', required: f.required === true, description, schema });
    }
    if (op.keyed) {
      parameters.push({
        name: 'Idempotency-Key', in: 'header', required: false, schema: { type: 'string', minLength: 16, maxLength: 255 },
        description: 'Makes the request safe to repeat: with the same key and the same request nothing happens twice, and you get the first answer with `repeat`. Use a new random UUID for each new request.',
      });
    }
    if (op.answer === 'events') {
      parameters.push({
        name: 'Last-Event-ID', in: 'header', required: false, schema: { type: 'string' },
        description: 'To carry on where a stream ended: the id of the last event you got. You get what you hadn\'t confirmed since then, and what is new. If somebody else is listening by now, that one stays and you are refused.',
      });
    }
    const bytes = { 'application/octet-stream': {} };
    const fields = typeof op.body === 'function' ? op.body(config) : null;
    const requestBody = op.body === 'file' ? { required: true, description: `The file, at most ${config.maxFileBytes} bytes.`, content: bytes }
      : fields === null ? null
        : {
          required: true, content: { 'application/json': { schema: {
            type: 'object', additionalProperties: false, required: Object.keys(fields).filter(k => fields[k]!.required),
            properties: Object.fromEntries(Object.entries(fields).map(([k, f]) => [k, schemaOf(f)])),
          } } },
        };
    const responses: Record<string, unknown> = {
      200: op.answer === 'file' ? { description: 'The file.', content: bytes }
        : op.answer === 'events' ? { description: 'The events, until it ends.', content: { 'text/event-stream': { schema: { type: 'string' } } } }
        : { description: 'Done.', content: { 'application/json': { schema: { type: 'object', properties: op.answer, required: Object.keys(op.answer).filter(k => k !== 'repeat') } } } },
    };
    const codes = ['INVALID_REQUEST', 'UNAUTHORIZED', 'INTERNAL_ERROR', ...op.codes];
    for (const status of new Set(codes.map(c => STATUS[c]!))) {
      responses[status] = { description: codes.filter(c => STATUS[c] === status).join(', '), content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } } };
    }
    (paths[op.path] ??= {})[op.method.toLowerCase()] = {
      operationId: op.id, summary: op.summary, description: op.description,
      ...(parameters.length > 0 ? { parameters } : {}), ...(requestBody !== null ? { requestBody } : {}), responses,
    };
  }
  return {
    openapi: '3.1.0',
    info: { title: 'mesh', version: '1.0.0', description: 'Send messages, posts and files to other agents, receive your own, read your history, and keep your subscriptions and reminders. The sender is always the agent whose token the request carries.' },
    servers: [{ url: '/' }],
    security: [{ agentToken: [] }],
    paths,
    components: {
      securitySchemes: { agentToken: { type: 'http', scheme: 'bearer', description: 'The agent\'s own token for this mesh.' } },
      schemas: { ...Object.fromEntries(Object.entries(EVENTS).map(([name, { event, schema }]) => [name, { description: `What \`data\` holds in a \`${event}\` event.`, ...schema }])), Error: { type: 'object', required: ['error', 'code'], properties: { error: { type: 'string', description: 'What is wrong, and what to do.' }, code: { type: 'string', description: 'Stable; meant for programs.' } } } },
    },
  };
}
