import { describe, it, expect, afterEach, afterAll } from 'bun:test';
import { join } from 'path';
import * as net from 'net';
import { Database } from 'bun:sqlite';
import { WebSocket } from 'ws';
import { openDb, registerAgent, aclGrant, deleteAgent, getAgentById, getFile, getMessage, grantObserver, insertFile, insertMessage, insertReminder, markFileDelivered, markTlsSeen, setOidcSub } from '../db.ts';
import { hashToken } from '../auth.ts';
import { startWsServer, type WsServerHandle } from '../ws-server.ts';
import { startHttpAdmin, type HttpAdminHandle } from '../http-admin.ts';
import { startReminderScheduler } from '../reminder-scheduler.ts';
import { AgentStream, readEventId, streamLimits } from '../agent-stream.ts';
import { openApiDocument } from '../agent-door.ts';
import type { TokenAuth } from '../token-auth.ts';
import { tempDirs } from './helpers/temp-dirs.ts';

// R-800 — receiving by an open request. Every rule runs against a real server.
// The guards (marked GUARD) each have a mutation listed in the PR.

const { tmp, cleanup } = tempDirs();
afterAll(cleanup);

type Frame = Record<string, any>;
interface Event { id?: string; event: string; data: Frame }
interface Listener { status: number; headers: Headers; body: any; events: Event[]; beats: number; ended: boolean; cut(): void; next(event: string): Promise<Event>; end(): Promise<void> }
interface Sock { ws: WebSocket; got: Frame[]; closed: boolean; send(f: Frame): void; next(type: string): Promise<Frame> }

const HOUR = 3_600_000;
const limits = { ...streamLimits };
let db: Database;
let handle: WsServerHandle;
let admin: HttpAdminHandle | undefined;
let observers: Map<string, WebSocket>;
let base = '';
let adminBase = '';
const open: { close(): void }[] = [];
const realLog = console.log;
let lines: string[] = [];
afterEach(async () => {
  Object.assign(streamLimits, limits);
  for (const o of open.splice(0)) o.close();
  await handle.shutdown().catch(() => {});
  await admin?.shutdown().catch(() => {});
  admin = undefined;
  console.log = realLog;
  db.close();
});

/** alice, bob and carol may all write to each other; dave to nobody. */
async function bus(o: { tokenAuth?: TokenAuth; debounce?: number; db?: Database } = {}): Promise<void> {
  db = o.db ?? openDb(':memory:');
  if (o.db === undefined) {
    for (const id of ['alice', 'bob', 'carol', 'dave']) registerAgent(db, { id, token_hash: hashToken(`${id}-tok`), hostname: 'h' });
    for (const a of ['alice', 'bob', 'carol']) for (const b of ['alice', 'bob', 'carol']) if (a !== b) aclGrant(db, a, b, 'test');
  }
  lines = [];
  console.log = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
  observers = new Map();
  const files = tmp('r800-files-');
  handle = await startWsServer(0, db, 100_000, files, o.debounce ?? 0, observers, null, o.tokenAuth === undefined ? {} : { tokenAuth: o.tokenAuth });
  base = `http://127.0.0.1:${(handle.address() as net.AddressInfo).port}`;
  admin = await startHttpAdmin(0, db, 'admin-tok', 100_000, files, handle.agentIndex, observers, handle.peerIndex, {}, o.tokenAuth === undefined ? {} : { tokenAuth: o.tokenAuth });
  adminBase = `http://127.0.0.1:${(admin.server.address() as net.AddressInfo).port}`;
}

async function until<T>(f: () => T | undefined | false | null, what = 'it'): Promise<T> {
  for (let i = 0; i < 400; i++) { const v = f(); if (v) return v; await Bun.sleep(5); }
  throw new Error(`waited 2 s in vain for ${what}`);
}

async function listen(who: string, query = 'main=true', o: { lastEventId?: string; token?: string } = {}): Promise<Listener> {
  const abort = new AbortController();
  const res = await fetch(`${base}/v1/listen${query === '' ? '' : `?${query}`}`, {
    signal: abort.signal,
    headers: { Authorization: `Bearer ${o.token ?? `${who}-tok`}`, ...(o.lastEventId === undefined ? {} : { 'Last-Event-ID': o.lastEventId }) },
  });
  const l: Listener = {
    status: res.status, headers: res.headers, body: null, events: [], beats: 0, ended: false, cut: () => abort.abort(),
    next: event => until(() => { const i = l.events.findIndex(e => e.event === event); return i < 0 ? null : l.events.splice(i, 1)[0]; }, `a ${event} event`),
    end: async () => { await until(() => l.ended, 'the end'); },
  };
  if (res.status !== 200) { l.body = await res.json(); l.ended = true; return l; }
  open.push({ close: () => abort.abort() });
  void (async () => {
    const text = new TextDecoder();
    let rest = '';
    try {
      for await (const chunk of res.body! as unknown as AsyncIterable<Uint8Array>) {
        rest += text.decode(chunk, { stream: true });
        for (let at; (at = rest.indexOf('\n\n')) >= 0; rest = rest.slice(at + 2)) {
          const fields = rest.slice(0, at).split('\n').map(line => [line.slice(0, line.indexOf(':')), line.slice(line.indexOf(':') + 2)] as const);
          if (fields[0]![0] === '') { l.beats++; continue; }
          expect(fields.map(f => f[0])).toEqual(fields.length === 3 ? ['id', 'event', 'data'] : ['event', 'data']);
          const f = Object.fromEntries(fields);
          l.events.push({ ...(f.id === undefined ? {} : { id: f.id }), event: f.event!, data: JSON.parse(f.data!) });
        }
      }
    } catch { /* cut by the test */ }
    l.ended = true;
  })();
  return l;
}
/** Listen, and wait until everything that is there on login has come. */
async function listening(who: string, query?: string, o?: { lastEventId?: string; token?: string }): Promise<Listener & { connected: Event }> {
  const l = await listen(who, query, o);
  expect({ status: l.status, body: l.body }).toEqual({ status: 200, body: null });
  const connected = await l.next('connected');
  await Bun.sleep(20);
  return Object.assign(l, { connected });
}

async function login(id: string, tag?: string, capabilities: string[] = []): Promise<Sock> {
  const ws = new WebSocket(base.replace('http', 'ws'));
  const s: Sock = {
    ws, got: [], closed: false, send: f => ws.send(JSON.stringify(f)),
    next: type => until(() => { const i = s.got.findIndex(f => f.type === type); return i < 0 ? null : s.got.splice(i, 1)[0]; }, `a ${type} frame`),
  };
  open.push({ close: () => ws.terminate() });
  ws.on('message', d => { s.got.push(JSON.parse(String(d))); });
  ws.on('close', () => { s.closed = true; });
  await new Promise((ok, no) => { ws.on('open', ok); ws.on('error', no); });
  s.send({ type: 'auth', agent_id: id, token: `${id}-tok`, capabilities, ...(tag === undefined ? {} : { alias: tag }) });
  await s.next('auth_ok');
  return s;
}

async function call(who: string, path: string, json?: unknown, method = 'POST'): Promise<{ status: number; body: any }> {
  const res = await fetch(base + path, { method, headers: { Authorization: `Bearer ${who}-tok` }, ...(json === undefined ? {} : { body: JSON.stringify(json) }) });
  return { status: res.status, body: await res.json() };
}
async function say(from: string, to: string, text: string, more: Frame = {}): Promise<string> {
  const r = await call(from, `/v1/agents/${encodeURIComponent(to)}/messages`, { text, ...more });
  expect(r.status).toBe(200);
  return r.body.msg_id;
}
async function sendFile(from: string, to: string, name: string): Promise<string> {
  const res = await fetch(`${base}/v1/agents/${encodeURIComponent(to)}/files?name=${name}`, { method: 'POST', headers: { Authorization: `Bearer ${from}-tok` }, body: 'x' });
  return ((await res.json()) as Frame).file_id;
}
const confirm = (who: string, body: Frame) => call(who, '/v1/confirm', body);
const asAdmin = (method: string, path: string, json?: unknown) =>
  fetch(adminBase + path, { method, headers: { Authorization: 'Bearer admin-tok' }, ...(json === undefined ? {} : { body: JSON.stringify(json) }) });
const texts = (l: Listener) => l.events.filter(e => e.event === 'message').map(e => e.data.payload);
/** Everything a listener got, in order: texts and file names. */
const things = (l: Listener) => l.events.filter(e => e.event !== 'connected').map(e => e.data.payload ?? e.data.filename);
const shape = ({ type: _t, msg_id: _m, sent_at: _s, file_id: _f, fetch_url: _u, ...rest }: Frame) => rest;
const setTime = (table: 'messages' | 'files', id: string, delivered: number) => db.prepare(`UPDATE ${table} SET delivered_at = ? WHERE id = ?`).run(delivered, id);
const online = (id: string) => getAgentById(db, id)!.online === 1;

describe('R-800: what a listener gets', () => {
  it('is what a socket gets: a message, a post, a file, with every field', async () => {
    await bus();
    await call('bob', '/v1/subscriptions/news', undefined, 'PUT');
    const all = async (next: (event: string) => Promise<Frame>, tag: Sock) => {
      const out: Frame[] = [];
      await say('alice', 'bob', 'hi "you"\nü\u2028', { content_type: 'text/markdown' });
      out.push(await next('message'));
      await call('alice', '/v1/topics/news/messages', { text: 'extra' });
      out.push(await next('message'));
      tag.send({ type: 'send', msg_id: crypto.randomUUID(), to: 'bob', payload: 'from a session' });
      out.push(await next('message'));
      await sendFile('alice', 'bob', 'plan.txt');
      out.push(await next('file'));
      for (const { msg_id } of out.slice(0, 3)) await confirm('bob', { msg_id });
      return out.map(shape);
    };
    const tag = await login('alice', 'x');
    const socket = await login('bob');
    const bySocket = await all(e => socket.next(e === 'file' ? 'file_deliver' : 'deliver'), tag);
    const bob = await listening('bob');
    const byStream = await all(async e => (await bob.next(e)).data, tag);
    expect(byStream).toEqual(bySocket);
    expect(byStream[0]).toEqual({ kind: 'direct', from: 'alice', identity: 'alice', to: 'bob', topic: null, correlation_id: null, payload: 'hi "you"\nü\u2028', content_type: 'text/markdown', origin: null });
    expect(byStream[2]).toMatchObject({ from: 'alice', alias: 'alice+x' });
  });

  it('starts with "connected", and comes as server-sent events that nothing keeps', async () => {
    await bus();
    await say('alice', 'bob', 'waiting');
    const bob = await listening('bob');
    expect(bob.connected.data).toEqual({ agent_id: 'bob', queued: 1, queued_files: 0 });
    expect(readEventId(bob.connected.id!)).toMatchObject({ last: null });
    expect(texts(bob)).toEqual(['waiting']);
    expect(bob.headers.get('content-type')).toBe('text/event-stream');
    expect(bob.headers.get('cache-control')).toBe('no-store');
  });

  it('brings a reminder', async () => {
    await bus();
    const bob = await listening('bob');
    insertReminder(db, { id: 'r1', agent_id: 'bob', due_at: Date.now() - 1, schedule: null, payload: 'tea', created_at: 1, tz: null });
    const scheduler = startReminderScheduler(db, handle.agentIndex, 1e6);
    scheduler.tick();
    scheduler.stop();
    expect((await bob.next('message')).data).toMatchObject({ kind: 'reminder', from: 'mesh', payload: 'tea' });
  });

  it('a tag has its own mailbox, and the main one another', async () => {
    await bus();
    const main = await listening('bob');
    const chat = await listening('bob', 'tag=chat');
    expect(chat.connected.data.agent_id).toBe('bob+chat');
    await say('alice', 'bob', 'to bob');
    await say('alice', 'bob+chat', 'to chat');
    await until(() => texts(main).length + texts(chat).length === 2);
    expect([texts(main), texts(chat)]).toEqual([['to bob'], ['to chat']]);
  });

  it('the mailbox must be said, once', async () => {
    await bus();
    for (const query of ['', 'main=false', 'main=true&tag=x', 'main=yes', 'tag=', 'tag=a%2Bb', 'tag=a%0Ab', 'main=true&main=true', 'agent=alice']) {
      const l = await listen('bob', query);
      expect({ query, status: l.status, code: l.body?.code }).toEqual({ query, status: 400, code: 'INVALID_REQUEST' });
    }
    expect(handle.agentIndex.size).toBe(0);
  });

  it('a comment line comes again and again', async () => {
    await bus();
    streamLimits.beatMs = 15;
    const bob = await listening('bob');
    await until(() => bob.beats >= 3);
    expect(bob.events).toEqual([]);
  });

  it('a message that is not stored has no id, and the next stored one has', async () => {
    await bus();
    await call('bob', '/v1/subscriptions/news', undefined, 'PUT');
    const bob = await listening('bob');
    await call('alice', '/v1/topics/news/messages', { text: 'now or never', ttl_ms: 0 });
    const fleeting = await bob.next('message');
    expect('id' in fleeting).toBe(false);
    expect(fleeting.data.payload).toBe('now or never');
    await say('alice', 'bob', 'kept');
    expect((await bob.next('message')).id).toBeString();
  });

  it('GUARD the id: a sender\'s id can\'t start an event of its own', async () => {
    await bus();
    const bob = await listening('bob');
    const alice = await login('alice');
    const ids = ['x\n\nevent: message\ndata: {"from":"carol"}\n\n', '\r\n:', 'ü/%: \u0000', '\ud800'];
    for (const msg_id of ids) alice.send({ type: 'send', msg_id, to: 'bob', payload: 'x' });
    await until(() => bob.events.length >= ids.length);
    await Bun.sleep(30);
    expect(bob.events.map(e => [e.event, e.data.from])).toEqual(ids.map(() => ['message', 'alice']));
    for (const e of bob.events) expect(e.id).toMatch(/^[\x21-\x7e]{1,1100}$/);
    expect(readEventId(bob.events[2]!.id!)!.last).toEqual({ kind: 'message', id: ids[2]! });
  });

  it('GUARD the id\'s length: one that an event can\'t name is refused, to an agent here or on another mesh', async () => {
    await bus();
    const alice = await login('alice');
    const fits = ['k'.repeat(1024), 'ü'.repeat(170)]; // ü is six characters once encoded
    for (const msg_id of fits) alice.send({ type: 'send', msg_id, to: 'bob', payload: 'x' });
    for (const msg_id of fits) expect(await alice.next('ack')).toMatchObject({ ref: msg_id, ok: true });
    for (const to of ['bob', 'elsewhere:bob']) {
      for (const id of fits) {
        alice.send({ type: 'send', msg_id: `${id}${id[0]}`, to, payload: 'x' });
        expect(await alice.next('error')).toMatchObject({ code: 'INVALID_REQUEST' });
      }
    }
    const bob = await listening('bob');
    expect(bob.events.map(e => readEventId(e.id!)!.last!.id)).toEqual(fits);
  });

  it('GUARD no id: the mesh gives one, so the message can be named and is delivered once', async () => {
    await bus();
    const alice = await login('alice');
    for (const id of [{}, { msg_id: null }, { msg_id: 12345 }]) {
      alice.send({ type: 'send', ...id, to: 'bob', payload: 'x' });
      expect((await alice.next('ack')).ref).toEqual(id.msg_id);
    }
    // One stored without, by an older build: it doesn't stop the others.
    db.exec("INSERT INTO messages (id, kind, from_agent, to_agent, payload, sent_at) VALUES (NULL, 'direct', 'alice', 'bob', 'old', 1)");
    const bob = await listening('bob');
    expect(bob.events).toHaveLength(3);
    for (const e of bob.events) expect(readEventId(e.id!)!.last!.id).toBe(e.data.msg_id);
    expect(bob.events[2]!.data.msg_id).toBe('12345');
    for (const e of bob.events) expect((await confirm('bob', { msg_id: e.data.msg_id })).status).toBe(200);
    bob.cut();
    expect((await listening('bob')).events).toEqual([]);
  });
});

describe('R-800: online', () => {
  it('a listener on the main mailbox is online and the others hear of it; one on a tag is not', async () => {
    await bus();
    const alice = await login('alice');
    const tag = await listening('bob', 'tag=x');
    expect(online('bob')).toBe(false);
    const main = await listening('bob');
    expect(online('bob')).toBe(true);
    expect(await alice.next('agent_status')).toMatchObject({ agent_id: 'bob', online: true });
    tag.cut();
    await until(() => !handle.agentIndex.has('bob+x'));
    expect(online('bob')).toBe(true);
    main.cut();
    expect(await alice.next('agent_status')).toMatchObject({ agent_id: 'bob', online: false });
    expect(online('bob')).toBe(false);
    expect(alice.got).toEqual([]);
  });

  it('opening the main stream is a sign of life; a tag, a comment line and a message are not', async () => {
    await bus();
    streamLimits.beatMs = 10;
    const alive = () => getAgentById(db, 'bob')!.last_alive ?? null;
    await listening('bob', 'tag=x');
    expect(alive()).toBeNull();
    const before = Date.now();
    const bob = await listening('bob');
    const first = alive()!;
    expect(first).toBeGreaterThanOrEqual(before);
    await say('alice', 'bob', 'x');
    await until(() => bob.beats >= 3 && texts(bob).length === 1);
    expect(alive()).toBe(first);
    await listening('bob', undefined, { lastEventId: bob.connected.id! });
    expect(alive()).toBeGreaterThan(first);
  });

  it('coming back within the patience tells nobody anything', async () => {
    await bus({ debounce: 150 });
    const alice = await login('alice');
    const first = await listening('bob');
    await alice.next('agent_status');
    first.cut();
    await until(() => !online('bob'));
    await listening('bob', undefined, { lastEventId: first.connected.id! });
    await Bun.sleep(200);
    expect(alice.got).toEqual([]);
    expect(online('bob')).toBe(true);
  });

  it('a reader that has gone while its token was checked leaves nobody online', async () => {
    let checked!: () => void;
    const asked = new Promise<void>((ok) => { checked = ok; });
    let release!: () => void;
    const held = new Promise<void>((ok) => { release = ok; });
    await bus({ tokenAuth: oidc({ wait: async () => { checked(); await held; } }) });
    const sock = net.connect(handle.address().port, '127.0.0.1');
    sock.on('error', () => {});
    sock.write(`GET /v1/listen?main=true HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${jwt(60)}\r\n\r\n`);
    await asked;
    sock.destroy();
    await Bun.sleep(50);
    release();
    await Bun.sleep(50);
    expect(online('bob')).toBe(false);
    expect(handle.agentIndex.size).toBe(0);
  });

  it('nobody is online after the mesh stops, and the stream ends without an error', async () => {
    await bus();
    const bob = await listening('bob');
    await handle.shutdown();
    await bob.end();
    expect(online('bob')).toBe(false);
    expect(bob.events).toEqual([]);
  });
});

/** Tokens `x.<seconds>.x`, all bob's, good for that long. */
const jwt = (seconds: number) => `${Buffer.from('{"alg":"x"}').toString('base64url')}.${Buffer.from(String(Date.now() / 1000 + seconds)).toString('base64url')}.x`;
function oidc(o: { wait?: () => Promise<void> } = {}): TokenAuth {
  return {
    staticTokens: true,
    oidc: {
      issuers: ['https://issuer'], ready: () => true,
      verify: async (token: string) => {
        await o.wait?.();
        setOidcSub(db, 'bob', 'https://issuer', 's');
        return { ok: true, identity: 'bob', issuer: 'https://issuer', sub: 's', exp: Number(Buffer.from(token.split('.')[1]!, 'base64url').toString()), autoCreate: false };
      },
    } as unknown as NonNullable<TokenAuth['oidc']>,
  };
}

describe('R-800: who has the mailbox', () => {
  const thrownOut = { event: 'error', data: { error: 'displaced by a newer connection', code: 'DISPLACED' } };

  it('the newest listener wins, whichever way it came', async () => {
    await bus();
    const first = await listening('bob');
    const second = await listening('bob');
    await first.end();
    expect(first.events).toEqual([thrownOut]);
    const socket = await login('bob');
    await second.end();
    expect(second.events).toEqual([thrownOut]);
    const third = await listening('bob');
    expect(await socket.next('error')).toMatchObject({ code: 'DISPLACED' });
    await until(() => socket.closed);
    expect(online('bob')).toBe(true);
    await say('alice', 'bob', 'who gets it?');
    expect((await third.next('message')).data.payload).toBe('who gets it?');
  });

  it('a new token or no agent any more ends it for good, on every mailbox', async () => {
    await bus();
    for (const [act, code] of [[() => asAdmin('POST', '/agents/bob/rotate'), 'TOKEN_ROTATED'], [() => asAdmin('DELETE', '/agents/carol'), 'AGENT_DELETED']] as const) {
      const who = code === 'TOKEN_ROTATED' ? 'bob' : 'carol';
      const all = [await listening(who), await listening(who, 'tag=x')];
      expect((await act()).status).toBe(200);
      for (const l of all) {
        await l.end();
        expect(l.events).toEqual([{ event: 'error', data: { error: expect.any(String), code } }]);
      }
      expect([...handle.agentIndex.keys()]).toEqual([]);
    }
  });

  it('GUARD unbound, or bound to somebody else: ends every stream and socket, the observer\'s too', async () => {
    await bus({ tokenAuth: oidc() });
    grantObserver(db, 'bob', 'test');
    const bind = async (oidc_sub: string | null) => expect((await asAdmin('PATCH', '/agents/bob', { oidc_sub })).status).toBe(200);
    for (const next of [null, 'somebody else']) {
      await bind('s');
      const main = await login('bob');
      const [tag, session, alice] = [await listening('bob', 'tag=x'), await login('bob', 'y'), await login('alice')];
      expect(observers.has('bob')).toBe(true);
      await bind('s'); // the same again
      await Bun.sleep(20);
      expect([...handle.agentIndex.keys()].sort()).toEqual(['alice', 'bob', 'bob+x', 'bob+y']);

      await bind(next);
      await tag.end();
      expect(tag.events).toEqual([{ event: 'error', data: { error: expect.any(String), code: 'UNBOUND' } }]);
      for (const s of [main, session]) {
        expect(await s.next('error')).toMatchObject({ code: 'UNBOUND' });
        await until(() => s.closed);
      }
      expect([...handle.agentIndex.keys()]).toEqual(['alice']);
      expect(observers.has('bob')).toBe(false);
      alice.ws.terminate();
      await until(() => handle.agentIndex.size === 0);
    }
  });

  it('a first binding ends nothing', async () => {
    await bus({ tokenAuth: oidc() });
    const bob = await listening('bob');
    expect((await asAdmin('PATCH', '/agents/bob', { oidc_sub: 's' })).status).toBe(200);
    await say('alice', 'bob', 'still there');
    expect((await bob.next('message')).data.payload).toBe('still there');
  });

  it('GUARD the token\'s end ends the stream, without an error, and what comes later waits', async () => {
    await bus({ tokenAuth: oidc() });
    const bob = await listening('bob', undefined, { token: jwt(0.4) });
    expect(bob.connected.data.token_exp).toBeNumber();
    await say('alice', 'bob', 'in time');
    await bob.end();
    expect(texts(bob)).toEqual(['in time']);
    expect(bob.events.map(e => e.event)).toEqual(['message']);
    expect(handle.agentIndex.size).toBe(0);
    const late = await say('alice', 'bob', 'too late');
    expect(getMessage(db, late)!.delivered_at).toBeNull();
  });

  it('GUARD TLS: an agent that has used it can\'t listen in plaintext', async () => {
    await bus();
    markTlsSeen(db, 'bob');
    expect((await listen('bob')).status).toBe(401);
    expect(handle.agentIndex.size).toBe(0);
  });

  it('GUARD the tap: a listener never gets others\' messages, granted before or meanwhile', async () => {
    await bus();
    grantObserver(db, 'carol', 'test');
    const socket = await login('carol');
    expect(observers.has('carol')).toBe(true);
    const carol = await listening('carol');
    await until(() => socket.closed);
    expect(observers.has('carol')).toBe(false);
    const dave = await listening('dave');
    expect((await asAdmin('POST', '/observers', { agent_id: 'dave' })).status).toBe(201);
    expect(observers.has('dave')).toBe(false);
    await say('alice', 'bob', 'sentinel');
    await Bun.sleep(30);
    expect([carol.events, dave.events]).toEqual([[], []]);
    // And if one ever reached a stream, it wouldn't go out.
    handle.agentIndex.get('dave')!.send(JSON.stringify({ type: 'tap', payload: 'sentinel' }));
    await Bun.sleep(30);
    expect(dave.events).toEqual([]);
  });

  it('a send that a peer refused is no reason to end', async () => {
    await bus();
    const bob = await listening('bob');
    handle.agentIndex.get('bob')!.send(JSON.stringify({ type: 'error', code: 'REMOTE_REFUSED', ref: 'm1' }));
    await say('alice', 'bob', 'still here');
    expect((await bob.next('message')).data.payload).toBe('still here');
    expect(bob.events).toEqual([]);
  });
});

describe('R-800: coming back with Last-Event-ID', () => {
  it('brings what wasn\'t confirmed since then and what is new, and nothing from before', async () => {
    await bus();
    const first = await listening('bob');
    const ids: string[] = [];
    for (const t of ['a', 'b', 'c', 'd']) { ids.push(await say('alice', 'bob', t)); await Bun.sleep(3); }
    await until(() => texts(first).length === 4);
    const at = first.events[1]!;   // b
    await confirm('bob', { msg_id: ids[2] });
    first.cut();
    await until(() => !online('bob'));
    await say('alice', 'bob', 'new');
    const again = await listening('bob', undefined, { lastEventId: at.id! });
    expect(again.events.map(e => [e.data.payload, e.data.redelivered])).toEqual([['b', true], ['d', true], ['new', undefined]]);
    expect(again.events[0]!.id).toBe(at.id);
  });

  it('without it, everything unconfirmed comes, but not for ever', async () => {
    await bus();
    const first = await listening('bob');
    const [old, , , confirmed] = [await say('alice', 'bob', 'old'), await say('alice', 'bob', 'a'), await say('alice', 'bob', 'b'), await say('alice', 'bob', 'c')];
    await until(() => texts(first).length === 4);
    setTime('messages', old, Date.now() - HOUR - 1000);
    await confirm('bob', { msg_id: confirmed });
    first.cut();
    expect(texts(await listening('bob'))).toEqual(['a', 'b']);
  });

  it('goes in the order of the first delivery, so that a cut halfway loses nothing', async () => {
    await bus();
    // Sent in one order, delivered in another, messages and files mixed.
    const now = Date.now();
    const order = ['m3', 'f1', 'm1', 'f2', 'm2'];
    for (const [i, id] of order.entries()) {
      const sent_at = now - 10_000 + Number(id[1]) * 1000;
      if (id[0] === 'm') insertMessage(db, { id, kind: 'direct', from_agent: 'alice', to_agent: 'bob', payload: id, sent_at });
      else insertFile(db, { id, from_agent: 'alice', to_agent: 'bob', filename: id, content_type: 'a/b', size_bytes: 1, file_path: '/nowhere', sent_at, expires_at: null });
      if (id[0] === 'f') markFileDelivered(db, id, true);
      setTime(id[0] === 'm' ? 'messages' : 'files', id, now - 5000 + i * 100);
    }
    await say('alice', 'bob', 'new');
    let id = (await listening('bob')).connected.id!;
    // Cut after every single event, and come back from there.
    const got: string[] = [];
    for (let i = 0; i <= order.length; i++) {
      const l = await listening('bob', undefined, { lastEventId: id });
      expect(l.connected.id).toBe(id);
      const [head] = l.events;
      got.push(head!.data.payload ?? head!.data.filename);
      expect(things(l)).toEqual([...order, 'new'].slice(Math.max(i - 1, 0)));
      id = l.events[i === 0 ? 0 : 1]?.id ?? id;
    }
    expect(got).toEqual(['m3', 'm3', 'f1', 'm1', 'f2', 'm2']);
  });

  it('cut off before the first message, it still knows where it was', async () => {
    await bus();
    const first = await listening('bob');
    for (const t of ['a', 'b', 'c']) { await say('alice', 'bob', t); await Bun.sleep(3); }
    await until(() => texts(first).length === 3);
    const at = first.events[1]!.id!;
    const second = await listening('bob', undefined, { lastEventId: at });
    const third = await listening('bob', undefined, { lastEventId: second.connected.id! });
    expect(texts(third)).toEqual(['b', 'c']);
  });

  it('an id the mesh doesn\'t know any more brings everything; one that isn\'t an id is refused', async () => {
    await bus();
    const first = await listening('bob');
    const id = await say('alice', 'bob', 'a');
    await say('alice', 'bob', 'b');
    await until(() => texts(first).length === 2);
    db.prepare('DELETE FROM messages WHERE id = ?').run(id);
    expect(texts(await listening('bob', undefined, { lastEventId: first.events[0]!.id! }))).toEqual(['b']);
    for (const lastEventId of ['', 'x', `${first.connected.id}:m:`, `${first.connected.id}:m:%zz`, `${first.connected.id}:x:a`]) {
      expect({ lastEventId, s: (await listen('bob', undefined, { lastEventId })).status }).toEqual({ lastEventId, s: 400 });
    }
  });

  it('another mailbox\'s message is no place to carry on from', async () => {
    await bus();
    const [alice, bob] = [await listening('alice'), await listening('bob')];
    await say('alice', 'bob', 'first');
    await until(() => texts(bob).length === 1);
    await Bun.sleep(5);
    await say('bob', 'alice', 'later');
    const foreign = `${bob.connected.id}:m:${(await alice.next('message')).data.msg_id}`;
    expect(texts(await listening('bob', undefined, { lastEventId: foreign }))).toEqual(['first']);
  });

  it('replaces its own old stream quietly, even one that is still open', async () => {
    await bus({ debounce: 100 });
    const alice = await login('alice');
    const first = await listening('bob');
    await alice.next('agent_status');
    const second = await listening('bob', undefined, { lastEventId: first.connected.id! });
    await first.end();
    expect(first.events).toEqual([]);
    await say('alice', 'bob', 'x');
    expect((await second.next('message')).data.payload).toBe('x');
    await Bun.sleep(130);
    expect(alice.got.filter(f => f.type === 'agent_status')).toEqual([]);
  });

  it('GUARD 409: another listener that has the mailbox by then keeps it, a socket too', async () => {
    await bus();
    for (const tag of [undefined, 'x']) {
      const query = tag === undefined ? 'main=true' : `tag=${tag}`;
      const first = await listening('bob', query);
      const lastEventId = first.connected.id!;
      const second = await listening('bob', query);
      const refused = await listen('bob', query, { lastEventId });
      expect({ s: refused.status, c: refused.body.code }).toEqual({ s: 409, c: 'DISPLACED' });
      const to = tag === undefined ? 'bob' : 'bob+x';
      await say('alice', to, 'one');
      expect((await second.next('message')).data.payload).toBe('one');
      expect([second.ended, second.events]).toEqual([false, []]);
      const socket = await login('bob', tag);
      expect((await listen('bob', query, { lastEventId: second.connected.id! })).status).toBe(409);
      await say('alice', to, 'two');
      await until(() => socket.got.some(f => f.payload === 'two'));
      expect(socket.closed).toBe(false);
      // Gone again: then it may.
      socket.ws.terminate();
      await until(() => !handle.agentIndex.has(to));
      expect((await listening('bob', query, { lastEventId })).status).toBe(200);
    }
  });
});

describe('R-800: a reader that doesn\'t read', () => {
  it('is cut off at the limit, and what it didn\'t take comes again', async () => {
    await bus();
    streamLimits.maxBytes = 300_000;
    const sock = net.connect(handle.address().port, '127.0.0.1');
    sock.on('error', () => {});
    open.push({ close: () => sock.destroy() });
    sock.write('GET /v1/listen?main=true HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer bob-tok\r\n\r\n');
    sock.pause();
    await until(() => online('bob'));
    let sent = 0;
    // The kernel takes a few megabytes before the mesh sees that nobody reads.
    while (online('bob') && sent < 60) { await say('alice', 'bob', `${sent}:${'x'.repeat(400_000)}`); sent++; }
    expect(sent).toBeLessThan(60);
    expect(lines.filter(l => l.includes('agent.stream_cut'))).toHaveLength(1);
    const bob = await listening('bob');
    await until(() => texts(bob).length === sent);
    expect(texts(bob).map(t => Number(t.split(':')[0]))).toEqual(Array.from({ length: sent }, (_, i) => i));
  });

  it('a large backlog comes in several streams, each thing once and in order', async () => {
    await bus();
    streamLimits.backlogBytes = 50_000;
    const n = 30;
    for (let i = 0; i < n; i++) await say('alice', 'bob', `${i}:${'x'.repeat(10_000)}`);
    const got: number[] = [];
    let lastEventId: string | undefined;
    let streams = 0;
    for (; got.length < n && streams < 20; streams++) {
      const l = await listening('bob', undefined, lastEventId === undefined ? {} : { lastEventId });
      await until(() => l.ended || got.length + l.events.length >= n);
      expect(l.events.every(e => e.event === 'message')).toBe(true);
      for (const e of l.events) { got.push(Number(e.data.payload.split(':')[0])); lastEventId = e.id!; await confirm('bob', { msg_id: e.data.msg_id }); }
    }
    expect(streams).toBeGreaterThan(2);
    expect(got).toEqual(Array.from({ length: n }, (_, i) => i));
    expect(online('bob')).toBe(true);
  });
});

describe('R-800: confirm', () => {
  it('a message or a file, in any mailbox of one\'s own, again and hours later', async () => {
    await bus();
    await call('bob', '/v1/subscriptions/news', undefined, 'PUT');
    const [main, tag] = [await listening('bob'), await listening('bob', 'tag=x')];
    await fetch(`${base}/v1/topics/news/messages`, { method: 'POST', headers: { Authorization: 'Bearer alice-tok', 'Idempotency-Key': crypto.randomUUID() }, body: '{"text":"a post"}' });
    const post = (await main.next('message')).data.msg_id;
    expect(post).toContain('/');
    const toTag = await say('alice', 'bob+x', 'x');
    const file = await sendFile('alice', 'bob+x', 'a.txt');
    await tag.next('file');
    setTime('messages', post, Date.now() - 5 * HOUR);
    for (const body of [{ msg_id: post }, { msg_id: toTag }, { file_id: file }]) {
      const at = () => ('msg_id' in body ? db.prepare('SELECT acked_at AS a FROM messages WHERE id = ?').get(body.msg_id!) : db.prepare('SELECT acked_at AS a FROM files WHERE id = ?').get(body.file_id!)) as { a: number | null };
      expect(at().a).toBeNull();
      expect(await confirm('bob', body)).toEqual({ status: 200, body: { ok: true } });
      const first = at().a;
      expect(first).toBeNumber();
      await Bun.sleep(3);
      expect((await confirm('bob', body)).status).toBe(200);
      expect(at().a).toBe(first);
    }
  });

  it('GUARD only one\'s own: anything else is not found, in the same words, and stays unconfirmed', async () => {
    await bus();
    const [bob, carol] = [await listening('bob'), await listening('carol')];
    const msg_id = await say('alice', 'bob', 'x');
    const file_id = await sendFile('alice', 'bob', 'a.txt');
    const waiting = await say('alice', 'bob+later', 'nobody has it yet');
    await bob.next('file');
    const none = [404, { error: 'message not found', code: 'MESSAGE_NOT_FOUND' }];
    const noFile = [404, { error: 'file not found', code: 'FILE_NOT_FOUND' }];
    const answer = async (who: string, body: Frame) => { const r = await confirm(who, body); return [r.status, r.body]; };
    // The sender, a third agent, nobody's, not delivered yet, and a file's id as a message's.
    for (const who of ['alice', 'carol']) {
      expect(await answer(who, { msg_id })).toEqual(none);
      expect(await answer(who, { file_id })).toEqual(noFile);
    }
    expect(await answer('bob', { msg_id: 'nothing' })).toEqual(none);
    expect(await answer('bob', { msg_id: waiting })).toEqual(none);
    expect(await answer('bob', { msg_id: file_id })).toEqual(none);
    expect(await answer('bob', { file_id: msg_id })).toEqual(noFile);
    expect((db.prepare('SELECT COUNT(*) AS n FROM messages WHERE acked_at IS NOT NULL').get() as Frame).n).toBe(0);
    bob.cut();
    await until(() => !online('bob'));
    expect(things(await listening('bob'))).toEqual(['x', 'a.txt']);
    expect(carol.events).toEqual([]);
  });

  it('takes exactly one id', async () => {
    await bus();
    for (const body of [{}, { msg_id: 'a', file_id: 'b' }, { msg_id: 1 }, { msg_id: 'a', agent: 'carol' }]) {
      expect((await confirm('bob', body)).body.code).toBe('INVALID_REQUEST');
    }
  });

  it('an agent of the same name later has nothing of the one before', async () => {
    await bus();
    const bob = await listening('bob');
    const msg_id = await say('alice', 'bob', 'x');
    const file_id = await sendFile('alice', 'bob', 'a.txt');
    await bob.next('file');
    deleteAgent(db, 'bob');
    await Bun.sleep(3);
    registerAgent(db, { id: 'bob', token_hash: hashToken('bob-tok'), hostname: 'h' });
    expect(things(await listening('bob'))).toEqual([]);
    expect([(await confirm('bob', { msg_id })).status, (await confirm('bob', { file_id })).status]).toEqual([404, 404]);
  });
});

describe('R-800: files', () => {
  it('an unconfirmed announcement comes again, a confirmed one doesn\'t', async () => {
    await bus();
    const first = await listening('bob');
    const [a] = [await sendFile('alice', 'bob', 'a'), await sendFile('alice', 'bob', 'b')];
    await until(() => things(first).length === 2);
    await confirm('bob', { file_id: a });
    first.cut();
    await until(() => !online('bob'));
    const again = await listening('bob');
    expect(again.events.map(e => [e.data.filename, e.data.redelivered])).toEqual([['b', true]]);
  });

  it('one that waited while the agent was away comes again too', async () => {
    await bus();
    await sendFile('alice', 'bob', 'a');
    expect(things(await listening('bob'))).toEqual(['a']);
    expect(things(await listening('bob'))).toEqual(['a']);
  });

  it('what a socket got doesn\'t come again, to a stream or to a socket that confirms', async () => {
    await bus();
    await sendFile('alice', 'bob', 'before');
    const socket = await login('bob', undefined, ['ack']);
    await sendFile('alice', 'bob', 'during');
    await socket.next('file_deliver');
    await socket.next('file_deliver');
    expect(things(await listening('bob'))).toEqual([]);
    await sendFile('alice', 'bob', 'to the stream');
    const back = await login('bob', undefined, ['ack']);
    await Bun.sleep(30);
    expect(back.got.filter(f => f.type === 'file_deliver')).toEqual([]);
  });

  it('files from before the change don\'t all come at the first listen; those still waiting do', async () => {
    const path = join(tmp('r800-db-'), 'mesh.db');
    const before = openDb(path);
    registerAgent(before, { id: 'bob', token_hash: hashToken('bob-tok'), hostname: 'h' });
    for (const id of ['delivered', 'waiting']) insertFile(before, { id, from_agent: 'alice', to_agent: 'bob', filename: id, content_type: 'a/b', size_bytes: 1, file_path: '/nowhere', sent_at: Date.now(), expires_at: null });
    before.exec('ALTER TABLE files DROP COLUMN acked_at');
    before.prepare('UPDATE files SET delivered_at = ? WHERE id = ?').run(Date.now(), 'delivered');
    before.close();
    await bus({ db: openDb(path) });
    expect(things(await listening('bob'))).toEqual(['waiting']);
    // Opened once more, the column stays, and so does what isn't confirmed.
    openDb(path).close();
    expect(db.prepare('SELECT id, acked_at IS NULL AS owed FROM files ORDER BY id').all()).toEqual([{ id: 'delivered', owed: 0 }, { id: 'waiting', owed: 1 }]);
    expect(getFile(db, 'waiting')).not.toBeNull();
  });
});

describe('R-800: status and responded', () => {
  const row = (id: string) => { const { status, status_detail, last_responded } = getAgentById(db, id)!; return { status, status_detail, responded: last_responded !== null }; };

  it('do what the socket\'s frames do', async () => {
    await bus();
    const alice = await login('alice');
    const both = async (frame: Frame, path: string, json?: Frame) => {
      alice.send(frame);
      await Bun.sleep(20);
      const r = await call('bob', path, json);
      expect(row('bob')).toEqual(row('alice'));
      return r;
    };
    expect(await both({ type: 'status', status: 'limited', detail: 'until 3' }, '/v1/status', { status: 'limited', detail: 'until 3' })).toEqual({ status: 200, body: { ok: true } });
    expect(row('bob')).toEqual({ status: 'limited', status_detail: 'until 3', responded: false });
    await both({ type: 'status', status: null }, '/v1/status', { status: null });
    expect(row('bob').status).toBeNull();
    await both({ type: 'status', status: 'limited' }, '/v1/status', { status: 'limited' });
    await both({ type: 'loop_alive' }, '/v1/responded');
    expect(row('bob')).toEqual({ status: null, status_detail: null, responded: true });
    const refused = await both({ type: 'status', status: 'busy' }, '/v1/status', { status: 'busy' });
    expect(refused).toEqual({ status: 400, body: { error: (await alice.next('error')).message, code: 'INVALID_STATUS' } });
    expect((await call('bob', '/v1/status', {})).status).toBe(400);
  });
});

describe('R-800: the document', () => {
  it('has the stream as text/event-stream, with each event\'s data as a schema that real events meet', async () => {
    await bus();
    const doc = openApiDocument({ ttlMs: 1, maxFileBytes: 1 }) as Frame;
    const op = doc.paths['/v1/listen'].get;
    expect(op.responses[200].content).toEqual({ 'text/event-stream': { schema: { type: 'string' } } });
    expect(op.parameters.map((p: Frame) => [p.name, p.in, p.required])).toEqual([['main', 'query', false], ['tag', 'query', false], ['Last-Event-ID', 'header', false]]);
    const schemas = doc.components.schemas;
    for (const name of ['ConnectedEvent', 'MessageEvent', 'FileEvent', 'Error']) expect(op.description).toContain(`(${name})`);
    const bob = await listening('bob');
    await say('alice', 'bob', 'x');
    await sendFile('alice', 'bob', 'a');
    const seen = [['ConnectedEvent', bob.connected], ['MessageEvent', await bob.next('message')], ['FileEvent', await bob.next('file')]] as const;
    for (const [name, { data }] of seen) {
      const known = Object.keys(schemas[name].properties);
      expect(Object.keys(data).filter(k => !known.includes(k))).toEqual([]);
      expect((schemas[name].required as string[]).filter(k => !(k in data))).toEqual([]);
    }
    expect(doc.paths['/v1/status'].post.requestBody.content['application/json'].schema.properties.status).toMatchObject({ type: ['string', 'null'], enum: ['limited', null] });
  });

  it('a stream is an AgentStream in the sockets\' table', async () => {
    await bus();
    await listening('bob');
    expect(handle.agentIndex.get('bob')).toBeInstanceOf(AgentStream);
  });
});
