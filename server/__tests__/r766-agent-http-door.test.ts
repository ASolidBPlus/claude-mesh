import { describe, it, expect, afterEach, afterAll } from 'bun:test';
import { readdirSync } from 'fs';
import * as net from 'net';
import { Database } from 'bun:sqlite';
import { WebSocket } from 'ws';
import { openDb, registerAgent, aclGrant, grantObserver, insertOutboundPeer, markTlsSeen, getReminder, getAgentById, deleteAgent, setOidcSub } from '../db.ts';
import { hashToken } from '../auth.ts';
import { startWsServer, type WsServerHandle } from '../ws-server.ts';
import { OPERATIONS, agentDoorRoutes, openApiDocument } from '../agent-door.ts';
import { createOidcVerifier } from '../oidc.ts';
import { stillSameAgent, type TokenAuth } from '../token-auth.ts';
import { accessToken, makeCa, makeKey, startIssuer } from './helpers/test-issuer.ts';
import { tempDirs } from './helpers/temp-dirs.ts';

// R-766 — the HTTP door for agents. Each operation runs against a real server,
// and what the receiver sees is compared with the same thing sent by a socket.
// The guards (marked GUARD) each have a mutation listed in the PR.

const { tmp, cleanup } = tempDirs();
afterAll(cleanup);

const MAX_FILE = 100_000;
const KEY = '3f0f8d2e-7a4c-4a55-9f0e-111111111111';
const KEY2 = '3f0f8d2e-7a4c-4a55-9f0e-222222222222';

let db: Database;
let handle: WsServerHandle | undefined;
let filesDir = '';
let base = '';
const sockets: Sock[] = [];
const realLog = console.log;
let lines: string[] = [];
afterEach(async () => {
  console.log = realLog;
  for (const s of sockets.splice(0)) s.ws.terminate();
  for (const s of raws.splice(0)) s.destroy();
  await handle?.shutdown().catch(() => {});
  handle = undefined;
  db.close();
});

/** alice may write to bob and carol, and bob to alice. dave is out of reach. */
async function bus(tokenAuth?: TokenAuth): Promise<void> {
  db = openDb(':memory:');
  for (const id of ['alice', 'bob', 'carol', 'dave']) registerAgent(db, { id, token_hash: hashToken(`${id}-tok`), hostname: 'h' });
  for (const [from, to] of [['alice', 'bob'], ['alice', 'carol'], ['bob', 'alice']]) aclGrant(db, from!, to!, 'test');
  filesDir = tmp('r766-files-');
  lines = [];
  console.log = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
  handle = await startWsServer(0, db, MAX_FILE, filesDir, 0, new Map(), null, tokenAuth === undefined ? {} : { tokenAuth });
  base = `http://127.0.0.1:${(handle.address() as net.AddressInfo).port}`;
}

type Frame = Record<string, any>;
interface Sock { ws: WebSocket; got: Frame[]; closed: boolean; send(f: Frame): void; next(type: string): Promise<Frame> }
async function until<T>(f: () => T | undefined | false | null): Promise<T> {
  for (let i = 0; i < 400; i++) { const v = f(); if (v) return v; await Bun.sleep(5); }
  throw new Error('waited 2 s in vain');
}
/** A raw connection, so that a test can leave a request unfinished; closed after the test. */
const raws: net.Socket[] = [];
function rawRequest(head: string): { sock: net.Socket; answer: () => string } {
  const sock = net.connect(handle!.address().port, '127.0.0.1');
  raws.push(sock);
  let answer = '';
  sock.on('data', d => { answer += String(d); });
  sock.on('error', () => {});
  sock.write(head.replaceAll('\n', '\r\n'));
  return { sock, answer: () => answer };
}
async function login(id: string, address: string = id): Promise<Sock> {
  const ws = new WebSocket(base.replace('http', 'ws'));
  const s: Sock = {
    ws, got: [], closed: false,
    send: f => ws.send(JSON.stringify(f)),
    next: type => until(() => { const i = s.got.findIndex(f => f.type === type); return i < 0 ? null : s.got.splice(i, 1)[0]; }),
  };
  sockets.push(s);
  ws.on('message', d => { s.got.push(JSON.parse(String(d))); });
  ws.on('close', () => { s.closed = true; });
  await new Promise((ok, no) => { ws.on('open', ok); ws.on('error', no); });
  s.send({ type: 'auth', agent_id: id, token: `${id}-tok`, ...(address === id ? {} : { alias: address.slice(id.length + 1) }) });
  await s.next('auth_ok');
  return s;
}

interface Answer { status: number; body: any }
async function call(who: string | null, method: string, path: string, o: { json?: unknown; raw?: BodyInit; key?: string; headers?: Record<string, string> } = {}): Promise<Answer> {
  const body = o.json !== undefined ? JSON.stringify(o.json) : o.raw;
  const res = await fetch(base + path, {
    method,
    headers: { ...(who === null ? {} : { Authorization: `Bearer ${who}-tok` }), ...(o.key === undefined ? {} : { 'Idempotency-Key': o.key }), ...o.headers },
    ...(body === undefined ? {} : { body }),
  });
  return { status: res.status, body: await res.json() };
}
const count = (table: string) => (db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n;
/** A delivered frame without what differs from one message to the next. */
const shape = ({ msg_id: _m, sent_at: _s, file_id: _f, fetch_url: _u, ...rest }: Frame) => rest;

describe('R-766: what the receiver sees is what a socket sends', () => {
  it('send', async () => {
    await bus();
    const [alice, bob] = [await login('alice'), await login('bob')];
    alice.send({ type: 'send', msg_id: 'm1', to: 'bob', payload: 'hi "you"\nü', content_type: 'text/markdown' });
    const viaSocket = await bob.next('deliver');
    const r = await call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: 'hi "you"\nü', content_type: 'text/markdown' } });
    const viaHttp = await bob.next('deliver');
    expect(r).toEqual({ status: 200, body: { ok: true, msg_id: viaHttp.msg_id } });
    expect(shape(viaHttp)).toEqual(shape(viaSocket));
    expect(viaHttp).toMatchObject({ from: 'alice', payload: 'hi "you"\nü' });
  });

  it('send to an agent that is offline waits the configured time, or ttl_ms', async () => {
    await bus();
    const wait = (id: string) => db.prepare('SELECT expires_at - sent_at AS w FROM messages WHERE id = ?').get(id) as { w: number };
    const a = await call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: 'x' } });
    const b = await call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: 'x', ttl_ms: 60_000 } });
    expect(Math.abs(wait(a.body.msg_id).w - 3_600_000)).toBeLessThan(50);
    expect(Math.abs(wait(b.body.msg_id).w - 60_000)).toBeLessThan(50);
    expect((await (await login('bob')).next('deliver')).payload).toBe('x');
  });

  it('send reaches one session of an agent, percent-encoded or not', async () => {
    await bus();
    const chat = await login('bob', 'bob+chat');
    for (const path of ['bob+chat', 'bob%2Bchat']) {
      expect((await call('alice', 'POST', `/v1/agents/${path}/messages`, { json: { text: path } })).status).toBe(200);
      expect(await chat.next('deliver')).toMatchObject({ from: 'alice', payload: path });
    }
  });

  it('post', async () => {
    await bus();
    const [alice, bob] = [await login('alice'), await login('bob')];
    bob.send({ type: 'subscribe', topic: 'news' });
    await bob.next('ack');
    alice.send({ type: 'publish', msg_id: 'p1', topic: 'news', payload: 'x', content_type: 'application/json' });
    const viaSocket = await bob.next('deliver');
    expect((await call('alice', 'POST', '/v1/topics/news/messages', { json: { text: 'x', content_type: 'application/json' } })).status).toBe(200);
    expect(shape(await bob.next('deliver'))).toEqual(shape(viaSocket));
  });

  it('who, reminders and subscriptions', async () => {
    await bus();
    const alice = await login('alice');
    alice.send({ type: 'list_presence' });
    const roster = (await alice.next('presence_list')).agents;
    expect((await call('alice', 'GET', '/v1/agents')).body).toEqual({ agents: roster });
    expect(roster.map((a: Frame) => a.id).sort()).toEqual(['alice', 'bob', 'carol']);

    const set = await call('alice', 'POST', '/v1/reminders', { json: { text: 'tea', when: '2h' } });
    const cron = await call('alice', 'POST', '/v1/reminders', { json: { text: 'tea', when: '0 9 * * *', recurring: true, tz: 'Australia/Adelaide' } });
    expect([set.status, cron.status]).toEqual([200, 200]);
    alice.send({ type: 'list_reminders' });
    const mine = (await alice.next('reminders_list')).reminders;
    expect(mine).toHaveLength(2);
    expect((await call('alice', 'GET', '/v1/reminders')).body).toEqual({ reminders: mine });
    expect((await call('alice', 'DELETE', `/v1/reminders/${set.body.reminder_id}`)).body).toEqual({ ok: true });
    expect(getReminder(db, set.body.reminder_id)!.status).toBe('cancelled');
    expect((await call('alice', 'DELETE', `/v1/reminders/${set.body.reminder_id}`)).status).toBe(404);

    expect((await call('alice', 'PUT', '/v1/subscriptions/news')).body).toEqual({ ok: true, topic: 'news' });
    expect((await call('alice', 'PUT', '/v1/subscriptions/news')).status).toBe(200);
    expect((await call('alice', 'GET', '/v1/subscriptions')).body).toEqual({ topics: ['news'] });
    expect((await call('bob', 'GET', '/v1/subscriptions')).body).toEqual({ topics: [] });
    expect((await call('alice', 'DELETE', '/v1/subscriptions/news')).body).toEqual({ ok: true, topic: 'news' });
    expect((await call('alice', 'GET', '/v1/subscriptions')).body).toEqual({ topics: [] });
  });

  it('file-send and file-get', async () => {
    await bus();
    const [alice, bob] = [await login('alice'), await login('bob')];
    const bytes = new Uint8Array(3000).map((_, i) => i % 256);
    alice.send({ type: 'file_send', msg_id: 'f1', to: 'bob', filename: 'plän.pdf', content_type: 'application/pdf', caption: 'the plan', data: Buffer.from(bytes).toString('base64') });
    const viaSocket = await bob.next('file_deliver');
    const r = await call('alice', 'POST', `/v1/agents/bob/files?name=${encodeURIComponent('plän.pdf')}&content_type=application/pdf&caption=the%20plan`, { raw: bytes });
    const viaHttp = await bob.next('file_deliver');
    expect(r).toEqual({ status: 200, body: { ok: true, file_id: viaHttp.file_id } });
    expect(shape(viaHttp)).toEqual(shape(viaSocket));

    const res = await fetch(`${base}/v1/files/${viaHttp.file_id}`, { headers: { Authorization: 'Bearer bob-tok' } });
    expect(res.headers.get('content-type')).toBe('application/pdf');
    expect(res.headers.get('content-disposition')).toContain("filename*=UTF-8''pl%C3%A4n.pdf");
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(bytes);
    // GUARD: somebody else's file reads like one that isn't there.
    const others = await call('carol', 'GET', `/v1/files/${viaHttp.file_id}`);
    expect(others).toEqual(await call('carol', 'GET', '/v1/files/nothing'));
    expect(others).toEqual({ status: 404, body: { error: 'file not found', code: 'FILE_NOT_FOUND' } });
  });
});

describe('R-766: a request is not a login', () => {
  it('an agent that is logged in stays logged in, and keeps its queue, with many requests at once', async () => {
    await bus();
    const [alice, bob] = [await login('alice'), await login('bob')];
    const rs = await Promise.all(Array.from({ length: 20 }, (_, i) => call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: String(i) } })));
    expect(rs.every(r => r.status === 200)).toBe(true);
    await until(() => bob.got.filter(f => f.type === 'deliver').length === 20);
    bob.send({ type: 'send', msg_id: 'back', to: 'alice', payload: 'still there?' });
    expect((await alice.next('deliver')).payload).toBe('still there?');
    expect(alice.closed).toBe(false);
  });

  it('an agent that is offline stays offline, and its waiting messages stay unread', async () => {
    await bus();
    await call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: 'for later' } });
    const before = getAgentById(db, 'bob')!;
    for (const path of ['/v1/agents', '/v1/reminders', '/v1/subscriptions']) await call('bob', 'GET', path);
    expect(getAgentById(db, 'bob')).toMatchObject({ online: 0, last_seen: before.last_seen });
    expect((db.prepare('SELECT delivered_at FROM messages').get() as Frame).delivered_at).toBeNull();
  });
});

describe('R-766: guards', () => {
  it('GUARD the sender: nothing in a request can name one', async () => {
    await bus();
    const bob = await login('bob');
    for (const field of ['from', 'as', 'identity', 'alias', 'sender', '__proto__']) {
      const r = await call('alice', 'POST', '/v1/agents/bob/messages', { raw: `{"text":"x","${field}":"carol"}` });
      expect({ field, s: r.status, c: r.body.code }).toEqual({ field, s: 400, c: 'INVALID_REQUEST' });
    }
    expect((await call('alice', 'POST', '/v1/agents/bob/messages?from=carol', { json: { text: 'x' } })).status).toBe(400);
    expect(count('messages')).toBe(0);
    await call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: 'x' }, headers: { 'Remote-User': 'carol', 'X-Agent-Id': 'carol', From: 'carol' } });
    expect(await bob.next('deliver')).toMatchObject({ from: 'alice', identity: 'alice' });
  });

  it('GUARD the ACL: the sockets\' words, and nothing stored', async () => {
    await bus();
    const alice = await login('alice');
    for (const to of ['dave', 'nobody', 'ghost:bob']) {
      alice.send({ type: 'send', msg_id: `x-${to}`, to, payload: 'x' });
      const { code, message } = await alice.next('error');
      const r = await call('alice', 'POST', `/v1/agents/${encodeURIComponent(to)}/messages`, { json: { text: 'x' } });
      expect(r).toEqual({ status: to === 'dave' ? 403 : 404, body: { error: message, code } });
      expect((await call('alice', 'POST', `/v1/agents/${encodeURIComponent(to)}/files?name=a`, { raw: 'x' })).body.code).toBe(code);
    }
    expect(count('messages') + count('files')).toBe(0);
    expect(readdirSync(filesDir)).toEqual([]);
  });

  it('GUARD the token: none, a wrong one and the admin\'s get the same 401, on every route', async () => {
    await bus();
    for (const route of agentDoorRoutes({ ttlMs: 1, maxFileBytes: 1 })) {
      const path = (route.match as unknown as { pattern: string }).pattern.replace(/\{.*?\}/, 'x');
      for (const who of [null, 'nobody', 'admin']) {
        const r = await call(who, route.method, path);
        expect({ path, who, s: r.status, c: r.body.code }).toEqual({ path, who, s: 401, c: 'UNAUTHORIZED' });
      }
    }
  });

  it('GUARD the latch: an agent that has used TLS is refused in plaintext', async () => {
    await bus();
    markTlsSeen(db, 'alice');
    expect((await call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: 'x' } })).status).toBe(401);
    expect(count('messages')).toBe(0);
  });

  it('GUARD the token comes before the body: a 401 while the body is still on its way', async () => {
    await bus();
    const { answer } = rawRequest('POST /v1/agents/bob/messages HTTP/1.1\nHost: x\nAuthorization: Bearer wrong\nContent-Length: 5000\n\n{"text":');
    await until(() => answer().includes('401'));
  });

  // R-768: let in on its headers, a request may take minutes to send its body.
  const unfinished = [
    ['POST /v1/agents/bob/messages', '{"text":"x"}'], ['POST /v1/topics/news/messages', '{"text":"x"}'],
    ['POST /v1/agents/bob/files?name=a', 'some bytes'], ['POST /v1/reminders', '{"text":"x","when":"1h"}'],
  ] as const;
  /** Open each request with `token`, hold back the end of its body, run `meanwhile`, send the rest; the statuses. */
  async function around(token: string, meanwhile: () => void): Promise<string[]> {
    const open = unfinished.map(([line, body]) => ({ body, ...rawRequest(`${line} HTTP/1.1\nHost: x\nAuthorization: Bearer ${token}\nContent-Length: ${body.length}\n\n${body.slice(0, 5)}`) }));
    await until(() => lines.filter(l => l.includes('"evt":"agent.http"')).length === open.length);
    meanwhile();
    for (const r of open) r.sock.write(r.body.slice(5));
    return Promise.all(open.map(r => until(() => /^HTTP\/1\.1 (\d+)/.exec(r.answer())?.[1])));
  }
  const nothingDone = () => expect(['messages', 'files', 'reminders'].map(count)).toEqual([0, 0, 0]);

  it('GUARD the token again after the body: a static token whose agent was removed and made anew', async () => {
    await bus();
    expect(await around('alice-tok', () => {
      deleteAgent(db, 'alice');
      registerAgent(db, { id: 'alice', token_hash: hashToken('new-tok'), hostname: 'h' });
      aclGrant(db, 'alice', 'bob', 'test');
    })).toEqual(['401', '401', '401', '401']);
    nothingDone();
    expect(readdirSync(filesDir)).toEqual([]);
  });

  it('GUARD the token again after the body: an access token whose agent was removed, or made anew without or with another id', async () => {
    const ca = makeCa(tmp('r768-'));
    const key = await makeKey('k1');
    const free = net.createServer().listen(0, '127.0.0.1');
    await new Promise(ok => free.once('listening', ok));
    const { port } = free.address() as net.AddressInfo;
    await new Promise(ok => free.close(ok));
    const issuer = startIssuer(port, ca, [key]);
    const verifier = createOidcVerifier({ issuer: issuer.url, audience: 'mesh', idClaim: 'preferred_username', caFile: ca.caFile, jwksFile: null, adminAudience: null }, { log: () => {} });
    try {
      await until(() => verifier.ready());
      const make = (sub: string | null) => {
        registerAgent(db, { id: 'alice', token_hash: hashToken('unused'), hostname: 'h' });
        if (sub !== null) setOidcSub(db, 'alice', issuer.url, sub);
        aclGrant(db, 'alice', 'bob', 'test');
      };
      const token = await accessToken(key, { iss: issuer.url, aud: 'mesh', sub: 'u-alice', preferred_username: 'alice', client_id: 'alice' });
      const cases: [string, () => void, string][] = [
        ['removed', () => {}, '401'], ['without an id', () => make(null), '401'], ['another id', () => make('u-other'), '401'], ['the same id', () => make('u-alice'), '200'],
      ];
      for (const [name, again, status] of cases) {
        await bus({ oidc: verifier, staticTokens: false });
        setOidcSub(db, 'alice', issuer.url, 'u-alice');
        expect({ name, got: await around(token, () => { deleteAgent(db, 'alice'); again(); }) }).toEqual({ name, got: [status, status, status, status] });
        if (status === '401') { nothingDone(); expect(getAgentById(db, 'alice') === null).toBe(name === 'removed'); }
        for (const s of raws.splice(0)) s.destroy();
        await handle!.shutdown();
        handle = undefined;
        if (name !== 'the same id') db.close();
      }
    } finally { verifier.stop(); issuer.stop(); }
  });

  it('GUARD the token again after the body: one that has run out meanwhile, with the 30 s it is allowed at the start', async () => {
    await bus();
    setOidcSub(db, 'alice', 'https://issuer', 'u-alice');
    const now = Math.floor(Date.now() / 1000);
    const still = (exp: number) => stillSameAgent(db, 'a.b.c', { ok: true, agentId: 'alice', via: 'oidc', exp, created: false, issuer: 'https://issuer', sub: 'u-alice' });
    expect([still(now + 60), still(now - 10), still(now - 40)]).toEqual([true, true, false]);
  });

  it('GUARD somebody else\'s reminder reads like one that isn\'t there, and stays', async () => {
    await bus();
    const { body } = await call('alice', 'POST', '/v1/reminders', { json: { text: 'x', when: '1h' } });
    const others = await call('bob', 'DELETE', `/v1/reminders/${body.reminder_id}`);
    expect(others).toEqual(await call('bob', 'DELETE', '/v1/reminders/nothing'));
    expect(others).toEqual({ status: 404, body: { error: 'reminder not found', code: 'REMINDER_NOT_FOUND' } });
    expect((await call('bob', 'GET', '/v1/reminders')).body).toEqual({ reminders: [] });
    expect(getReminder(db, body.reminder_id)!.status).toBe('pending');
  });

  it('GUARD the size: 1 MB of text and the file limit, announced or not', async () => {
    await bus();
    const at = 'x'.repeat(1_048_576);
    expect((await call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: at } })).status).toBe(200);
    expect(await call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: `${at}x` } })).toMatchObject({ status: 413, body: { code: 'MESSAGE_TOO_LARGE' } });
    expect((await call('alice', 'POST', '/v1/agents/bob/files?name=a', { raw: new Uint8Array(MAX_FILE) })).status).toBe(200);
    expect(await call('alice', 'POST', '/v1/agents/bob/files?name=a', { raw: new Uint8Array(MAX_FILE + 1) })).toMatchObject({ status: 413, body: { code: 'FILE_TOO_LARGE' } });
    // Refused while it is still being read: this body never ends.
    const { sock, answer } = rawRequest('POST /v1/agents/bob/files?name=a HTTP/1.1\nHost: x\nAuthorization: Bearer alice-tok\nTransfer-Encoding: chunked\n\n');
    const chunk = 'y'.repeat(60_000);
    for (let i = 0; i < 2; i++) sock.write(`${chunk.length.toString(16)}\r\n${chunk}\r\n`);
    await until(() => answer().includes('413'));
    expect(count('files')).toBe(1);
  });

  it('what is wrong with a request is said, as a 400', async () => {
    await bus();
    const send = '/v1/agents/bob/messages';
    const cases: [string, string, Parameters<typeof call>[3]][] = [
      ['POST', send, { raw: 'not json' }], ['POST', send, { raw: '[]' }], ['POST', send, { raw: new Uint8Array([0x22, 0xff, 0x22]) }],
      ['POST', send, { json: {} }], ['POST', send, { json: { text: '' } }], ['POST', send, { json: { text: 1 } }],
      ['POST', send, { json: { text: 'x', ttl_ms: 0 } }], ['POST', send, { json: { text: 'x', ttl_ms: -1 } }], ['POST', send, { json: { text: 'x', ttl_ms: 604_800_001 } }],
      ['POST', send, { json: { text: 'x', ttl_ms: '5' } }], ['POST', send, { json: { text: 'x' }, key: 'short' }],
      ['POST', '/v1/agents/a%2Fb/messages', { json: { text: 'x' } }], ['POST', '/v1/agents/%ff/messages', { json: { text: 'x' } }],
      ['PUT', '/v1/subscriptions/a%2Fb', {}], ['GET', '/v1/agents?x=1', {}],
      ['POST', '/v1/agents/bob/files', { raw: 'x' }], ['POST', '/v1/agents/bob/files?name=a&name=b', { raw: 'x' }], ['POST', '/v1/agents/bob/files?name=a&ttl_ms=0', { raw: 'x' }],
      ['POST', '/v1/reminders', { json: { text: 'x', when: '2020-01-01' } }], ['POST', '/v1/reminders', { json: { text: 'x', when: 'x', recurring: true } }], ['POST', '/v1/reminders', { json: { text: 'x', when: '1h', tz: 'Mars' } }],
    ];
    for (const [method, path, o] of cases) {
      const r = await call('alice', method, path, o);
      expect({ path, o, s: r.status, code: typeof r.body.code, error: typeof r.body.error }).toEqual({ path, o, s: 400, code: 'string', error: 'string' });
    }
    expect(count('messages') + count('files') + count('reminders') + count('subscriptions')).toBe(0);
  });
});

describe('R-766: a repeat with the same Idempotency-Key', () => {
  const reusedAnswer = { status: 409, body: { code: 'IDEMPOTENCY_KEY_REUSED' } };

  it('send: the first answer again and one delivery; something different is a 409', async () => {
    await bus();
    const bob = await login('bob');
    const go = (to: string, json: unknown, key = KEY) => call('alice', 'POST', `/v1/agents/${to}/messages`, { json, key });
    const [first, second] = await Promise.all([go('bob', { text: 'x' }), go('bob', { text: 'x' })]);
    expect([first.body.repeat, second.body.repeat].filter(Boolean)).toHaveLength(1);
    expect(first.body.msg_id).toBe(second.body.msg_id);
    for (const [to, json] of [['bob', { text: 'y' }], ['carol', { text: 'x' }], ['bob', { text: 'x', content_type: 'text/html' }]] as const) {
      expect(await go(to, json)).toMatchObject(reusedAnswer);
    }
    expect((await go('bob', { text: 'x' }, KEY2)).body.repeat).toBeUndefined();
    await until(() => bob.got.length >= 2);
    expect(bob.got).toHaveLength(2);
  });

  it('GUARD the sender is part of the key: two agents\' equal keys don\'t meet', async () => {
    await bus();
    const a = await call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: 'x' }, key: KEY });
    const b = await call('bob', 'POST', '/v1/agents/alice/messages', { json: { text: 'x' }, key: KEY });
    expect([a.status, b.status, a.body.msg_id !== b.body.msg_id]).toEqual([200, 200, true]);
  });

  it('post: nobody gets a second copy, a missing one is made up for, observers see it once', async () => {
    await bus();
    grantObserver(db, 'dave', 'test');
    const [bob, carol, dave] = [await login('bob'), await login('carol'), await login('dave')];
    await call('bob', 'PUT', '/v1/subscriptions/news');
    await call('carol', 'PUT', '/v1/subscriptions/news');
    const go = (topic: string, text: string) => call('alice', 'POST', `/v1/topics/${topic}/messages`, { json: { text }, key: KEY });
    const first = await go('news', 'x');
    const c = await carol.next('deliver');
    db.prepare('DELETE FROM messages WHERE id = ?').run(c.msg_id);   // as if the mesh had died halfway
    expect((await go('news', 'x')).body).toEqual({ ...first.body, repeat: true });
    expect((await carol.next('deliver')).msg_id).toBe(c.msg_id);
    await Bun.sleep(30);
    expect(bob.got.filter(f => f.type === 'deliver')).toHaveLength(1);
    expect(dave.got.filter(f => f.type === 'tap')).toHaveLength(1);
    expect(await go('news', 'y')).toMatchObject(reusedAnswer);
    expect(await go('other', 'x')).toMatchObject(reusedAnswer);
  });

  it('post: a receiver can\'t spoil a repeat with what it learned from its copy', async () => {
    await bus();
    const bob = await login('bob');
    await call('bob', 'PUT', '/v1/subscriptions/news');
    const go = () => call('alice', 'POST', '/v1/topics/news/messages', { json: { text: 'x' }, key: KEY });
    await go();
    const prefix = (await bob.next('deliver')).msg_id.split('/')[0];
    bob.send({ type: 'send', msg_id: `${prefix}/0`, to: 'alice', payload: 'spoiler' });
    await bob.next('ack');
    expect(await go()).toMatchObject({ status: 200, body: { repeat: true } });
  });

  it('post with ttl_ms 0 is stored nowhere and so not recognised', async () => {
    await bus();
    const bob = await login('bob');
    await call('bob', 'PUT', '/v1/subscriptions/news');
    for (let i = 0; i < 2; i++) expect((await call('alice', 'POST', '/v1/topics/news/messages', { json: { text: 'x', ttl_ms: 0 }, key: KEY })).body.repeat).toBeUndefined();
    await until(() => bob.got.filter(f => f.type === 'deliver').length === 2);
    expect(count('messages')).toBe(0);
  });

  it('post to a peer mesh: one row for the border', async () => {
    await bus();
    insertOutboundPeer(db, { alias: 'orch', url: 'wss://peer.invalid', token: 't', assigned_alias: 'us', kinds: JSON.stringify(['topic-publish', 'direct']), rate_per_min: 60, created_at: 1 });
    aclGrant(db, 'alice', 'orch:news', 'test');
    const go = (topic: string) => call('alice', 'POST', `/v1/topics/${encodeURIComponent(topic)}/messages`, { json: { text: 'x' }, key: KEY });
    expect(await go('orch:news')).toMatchObject({ status: 200 });
    expect((await go('orch:news')).body.repeat).toBe(true);
    expect(await go('news')).toMatchObject(reusedAnswer);
    expect(count('messages')).toBe(1);
  });

  it('remind: the first reminder and its time, also once the time has passed', async () => {
    await bus();
    const go = (json: unknown) => call('alice', 'POST', '/v1/reminders', { json, key: KEY });
    const first = await go({ text: 'x', when: '90s' });
    await Bun.sleep(5);
    expect((await go({ text: 'x', when: '90s' })).body).toEqual({ ...first.body, repeat: true });
    for (const json of [{ text: 'y', when: '90s' }, { text: 'x', when: '91s' }, { text: 'x', when: '0 9 * * *', recurring: true }, { text: 'x', when: '90s', tz: 'UTC' }]) expect(await go(json)).toMatchObject(reusedAnswer);
    expect(count('reminders')).toBe(1);
    const soon = new Date(Date.now() + 40).toISOString();
    const once = () => call('alice', 'POST', '/v1/reminders', { json: { text: 'x', when: soon }, key: KEY2 });
    expect((await once()).status).toBe(200);
    await Bun.sleep(60);
    expect(await once()).toMatchObject({ status: 200, body: { repeat: true } });
  });

  it('file-send: one file; other bytes or another name are a 409', async () => {
    await bus();
    const go = (name: string, raw: string) => call('alice', 'POST', `/v1/agents/bob/files?name=${name}`, { raw, key: KEY });
    const first = await go('a', 'one');
    expect((await go('a', 'one')).body).toEqual({ ...first.body, repeat: true });
    expect(await go('a', 'two')).toMatchObject(reusedAnswer);
    expect(await go('b', 'one')).toMatchObject(reusedAnswer);
    expect(readdirSync(filesDir)).toHaveLength(1);
  });

  it('file-send: what it answers and its group reach the receiver, and belong to the request (R-790)', async () => {
    await bus();
    const bob = await login('bob');
    const go = (extra: string) => call('alice', 'POST', `/v1/agents/bob/files?name=a${extra}`, { raw: 'x', key: KEY });
    const first = await go('&reply_to=m1&group=g1');
    expect(await bob.next('file_deliver')).toMatchObject({ reply_to_msg_id: 'm1', group_id: 'g1' });
    expect((await go('&reply_to=m1&group=g1')).body).toEqual({ ...first.body, repeat: true });
    for (const other of ['', '&reply_to=m1', '&group=g1', '&reply_to=m2&group=g1', '&reply_to=m1&group=g2']) {
      expect(await go(other)).toMatchObject(reusedAnswer);
    }
    expect(readdirSync(filesDir)).toHaveLength(1);
  });

  it('one key for two kinds of request is a 409, whichever came first', async () => {
    await bus();
    await call('bob', 'PUT', '/v1/subscriptions/news');
    const kinds: ((key: string) => Promise<Answer>)[] = [
      key => call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: 'x' }, key }),
      key => call('alice', 'POST', '/v1/topics/news/messages', { json: { text: 'x' }, key }),
      key => call('alice', 'POST', '/v1/reminders', { json: { text: 'x', when: '1h' }, key }),
      key => call('alice', 'POST', '/v1/agents/bob/files?name=a', { raw: 'x', key }),
    ];
    for (const a of kinds) for (const b of kinds.filter(k => k !== a)) {
      const key = crypto.randomUUID();
      expect((await a(key)).status).toBe(200);
      expect(await b(key)).toMatchObject(reusedAnswer);
    }
  });
});

describe('R-766: the document', () => {
  it('is served to an agent, and names exactly the routes there are', async () => {
    await bus();
    const res = await fetch(`${base}/v1/openapi.json`, { headers: { Authorization: 'Bearer alice-tok' } });
    expect(res.headers.get('cache-control')).toBe('private, max-age=300');
    const doc = await res.json() as Frame;
    expect(doc.openapi).toBe('3.1.0');
    expect(doc).toEqual(JSON.parse(JSON.stringify(openApiDocument({ ttlMs: 3_600_000, maxFileBytes: MAX_FILE }))));
    const inDoc = Object.entries(doc.paths as Frame).flatMap(([p, ms]) => Object.keys(ms).map(m => `${m.toUpperCase()} ${p}`)).sort();
    const served = agentDoorRoutes({ ttlMs: 1, maxFileBytes: 1 }).map(r => `${r.method} ${(r.match as unknown as { pattern: string }).pattern}`).filter(r => !r.endsWith('/openapi.json')).sort();
    expect(inDoc).toEqual(served);
    expect(OPERATIONS.map(o => o.id)).toEqual(['send', 'post', 'history', 'who', 'subscriptions', 'subscribe', 'unsubscribe', 'remind', 'reminders', 'reminder-cancel', 'file-send', 'file-get', 'listen', 'confirm', 'status', 'responded']);
  });

  it('a message is logged once as a request, never as an admin mutation, and never with its text or its key', async () => {
    await bus();
    await call('alice', 'POST', '/v1/agents/bob/messages', { json: { text: 'sentinel-text' }, key: KEY });
    const all = lines.join('\n');
    expect(lines.filter(l => l.includes('"route":"POST /v1/agents/{agent}/messages"'))).toHaveLength(1);
    for (const never of ['admin.mutation', 'sentinel-text', KEY, 'alice-tok']) expect(all).not.toContain(never);
  });
});
