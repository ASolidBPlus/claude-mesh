// R-723: logins from more than one issuer, an agent's id bound per issuer.
// The guards pinned here, each with a mutant in the PR:
//   - a token is checked only by its own issuer's verifier (keys, audience,
//     algorithms), and an issuer that isn't configured is refused;
//   - its `sub` is compared only with the id bound for that issuer, at login
//     and at re-auth, and a session can't be prolonged by another issuer;
//   - an extra issuer creates no agent unless its entry says so;
//   - the ids from before are given to the first primary once, never again;
//   - a rollback to the build before keeps the bindings right both ways;
//   - an admin binds for a named issuer, under the same narrow scope.
import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll } from 'bun:test';
import { Database } from 'bun:sqlite';
import { WebSocket } from 'ws';
import * as net from 'net';
import { writeFileSync } from 'fs';
import { join } from 'path';
import { aclGrant, allOidcSubs, bindOidcSubIfUnbound, deleteAgent, getAgentById, oidcColumnIssuer, oidcSubState, oidcSubsOf, openDb, registerAgent, setOidcSub, stampOidcIssuer } from '../db.ts';
import { hashToken } from '../auth.ts';
import { startWsServer, type WsServerHandle } from '../ws-server.ts';
import { startHttpAdmin, type HttpAdminHandle } from '../http-admin.ts';
import { createOidcVerifier, createOidcVerifiers, parseTokenAuthConfig, type ExtraIssuer, type OidcConfig, type OidcVerifier } from '../oidc.ts';
import { accessToken, makeCa, makeKey, startIssuer, type TestIssuer, type TestKey } from './helpers/test-issuer.ts';
import { tempDirs } from './helpers/temp-dirs.ts';

const { tmp, cleanup } = tempDirs();
afterAll(cleanup);
let portCounter = 25400;
const nextPort = () => portCounter++;
const delay = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const until = async (ok: () => boolean, ms = 3000) => { for (let i = 0; i < ms / 20 && !ok(); i++) await delay(20); };

const dir = tmp('r723-');
let ca: ReturnType<typeof makeCa>;
let keyA: TestKey;
let keyB: TestKey;
/** B's second key, of a kind B's entry may or may not name. */
let edB: TestKey;
beforeAll(async () => {
  ca = makeCa(dir, 'ca');
  // The same kid at both: a kid says nothing about whose key it is.
  keyA = await makeKey('k1');
  keyB = await makeKey('k1');
  edB = await makeKey('ed', 'EdDSA');
});

let a: TestIssuer;
let b: TestIssuer;
const verifiers: OidcVerifier[] = [];
beforeEach(() => { a = startIssuer(nextPort(), ca, [keyA]); b = startIssuer(nextPort(), ca, [keyB, edB]); });
afterEach(() => { a.stop(); b.stop(); for (const v of verifiers.splice(0)) v.stop(); });

const primary = (over: Partial<OidcConfig> = {}): OidcConfig => ({ issuer: a.url, audience: 'mesh', idClaim: 'preferred_username', caFile: ca.caFile, jwksFile: null, adminAudience: 'mesh-admin', ...over });
const extra = (over: Partial<ExtraIssuer> = {}): ExtraIssuer => ({ issuer: b.url, audience: 'mesh-b', idClaim: 'preferred_username', caFile: ca.caFile, jwksFile: null, adminAudience: 'mesh-b-admin', algorithms: ['ES256', 'EdDSA'], autoCreate: false, ...over });
async function both(p = primary(), e = extra()): Promise<OidcVerifier> {
  const v = createOidcVerifiers(p, [e], { log: () => {} });
  verifiers.push(v);
  await until(() => v.ready());
  return v;
}
type Claims = Record<string, unknown>;
/** An agent's own token from each issuer. Each knows fred by another id. */
const fromA = (claims: Claims = {}, opts: Parameters<typeof accessToken>[2] = {}, who = 'fred', key = keyA) => accessToken(key, { iss: a.url, aud: 'mesh', preferred_username: who, client_id: who, sub: `a-${who}`, ...claims }, opts);
const fromB = (claims: Claims = {}, opts: Parameters<typeof accessToken>[2] = {}, who = 'fred', key = keyB) => accessToken(key, { iss: b.url, aud: 'mesh-b', preferred_username: who, client_id: who, sub: `b-${who}`, ...claims }, opts);

describe('R-723 configuration', () => {
  const base = () => ({ MESH_OIDC_ISSUER: 'https://a.example', MESH_OIDC_AUDIENCE: 'mesh', MESH_OIDC_CA_FILE: ca.caFile, MESH_STATIC_TOKENS: 'on', MESH_ADMIN_STATIC_TOKEN: 'on', MESH_METRICS_STATIC_TOKEN: 'on' });
  const parse = (issuers: unknown, over: Record<string, string> = {}) => parseTokenAuthConfig({ ...base(), MESH_OIDC_EXTRA_ISSUERS: typeof issuers === 'string' ? issuers : JSON.stringify(issuers), ...over });
  const ok = () => ({ issuer: 'https://b.example', audience: 'mesh', ca_file: ca.caFile });

  it('what an entry leaves out is the narrow choice; inline or from a file', () => {
    const narrow = { issuer: 'https://b.example', audience: 'mesh', idClaim: 'preferred_username', caFile: ca.caFile, jwksFile: null, keysUrl: null, adminAudience: null, algorithms: ['RS256', 'ES256'], autoCreate: false };
    const file = join(dir, 'issuers.json');
    writeFileSync(file, JSON.stringify([ok()]));
    for (const raw of [[ok()], file]) {
      const r = parse(raw);
      expect(r).toMatchObject({ ok: true });
      expect(r.ok && r.config.extraIssuers).toEqual([narrow as never]);
    }
    const all = parse([{ issuer: 'https://b.example', audience: 'mesh', admin_audience: 'mesh-admin', keys_url: 'https://b.internal:1', id_claim: 'sub', public_ca: true, algorithms: ['EdDSA'], auto_create: true }]);
    expect(all.ok && all.config.extraIssuers).toEqual([{ issuer: 'https://b.example', audience: 'mesh', idClaim: 'sub', caFile: null, jwksFile: null, keysUrl: 'https://b.internal:1', adminAudience: 'mesh-admin', algorithms: ['EdDSA'], autoCreate: true }]);
  });

  it('unset, empty or an empty list is no extra issuer, and the config is as it was', () => {
    const before = parseTokenAuthConfig(base());
    for (const raw of ['', '[]']) expect(parse(raw)).toEqual(before);
    expect(before.ok && 'extraIssuers' in before.config).toBe(false);
  });

  it('GUARD: anything not understood, or not said, refuses to start, naming the entry', () => {
    const without = (k: string) => Object.fromEntries(Object.entries(ok()).filter(([x]) => x !== k));
    const cases: [unknown, RegExp][] = [
      ['/no/such.json', /can't be read/], ['[nope', /not valid JSON/], [[7], /issuer 1: must be an object/],
      [[{ ...ok(), jwks_file: 'x' }], /unknown field "jwks_file"/],
      [[without('issuer')], /"issuer"/], [[{ ...ok(), issuer: 'http://b.example' }], /"issuer"/], [[{ ...ok(), issuer: 'b' }], /"issuer"/],
      [[without('audience')], /"audience"/], [[{ ...ok(), audience: '' }], /"audience"/],
      [[{ ...ok(), admin_audience: '' }], /"admin_audience"/], [[{ ...ok(), admin_audience: 'mesh' }], /must differ/],
      [[{ ...ok(), keys_url: 'http://b.internal' }], /"keys_url"/], [[{ ...ok(), id_claim: 'email' }], /"id_claim"/],
      [[without('ca_file')], /exactly one/], [[{ ...ok(), public_ca: true }], /exactly one/],
      [[{ ...without('ca_file'), public_ca: false }], /"public_ca" can only be true/], [[{ ...ok(), ca_file: '/no/such.pem' }], /"ca_file" can't be read/],
      [[{ ...ok(), algorithms: [] }], /"algorithms"/], [[{ ...ok(), algorithms: ['HS256'] }], /"algorithms"/], [[{ ...ok(), algorithms: ['none'] }], /"algorithms"/], [[{ ...ok(), algorithms: 'EdDSA' }], /"algorithms"/],
      [[{ ...ok(), auto_create: 'yes' }], /"auto_create"/],
      [[ok(), { ...ok(), audience: 'other' }], /issuer 2: .* listed twice/], [[{ ...ok(), issuer: 'https://a.example' }], /already MESH_OIDC_ISSUER/],
    ];
    for (const [raw, why] of cases) {
      const r = parse(raw);
      expect({ raw, ok: r.ok }).toEqual({ raw, ok: false });
      expect(r.ok ? '' : r.error).toMatch(why);
    }
  });

  describe('W-2847: the list alone', () => {
    const on = { MESH_STATIC_TOKENS: 'on', MESH_ADMIN_STATIC_TOKEN: 'on', MESH_METRICS_STATIC_TOKEN: 'on' };
    const alone = (issuers: unknown[], over: Record<string, string> = on) => parseTokenAuthConfig({ MESH_OIDC_EXTRA_ISSUERS: JSON.stringify(issuers), ...over });
    const why = (r: ReturnType<typeof parseTokenAuthConfig>) => (r.ok ? 'starts' : r.error);
    const entry = { issuer: 'https://b.example', audience: 'mesh', idClaim: 'preferred_username', caFile: null, jwksFile: null, keysUrl: null, adminAudience: 'mesh-admin', algorithms: ['EdDSA'], autoCreate: false };
    const raw = { issuer: 'https://b.example', audience: 'mesh', admin_audience: 'mesh-admin', public_ca: true, algorithms: ['EdDSA'] };

    it('its first entry is the primary by its own rules, and the rest are beside it', () => {
      expect(alone([raw])).toEqual({ ok: true, config: { oidc: entry, staticTokens: true, adminStaticToken: true, metricsStaticToken: true } } as never);
      const two = alone([raw, { ...ok(), issuer: 'https://c.example' }]);
      expect(two.ok && [two.config.oidc?.issuer, two.config.extraIssuers?.map((e) => e.issuer)]).toEqual(['https://b.example', ['https://c.example']]);
    });

    it('GUARD: every static-token switch must be said', () => {
      expect(why(alone([raw], {}))).toBe('MESH_OIDC_EXTRA_ISSUERS is set, so MESH_STATIC_TOKENS, MESH_ADMIN_STATIC_TOKEN, MESH_METRICS_STATIC_TOKEN must each be set to "on" or "off"');
      for (const name of Object.keys(on)) {
        const over: Record<string, string> = { ...on };
        delete over[name];
        expect(why(alone([raw], over))).toContain(`so ${name} must`);
      }
    });

    it('GUARD: a setting left over from MESH_OIDC_ISSUER refuses to start', () => {
      for (const [name, value] of [['MESH_OIDC_AUDIENCE', 'mesh'], ['MESH_OIDC_CA_FILE', ca.caFile], ['MESH_OIDC_JWKS_FILE', '/no/such'], ['MESH_OIDC_ID_CLAIM', 'sub'], ['MESH_OIDC_ADMIN_AUDIENCE', 'mesh-admin'], ['MESH_OIDC_KEYS_URL', 'https://b.internal']] as const) {
        expect(why(alone([raw], { ...on, [name]: value }))).toStartWith(`${name} set without MESH_OIDC_ISSUER`);
      }
    });

    it('a switch may be off where an entry replaces it, and the refusal names what is missing', () => {
      const off = { MESH_STATIC_TOKENS: 'off', MESH_ADMIN_STATIC_TOKEN: 'off', MESH_METRICS_STATIC_TOKEN: 'off' };
      expect(alone([raw], off).ok).toBe(true);
      const { admin_audience: _, ...noAdmin } = raw;
      for (const name of ['MESH_ADMIN_STATIC_TOKEN', 'MESH_METRICS_STATIC_TOKEN']) {
        expect(why(alone([noAdmin], { ...on, [name]: 'off' }))).toStartWith(`${name}=off with no "admin_audience" in MESH_OIDC_EXTRA_ISSUERS`);
      }
    });

    it('an empty list alone is still no issuer', () => {
      expect(alone([], {})).toEqual(parseTokenAuthConfig({}));
      expect(why(alone([], { MESH_STATIC_TOKENS: 'off' }))).toContain('no agent could log in');
    });
  });

  it('the admin token may be switched off if any issuer has an admin audience', () => {
    expect(parse([ok()], { MESH_ADMIN_STATIC_TOKEN: 'off' }).ok).toBe(false);
    expect(parse([{ ...ok(), admin_audience: 'mesh-admin' }], { MESH_ADMIN_STATIC_TOKEN: 'off', MESH_METRICS_STATIC_TOKEN: 'off' }).ok).toBe(true);
  });
});

describe('R-723 which issuer checks a token', () => {
  it('each issuer\'s token is taken by its own rules, and says whose it is', async () => {
    const v = await both();
    expect(await v.verify(await fromA())).toMatchObject({ ok: true, identity: 'fred', sub: 'a-fred', issuer: a.url, autoCreate: true });
    expect(await v.verify(await fromB())).toMatchObject({ ok: true, identity: 'fred', sub: 'b-fred', issuer: b.url, autoCreate: false });
    expect(await v.verify(await fromB({}, {}, 'fred', edB))).toMatchObject({ ok: true, issuer: b.url });
    expect(await v.verifyAdmin(await fromA({ aud: 'mesh-admin' }))).toMatchObject({ ok: true, sub: 'a-fred', issuer: a.url });
    expect(await v.verifyAdmin(await fromB({ aud: 'mesh-b-admin' }))).toMatchObject({ ok: true, sub: 'b-fred', issuer: b.url });
  });

  it('GUARDS: another issuer\'s key, audience or algorithm is never enough', async () => {
    const v = await both();
    const cases: [string, string, string | null][] = [
      // Both issuers have a key named k1, so only whose keys are asked decides.
      [await fromA({}, {}, 'fred', keyB), 'BAD_SIGNATURE', a.url], [await fromB({}, {}, 'fred', keyA), 'BAD_SIGNATURE', b.url],
      [await fromA({ aud: 'mesh-b' }), 'WRONG_AUDIENCE', a.url], [await fromB({ aud: 'mesh' }), 'WRONG_AUDIENCE', b.url],
      [await fromA({ iss: 'https://evil.example' }), 'UNKNOWN_ISSUER', null], [await fromA({ iss: undefined }), 'UNKNOWN_ISSUER', null],
      [await fromA({ iss: `${a.url}/` }), 'UNKNOWN_ISSUER', null], [await fromA({ iss: [a.url] }), 'UNKNOWN_ISSUER', null],
      // The primary takes what it always took.
      [await fromA({}, {}, 'fred', edB), 'BAD_ALG', a.url],
    ];
    for (const [token, reason, issuer] of cases) expect({ reason, got: await v.verify(token) }).toMatchObject({ reason, got: { ok: false, reason, issuer } });
    expect(await v.verifyAdmin(await fromB({ aud: 'mesh-admin' }))).toMatchObject({ ok: false, reason: 'WRONG_AUDIENCE' });
    expect(await v.verifyAdmin(await fromB({ aud: 'mesh-b' }))).toMatchObject({ ok: false, reason: 'WRONG_AUDIENCE' });
    expect(await v.verifyAdmin(await fromB({ iss: 'https://evil.example', aud: 'mesh-admin' }))).toMatchObject({ ok: false, reason: 'UNKNOWN_ISSUER', claimed: 'b-fred' });
  });

  it('GUARD: EdDSA only where the entry names it', async () => {
    const v = await both(primary(), extra({ algorithms: ['RS256', 'ES256'] }));
    expect(await v.verify(await fromB({}, {}, 'fred', edB))).toMatchObject({ ok: false, reason: 'BAD_ALG' });
    expect(await v.verify(await fromB())).toMatchObject({ ok: true });
  });

  it('GUARD: an issuer with no admin audience can\'t reach the admin API', async () => {
    const v = await both(primary(), extra({ adminAudience: null }));
    for (const aud of ['mesh-admin', 'mesh-b-admin', 'mesh-b']) expect(await v.verifyAdmin(await fromB({ aud }))).toMatchObject({ ok: false, reason: 'ADMIN_OFF' });
    expect((await both(primary({ adminAudience: null }), extra())).takesAdmin).toBe(true);
    expect((await both(primary({ adminAudience: null }), extra({ adminAudience: null }))).takesAdmin).toBe(false);
  });

  it('one issuer down: the other\'s logins go on, and its own come back with it', async () => {
    const port = b.port;
    b.stop();
    const v = createOidcVerifiers(primary(), [extra()], { log: () => {} });
    verifiers.push(v);
    let up = false;
    for (let i = 0; i < 100 && !up; i++) { up = (await v.verify(await fromA())).ok; await delay(20); }
    expect(up).toBe(true);
    expect(await v.verify(await fromB())).toMatchObject({ ok: false, reason: 'OIDC_NOT_READY', issuer: b.url });
    b = startIssuer(port, ca, [keyB, edB]);
    await until(() => v.ready(), 8000);
    expect(await v.verify(await fromB())).toMatchObject({ ok: true });
  }, 15_000);

  it('GUARD: public_ca takes publicly trusted certificates only, and ca_file only its own CA', async () => {
    const seen: unknown[] = [];
    const fetchImpl = (async (url: string, init: RequestInit) => { seen.push((init as { tls?: unknown }).tls); return fetch(url, init); }) as unknown as typeof fetch;
    const errors: string[] = [];
    const pub = createOidcVerifier(extra({ caFile: null }), { fetchImpl, log: (f) => { if (typeof f.error === 'string') errors.push(f.error); } });
    verifiers.push(pub);
    await until(() => errors.length > 0);
    // The test issuer's certificate is from no public CA.
    expect(pub.ready()).toBe(false);
    expect(seen).toEqual([undefined]);
    const pinned = createOidcVerifier(extra(), { fetchImpl, log: () => {} });
    verifiers.push(pinned);
    await until(() => pinned.ready());
    expect(pinned.ready()).toBe(true);
    expect(seen.at(-1)).toEqual({ ca: ca.caPem });
  });
});

type Frame = Record<string, unknown> & { type: string };

describe('R-723 on the wire', () => {
  let db: Database;
  let ws: WsServerHandle | undefined;
  let admin: HttpAdminHandle | undefined;
  let wsPort: number;
  let adminBase: string;
  let lines: string[];
  const realLog = console.log;
  const opened: WebSocket[] = [];

  beforeEach(() => {
    db = openDb(':memory:');
    stampOidcIssuer(db, a.url); // as server.ts does at boot
    lines = [];
    console.log = (...x: unknown[]) => { lines.push(x.map(String).join(' ')); };
    for (const id of ['fred', 'bob']) registerAgent(db, { id, token_hash: hashToken(`${id}-tok`), hostname: 'h' });
    aclGrant(db, 'fred', 'bob', 'admin');
    aclGrant(db, 'bob', 'fred', 'admin');
  });
  afterEach(async () => {
    console.log = realLog;
    for (const s of opened.splice(0)) { try { s.close(); } catch { /* ignore */ } }
    await ws?.shutdown().catch(() => {});
    await admin?.shutdown().catch(() => {});
    ws = undefined; admin = undefined;
    db.close();
  });
  async function up(v?: OidcVerifier): Promise<void> {
    const tokenAuth = { oidc: v ?? await both(), staticTokens: true };
    wsPort = nextPort();
    ws = await startWsServer(wsPort, db, 10_485_760, tmp('r723-ws-'), 0, new Map(), null, { tokenAuth });
    admin = await startHttpAdmin(0, db, 'adm', 10_485_760, tmp('r723-adm-'), ws.agentIndex, ws.observerIndex, new Map(), {}, { tokenAuth });
    adminBase = `http://127.0.0.1:${(admin.server.address() as net.AddressInfo).port}`;
  }
  async function login(id: string, token: string): Promise<{ sock: WebSocket; reply: Frame; frames: Frame[] }> {
    const sock = new WebSocket(`ws://127.0.0.1:${wsPort}`);
    opened.push(sock);
    const frames: Frame[] = [];
    sock.on('message', (d) => frames.push(JSON.parse(d.toString()) as Frame));
    await new Promise<void>((resolve, reject) => { sock.once('open', () => resolve()); sock.once('error', reject); });
    sock.send(JSON.stringify({ type: 'auth', agent_id: id, token }));
    await until(() => frames.length > 0);
    return { sock, reply: frames[0]!, frames };
  }
  const call = async (method: string, path: string, bearer: string, body?: unknown): Promise<{ status: number; json: any }> => {
    const r = await fetch(`${adminBase}${path}`, { method, headers: { Authorization: `Bearer ${bearer}`, 'Content-Type': 'application/json' }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: r.status, json: await r.json() };
  };
  const logged = (evt: string) => lines.filter((l) => l.startsWith('{')).map((l) => JSON.parse(l) as Record<string, unknown>).filter((l) => l.evt === evt);
  const FAILED = { type: 'error', code: 'AUTH_FAILED' };

  it('an agent of each issuer, at the same time, message each other', async () => {
    setOidcSub(db, 'fred', a.url, 'a-fred');
    setOidcSub(db, 'bob', b.url, 'b-bob');
    await up();
    const fred = await login('fred', await fromA());
    const bob = await login('bob', await fromB({}, {}, 'bob', edB));
    expect([fred.reply.type, bob.reply.type]).toEqual(['auth_ok', 'auth_ok']);
    fred.sock.send(JSON.stringify({ type: 'send', msg_id: 'm1', to: 'bob', payload: 'from fred' }));
    bob.sock.send(JSON.stringify({ type: 'send', msg_id: 'm2', to: 'fred', payload: 'from bob' }));
    await until(() => [fred, bob].every((s) => s.frames.some((f) => f.type === 'deliver')));
    expect([fred, bob].map((s) => s.frames.find((f) => f.type === 'deliver')?.payload)).toEqual(['from bob', 'from fred']);
    expect(logged('agent.auth').map((l) => [l.agent_id, l.issuer])).toEqual([['fred', a.url], ['bob', b.url]]);
  });

  it('GUARD: an id counts only at its own issuer, on every door', async () => {
    setOidcSub(db, 'fred', a.url, 'a-fred');
    setOidcSub(db, 'fred', b.url, 'b-fred');
    await up();
    // Each issuer says the other's id for the same name.
    expect((await login('fred', await fromA({ sub: 'b-fred' }))).reply).toMatchObject(FAILED);
    expect((await login('fred', await fromB({ sub: 'a-fred' }))).reply).toMatchObject(FAILED);
    expect(logged('agent.auth').map((l) => [l.refused, l.issuer])).toEqual([['oidc_sub_mismatch', a.url], ['oidc_sub_mismatch', b.url]]);
    expect((await call('GET', '/messages', await fromB({ sub: 'a-fred' }))).status).toBe(401);
    expect((await call('GET', '/messages', await fromB())).status).toBe(200);
    expect((await login('fred', await fromA())).reply.type).toBe('auth_ok');
    expect((await login('fred', await fromB())).reply.type).toBe('auth_ok');
  });

  it('GUARD: a name bound at one issuer only is unbound at the other, and no login binds it', async () => {
    setOidcSub(db, 'fred', a.url, 'a-fred');
    setOidcSub(db, 'bob', b.url, 'b-bob');
    await up();
    for (const sub of ['b-fred', 'a-fred']) expect((await login('fred', await fromB({ sub }))).reply).toMatchObject(FAILED);
    expect((await login('bob', await fromA({}, {}, 'bob'))).reply).toMatchObject(FAILED);
    expect(logged('agent.auth').map((l) => l.refused)).toEqual(['oidc_oidc_unbound', 'oidc_oidc_unbound', 'oidc_oidc_unbound']);
    expect(oidcSubsOf(db, 'fred')).toEqual({ [a.url]: 'a-fred' });
    expect(oidcSubsOf(db, 'bob')).toEqual({ [b.url]: 'b-bob' });
  });

  it('GUARD: a new name comes in through the primary, and through an extra issuer only with auto_create', async () => {
    await up();
    expect((await login('zed', await fromB({}, {}, 'zed'))).reply).toMatchObject(FAILED);
    expect(getAgentById(db, 'zed')).toBeNull();
    expect((await login('zed', await fromA({}, {}, 'zed'))).reply.type).toBe('auth_ok');
    expect(oidcSubsOf(db, 'zed')).toEqual({ [a.url]: 'a-zed' });
    await ws!.shutdown(); await admin!.shutdown();
    await up(await both(primary(), extra({ autoCreate: true })));
    expect((await login('ann', await fromB({}, {}, 'ann'))).reply.type).toBe('auth_ok');
    // Bound where it came from, and nowhere else.
    expect(oidcSubsOf(db, 'ann')).toEqual({ [b.url]: 'b-ann' });
    expect(getAgentById(db, 'ann')!.oidc_sub).toBeNull();
    expect((await login('ann', await fromA({}, {}, 'ann'))).reply).toMatchObject(FAILED);
    // auto_create is for names the mesh doesn't have. One it has stays unbound.
    expect((await login('zed', await fromB({}, {}, 'zed'))).reply).toMatchObject(FAILED);
  });

  // W-2847: the first issuer goes from the settings, on a database that has ids of both.
  it('GUARD: with the second issuer alone, only its logins count; the first one\'s ids stay, for the way back', async () => {
    const on = { MESH_STATIC_TOKENS: 'on', MESH_ADMIN_STATIC_TOKEN: 'on', MESH_METRICS_STATIC_TOKEN: 'on' };
    const listed = { MESH_OIDC_EXTRA_ISSUERS: JSON.stringify([{ issuer: b.url, audience: 'mesh-b', ca_file: ca.caFile, algorithms: ['EdDSA'] }]) };
    const old = { ...on, ...listed, MESH_OIDC_ISSUER: a.url, MESH_OIDC_AUDIENCE: 'mesh', MESH_OIDC_CA_FILE: ca.caFile };
    const start = async (env: Record<string, string>) => {
      await ws?.shutdown(); await admin?.shutdown();
      const r = parseTokenAuthConfig(env);
      if (!r.ok) throw new Error(r.error);
      const v = createOidcVerifiers(r.config.oidc!, r.config.extraIssuers ?? [], { log: () => {} });
      verifiers.push(v);
      await until(() => v.ready());
      stampOidcIssuer(db, r.config.oidc!.issuer);
      await up(v);
    };
    const byB = (who = 'fred') => fromB({}, {}, who, edB);
    await start(old);
    for (const [oidc_issuer, oidc_sub] of [[a.url, 'a-fred'], [b.url, 'b-fred']]) expect((await call('PATCH', '/agents/fred', 'adm', { oidc_sub, oidc_issuer })).status).toBe(200);

    await start({ ...on, ...listed });
    expect((await login('fred', await byB())).reply.type).toBe('auth_ok');
    lines = [];
    expect((await login('fred', await fromA())).reply).toMatchObject(FAILED);
    expect((await login('zed', await byB('zed'))).reply).toMatchObject(FAILED);
    // One issuer alone checks every token itself, so A's falls at the first rule it breaks.
    expect(logged('agent.auth').map((l) => l.refused)).toEqual(['oidc_bad_alg', 'oidc_oidc_unbound']);
    expect(getAgentById(db, 'zed')).toBeNull();
    // A tie that names no issuer is the first one's of the list.
    expect((await call('PATCH', '/agents/bob', 'adm', { oidc_sub: 'b-bob' })).json).toMatchObject({ oidc_sub: 'b-bob', oidc_subs: { [b.url]: 'b-bob' } });
    expect(oidcSubsOf(db, 'fred')).toEqual({ [a.url]: 'a-fred', [b.url]: 'b-fred' });

    await start(old);
    expect((await login('fred', await fromA())).reply.type).toBe('auth_ok');
    expect((await login('fred', await byB())).reply.type).toBe('auth_ok');
    expect((await login('bob', await byB('bob'))).reply.type).toBe('auth_ok');
  });

  it('GUARD: re-auth takes only the issuer the session began with, and only its own id', async () => {
    setOidcSub(db, 'fred', a.url, 'a-fred');
    setOidcSub(db, 'fred', b.url, 'b-fred');
    await up();
    const s = await login('fred', await fromA({}, { expIn: 60 }));
    const exp = s.reply.token_exp as number;
    const reauth = async (ref: string, token: string) => {
      s.sock.send(JSON.stringify({ type: 'auth', msg_id: ref, agent_id: 'fred', token }));
      await until(() => s.frames.some((f) => f.ref === ref));
      return s.frames.find((f) => f.ref === ref)!;
    };
    expect(await reauth('other', await fromB({}, { expIn: 600 }))).toMatchObject({ code: 'REAUTH_REFUSED', message: expect.stringContaining('issuer_changed') });
    expect(await reauth('their-id', await fromA({ sub: 'b-fred' }, { expIn: 600 }))).toMatchObject({ code: 'REAUTH_REFUSED', message: expect.stringContaining('sub_mismatch') });
    // The session goes on as it was, and its own issuer still prolongs it.
    expect(s.sock.readyState).toBe(WebSocket.OPEN);
    const good = await reauth('own', await fromA({}, { expIn: 600 }));
    expect(good).toMatchObject({ type: 'ack', ok: true });
    expect(good.token_exp as number).toBeGreaterThan(exp);
    // The other way round, for a session of the extra issuer.
    const t = await login('fred', await fromB({}, { expIn: 60 }));
    t.sock.send(JSON.stringify({ type: 'auth', msg_id: 'back', agent_id: 'fred', token: await fromA({}, { expIn: 600 }) }));
    await until(() => t.frames.some((f) => f.ref === 'back'));
    expect(t.frames.find((f) => f.ref === 'back')).toMatchObject({ code: 'REAUTH_REFUSED', message: expect.stringContaining('issuer_changed') });
  });

  describe('the admin API', () => {
    const bindTok = () => fromA({ aud: 'mesh-admin', sub: 'svc-a', scope: 'mesh:agents:bind' });

    it('binds for the named issuer; without a name, for the primary, as before', async () => {
      await up();
      expect((await call('PATCH', '/agents/fred', await bindTok(), { oidc_sub: 'a-fred', if_unbound: true })).json).toMatchObject({ oidc_sub: 'a-fred', oidc_subs: { [a.url]: 'a-fred' } });
      const second = await call('PATCH', '/agents/fred', await bindTok(), { oidc_sub: 'b-fred', if_unbound: true, oidc_issuer: b.url });
      expect(second).toMatchObject({ status: 200, json: { oidc_sub: 'a-fred', oidc_subs: { [a.url]: 'a-fred', [b.url]: 'b-fred' } } });
      expect((await call('PATCH', '/agents/bob', 'adm', { oidc_sub: 'a-bob', oidc_issuer: a.url })).json.oidc_sub).toBe('a-bob');
      expect(getAgentById(db, 'bob')!.oidc_sub).toBe('a-bob');
      const list = (await call('GET', '/agents', 'adm')).json as Record<string, unknown>[];
      expect(list.map((x) => [x.id, x.oidc_sub, x.oidc_subs]).sort()).toEqual([['bob', 'a-bob', { [a.url]: 'a-bob' }], ['fred', 'a-fred', { [a.url]: 'a-fred', [b.url]: 'b-fred' }]]);
      // Unbinding is for one issuer, too.
      expect((await call('PATCH', '/agents/fred', 'adm', { oidc_sub: null, oidc_issuer: b.url })).json.oidc_subs).toEqual({ [a.url]: 'a-fred' });
      expect(logged('agent.oidc_sub_set').map((l) => [l.oidc_sub, l.oidc_issuer, l.by_sub, l.by_issuer])).toEqual([
        ['a-fred', a.url, 'svc-a', a.url], ['b-fred', b.url, 'svc-a', a.url], ['a-bob', a.url, null, null], [null, b.url, null, null]]);
    });

    it('GUARD: if_unbound never overwrites, at either issuer', async () => {
      setOidcSub(db, 'fred', a.url, 'a-fred');
      setOidcSub(db, 'fred', b.url, 'b-fred');
      await up();
      for (const issuer of [a.url, b.url]) {
        expect(await call('PATCH', '/agents/fred', await bindTok(), { oidc_sub: 'intruder', if_unbound: true, oidc_issuer: issuer })).toMatchObject({ status: 409, json: { code: 'OIDC_SUB_BOUND' } });
      }
      expect((await call('PATCH', '/agents/fred', await bindTok(), { oidc_sub: 'b-fred', if_unbound: true, oidc_issuer: b.url })).status).toBe(200);
      expect(oidcSubsOf(db, 'fred')).toEqual({ [a.url]: 'a-fred', [b.url]: 'b-fred' });
    });

    it('GUARD: an issuer the mesh doesn\'t take is a 400, and changes nothing', async () => {
      await up();
      for (const body of [{ oidc_sub: 'x', oidc_issuer: 'https://evil.example' }, { oidc_sub: 'x', oidc_issuer: '' }, { oidc_sub: 'x', oidc_issuer: null }, { oidc_sub: 'x', oidc_issuer: 7 }, { oidc_issuer: b.url }, { oidc_issuer: b.url, namespace: 'n' }]) {
        expect({ body, r: await call('PATCH', '/agents/fred', 'adm', body) }).toMatchObject({ body, r: { status: 400, json: { code: 'OIDC_ISSUER_UNKNOWN' } } });
      }
      expect((await call('PATCH', '/agents/fred', await bindTok(), { oidc_sub: 'x', if_unbound: true, oidc_issuer: 'https://evil.example' })).status).toBe(400);
      expect(allOidcSubs(db).size).toBe(0);
      expect(getAgentById(db, 'fred')!.namespace ?? null).toBeNull();
    });

    it('GUARD: mesh:agents:bind with an oidc_issuer is still that one bind and nothing else', async () => {
      await up();
      for (const body of [{ oidc_sub: 'x', oidc_issuer: b.url }, { oidc_sub: 'x', oidc_issuer: b.url, if_unbound: false }, { oidc_sub: null, oidc_issuer: b.url, if_unbound: true }, { oidc_sub: 'x', oidc_issuer: 7, if_unbound: true }, { oidc_sub: 'x', oidc_issuer: b.url, if_unbound: true, namespace: 'n' }, { oidc_issuer: b.url, if_unbound: true }]) {
        expect({ body, r: await call('PATCH', '/agents/fred', await bindTok(), body) }).toMatchObject({ body, r: { status: 403, json: { code: 'SCOPE_MISSING' } } });
      }
      expect(allOidcSubs(db).size).toBe(0);
    });

    it('the issuer stands beside every logged sub', async () => {
      await up();
      const same = { sub: 'svc', scope: 'mesh:agents:write mesh:metrics' };
      for (const t of [await fromA({ aud: 'mesh-admin', ...same }), await fromB({ aud: 'mesh-b-admin', ...same })]) {
        expect((await call('PATCH', '/agents/fred', t, { namespace: 'n' })).status).toBe(200);
      }
      for (const evt of ['admin.auth', 'agent.http', 'admin.mutation']) expect({ evt, who: logged(evt).map((l) => [l.sub, l.issuer]) }).toEqual({ evt, who: [['svc', a.url], ['svc', b.url]] });
      expect((await call('GET', '/agents', await fromB({ aud: 'mesh-b-admin', ...same }))).status).toBe(401);
      expect(logged('admin.auth').at(-1)).toMatchObject({ outcome: 'failure', reason: 'scope_missing', sub: 'svc', issuer: b.url });
    });
  });
});

describe('R-723 the ids in the database', () => {
  const A = 'https://a.example';
  const B = 'https://b.example';
  /** What `ba4628f`, the build before, does to the ids. A deliberate copy: it is what a rollback runs. */
  const old = {
    set: (db: Database, id: string, sub: string | null) => db.prepare('UPDATE agents SET oidc_sub = ? WHERE id = ?').run(sub, id),
    bind: (db: Database, id: string, sub: string) => db.prepare('UPDATE agents SET oidc_sub = ? WHERE id = ? AND (oidc_sub IS NULL OR oidc_sub = ?)').run(sub, id, sub).changes > 0,
    remove: (db: Database, id: string) => db.prepare('DELETE FROM agents WHERE id = ?').run(id),
    read: (db: Database, id: string) => (db.prepare('SELECT oidc_sub FROM agents WHERE id = ?').get(id) as { oidc_sub: string | null }).oidc_sub,
  };
  const add = (db: Database, ...ids: string[]) => { for (const id of ids) registerAgent(db, { id, token_hash: `x-${id}`, hostname: 'h' }); };
  let path: string;
  beforeEach(() => {
    // A database as the build before left it: two bound, one not.
    path = join(tmp('r723-db-'), 'mesh.db');
    const db = openDb(path);
    add(db, 'fred', 'bob', 'ann');
    for (const o of ['TRIGGER agents_oidc_sub_to_issuer', 'TRIGGER agents_delete_oidc_subs', 'TABLE agent_oidc_subs', 'TABLE oidc_column_issuer']) db.exec(`DROP ${o}`);
    old.set(db, 'fred', 'a-fred'); old.set(db, 'bob', 'a-bob');
    db.close();
  });
  const reopen = <T>(f: (db: Database) => T): T => { const db = openDb(path); try { return f(db); } finally { db.close(); } };

  it('the first boot gives every id there to the primary issuer, once', () => {
    expect(reopen((db) => stampOidcIssuer(db, A))).toEqual({ stamped: true, issuer: A, bound: 2 });
    reopen((db) => {
      expect([...allOidcSubs(db)].sort()).toEqual([['bob', { [A]: 'a-bob' }], ['fred', { [A]: 'a-fred' }]]);
      expect(stampOidcIssuer(db, A)).toEqual({ stamped: false, issuer: A, bound: 0 });
      expect(oidcSubsOf(db, 'fred')).toEqual({ [A]: 'a-fred' });
    });
  });

  it('GUARD: a later boot with another primary never makes one issuer\'s ids the other\'s', () => {
    reopen((db) => { stampOidcIssuer(db, A); setOidcSub(db, 'fred', B, 'b-fred'); });
    reopen((db) => {
      expect(stampOidcIssuer(db, B)).toEqual({ stamped: false, issuer: A, bound: 0 });
      expect(oidcColumnIssuer(db)).toBe(A);
      expect(oidcSubsOf(db, 'fred')).toEqual({ [A]: 'a-fred', [B]: 'b-fred' });
      expect(oidcSubState(db, 'fred', B, 'a-fred')).toBe('mismatch');
      expect(oidcSubState(db, 'bob', B, 'a-bob')).toBe('unbound');
      // Binding for the new primary leaves the column, which is A's, alone.
      setOidcSub(db, 'bob', B, 'b-bob');
      expect(old.read(db, 'bob')).toBe('a-bob');
      expect(oidcSubsOf(db, 'bob')).toEqual({ [A]: 'a-bob', [B]: 'b-bob' });
    });
  });

  it('a mesh with no issuer yet: an admin may bind first, and the first issuer gets the id', () => {
    reopen((db) => {
      expect(setOidcSub(db, 'ann', null, 'a-ann')).toBe(true);
      expect(bindOidcSubIfUnbound(db, 'ann', null, 'other')).toBe(false);
      expect(allOidcSubs(db).size).toBe(0);
      stampOidcIssuer(db, A);
      expect(oidcSubState(db, 'ann', A, 'a-ann')).toBe('bound');
    });
  });

  it('GUARD: what the build before writes after a rollback counts when this one comes back, and only for its issuer', () => {
    reopen((db) => { stampOidcIssuer(db, A); for (const id of ['fred', 'bob']) setOidcSub(db, id, B, `b-${id}`); setOidcSub(db, 'ann', A, 'a-ann'); });
    reopen((db) => {
      // It reads the bindings made since.
      expect(old.read(db, 'ann')).toBe('a-ann');
      old.set(db, 'fred', null);
      old.set(db, 'bob', 'a-bob-2');
      expect(old.bind(db, 'ann', 'intruder')).toBe(false);
    });
    reopen((db) => {
      expect(oidcSubsOf(db, 'fred')).toEqual({ [B]: 'b-fred' });
      expect(oidcSubsOf(db, 'bob')).toEqual({ [A]: 'a-bob-2', [B]: 'b-bob' });
      expect(oidcSubsOf(db, 'ann')).toEqual({ [A]: 'a-ann' });
    });
  });

  it('GUARD: a deleted agent\'s ids go at every issuer, whichever build deletes it, so the name is free again', () => {
    reopen((db) => { stampOidcIssuer(db, A); for (const id of ['fred', 'bob']) setOidcSub(db, id, B, `b-${id}`); });
    reopen((db) => { old.remove(db, 'fred'); deleteAgent(db, 'bob'); });
    reopen((db) => {
      expect(allOidcSubs(db).size).toBe(0);
      add(db, 'fred', 'bob');
      for (const [id, iss] of [['fred', A], ['fred', B], ['bob', A], ['bob', B]] as const) expect(oidcSubState(db, id, iss, `b-${id}`)).toBe('unbound');
    });
  });

  it('an id at an extra issuer needs an agent, like the column does', () => {
    reopen((db) => {
      stampOidcIssuer(db, A);
      for (const iss of [A, B]) {
        expect(setOidcSub(db, 'nobody', iss, 'x')).toBe(false);
        expect(setOidcSub(db, 'nobody', iss, null)).toBe(false);
        expect(bindOidcSubIfUnbound(db, 'nobody', iss, 'x')).toBe(false);
        expect(oidcSubState(db, 'nobody', iss, 'x')).toBe('missing');
        expect(setOidcSub(db, 'ann', iss, null)).toBe(true);
      }
      expect(allOidcSubs(db).has('nobody')).toBe(false);
    });
  });
});

describe('R-723 a real start', () => {
  async function boot(env: Record<string, string>, dbPath: string): Promise<{ lines: Record<string, unknown>[]; err: string; code: number | null }> {
    const p = Bun.spawn(['bun', 'run', join(import.meta.dir, '../server.ts')], {
      stdout: 'pipe', stderr: 'pipe',
      env: { PATH: process.env.PATH ?? '', HOME: process.env.HOME ?? '', MESH_ADMIN_TOKEN: 'adm', MESH_DB_PATH: dbPath, MESH_WS_PORT: String(nextPort()), MESH_ADMIN_PORT: String(nextPort()), MESH_FILES_DIR: tmp('r723-files-'), ...env },
    });
    let out = '';
    const reading = (async () => { for await (const c of p.stdout) out += new TextDecoder().decode(c); })();
    const err = new Response(p.stderr).text();
    await until(() => out.includes('"evt":"mesh.listeners"') || p.exitCode !== null, 10_000);
    const code = p.exitCode;
    p.kill('SIGTERM');
    await p.exited; await reading;
    return { lines: out.split('\n').filter((l) => l.startsWith('{')).map((l) => JSON.parse(l) as Record<string, unknown>), err: await err, code };
  }

  it('says every issuer and its rules, gives the ids away once, and refuses a config it can\'t use', async () => {
    const path = join(tmp('r723-boot-'), 'mesh.db');
    const before = openDb(path);
    registerAgent(before, { id: 'fred', token_hash: 'x', hostname: 'h' });
    setOidcSub(before, 'fred', null, 'a-fred');
    before.close();
    const one = (iss: string) => ({ MESH_OIDC_ISSUER: iss, MESH_OIDC_AUDIENCE: 'mesh', MESH_OIDC_CA_FILE: ca.caFile, MESH_STATIC_TOKENS: 'on', MESH_ADMIN_STATIC_TOKEN: 'on', MESH_METRICS_STATIC_TOKEN: 'on' });
    const first = await boot({ ...one(a.url), MESH_OIDC_EXTRA_ISSUERS: JSON.stringify([{ issuer: b.url, audience: 'mesh-b', public_ca: true, algorithms: ['EdDSA'] }]) }, path);
    expect(first.lines.find((l) => l.evt === 'db.oidc_subs_stamped')).toMatchObject({ issuer: a.url, bound: 1 });
    expect(first.lines.find((l) => l.evt === 'mesh.listeners')!.oidc_issuers).toEqual([
      { issuer: a.url, audience: 'mesh', admin_audience: null, keys_url: null, algorithms: ['RS256', 'ES256'], ca: 'pinned', auto_create: true },
      { issuer: b.url, audience: 'mesh-b', admin_audience: null, keys_url: null, algorithms: ['EdDSA'], ca: 'public', auto_create: false },
    ]);
    // The other issuer is the primary now: the ids stay whose they were.
    const second = await boot(one(b.url), path);
    expect(second.lines.find((l) => l.evt === 'db.oidc_primary_changed')).toMatchObject({ issuer: b.url, column_issuer: a.url });
    expect(second.lines.some((l) => l.evt === 'db.oidc_subs_stamped')).toBe(false);
    const after = openDb(path);
    expect(oidcSubsOf(after, 'fred')).toEqual({ [a.url]: 'a-fred' });
    after.close();
    // W-2847: the list alone, its first entry the primary by its own rules.
    const { MESH_STATIC_TOKENS, MESH_ADMIN_STATIC_TOKEN, MESH_METRICS_STATIC_TOKEN } = one(b.url);
    const alone = await boot({ MESH_STATIC_TOKENS, MESH_ADMIN_STATIC_TOKEN, MESH_METRICS_STATIC_TOKEN, MESH_OIDC_EXTRA_ISSUERS: JSON.stringify([{ issuer: b.url, audience: 'mesh-b', public_ca: true, algorithms: ['EdDSA'] }]) }, path);
    expect(alone.lines.find((l) => l.evt === 'mesh.listeners')).toMatchObject({ oidc: `on ${b.url}`, oidc_issuers: [{ issuer: b.url, audience: 'mesh-b', admin_audience: null, keys_url: null, algorithms: ['EdDSA'], ca: 'public', auto_create: false }] });
    const bad = await boot({ ...one(a.url), MESH_OIDC_EXTRA_ISSUERS: '[{}]' }, path);
    expect(bad.code).toBe(1);
    expect(bad.err).toContain('token auth: MESH_OIDC_EXTRA_ISSUERS: issuer 1:');
  }, 40_000);
});
