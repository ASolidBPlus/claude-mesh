// R-790 — GET /v1/messages, an agent's own history on the HTTP door. The
// headline: whatever is asked, no row between two others comes back, and one's
// own post never says who got it. Tests marked GUARD each have a mutation
// listed in the PR.
import { describe, it, expect, beforeEach, afterEach, afterAll } from 'bun:test';
import type { Database } from 'bun:sqlite';
import type * as net from 'net';
import { aclGrant, deleteAgent, getMessage, getPendingMessages, countPendingFor, mailKeys, getUnackedDeliveredMessages, insertMessage, markAcked, markDelivered, openDb, queryMessages, registerAgent, subscribe, getOrCreateTopic, DRAIN_OUTBOUND_SQL } from '../db.ts';
import { hashToken } from '../auth.ts';
import { ownHistory, pastMoment } from '../agent-ops.ts';
import { startWsServer, type WsServerHandle } from '../ws-server.ts';
import { tempDirs } from './helpers/temp-dirs.ts';

const { tmp, cleanup } = tempDirs();
afterAll(cleanup);

let db: Database;
let handle: WsServerHandle;
let base = '';
const realLog = console.log;

beforeEach(async () => {
  console.log = () => {};
  db = openDb(':memory:');
  for (const id of ['fred', 'freddy', 'bob', 'carol']) registerAgent(db, { id, token_hash: hashToken(`${id}-tok`), hostname: 'h' });
  db.exec('UPDATE agents SET registered_at = -1'); // the tests' messages have small times
  handle = await startWsServer(0, db, 100_000, tmp('r790-files-'), 0, new Map(), null, {});
  base = `http://127.0.0.1:${(handle.address() as net.AddressInfo).port}`;
});
afterEach(async () => {
  console.log = realLog;
  await handle.shutdown().catch(() => {});
  db.close();
});

/** A stored message; its id is also its text. */
const put = (id: string, from: string, to: string, sent_at: number, topic: string | null = null, payload = id) =>
  insertMessage(db, { id, kind: topic === null ? 'direct' : 'topic', from_agent: from, to_agent: to, topic, payload, sent_at });

async function get(who: string, query: Record<string, string> = {}): Promise<{ status: number; body: any }> {
  const res = await fetch(`${base}/v1/messages?${new URLSearchParams(query)}`, { headers: { Authorization: `Bearer ${who}-tok` } });
  return { status: res.status, body: await res.json() };
}
const texts = async (who: string, query: Record<string, string> = {}) => {
  const r = await get(who, query);
  expect(r.status).toBe(200);
  return r.body.messages.map((m: any) => m.text);
};
/** Every page, one after the other. */
async function all(who: string, query: Record<string, string>): Promise<any[]> {
  const out: any[] = [];
  for (let cursor: string | null = ''; cursor !== null;) {
    const { body } = await get(who, { ...query, ...(cursor === '' ? {} : { cursor }) });
    out.push(...body.messages);
    cursor = body.next_cursor;
    expect(out.length).toBeLessThan(500);
  }
  return out;
}

describe('R-790: what it answers', () => {
  it('sent and received, all sessions, newest first, with their times; reading changes nothing', async () => {
    put('a', 'fred', 'bob', 10);
    put('b', 'bob', 'fred', 20);
    put('c', 'fred+chat', 'bob', 30);
    put('d', 'bob', 'fred+chat', 40);
    put('e', 'fred', 'fred+chat', 50);
    put('f', 'bob', 'fred', 60, 'news');
    markDelivered(db, 'a');
    markAcked(db, 'a', 'bob');
    const before = db.prepare('SELECT * FROM messages ORDER BY id').all();
    const { body } = await get('fred');
    expect(body.next_cursor).toBeNull();
    expect(body.messages.map((m: any) => [m.text, m.from, m.to, m.topic])).toEqual([
      ['f', 'bob', 'fred', 'news'], ['e', 'fred', 'fred+chat', null], ['d', 'bob', 'fred+chat', null],
      ['c', 'fred+chat', 'bob', null], ['b', 'bob', 'fred', null], ['a', 'fred', 'bob', null],
    ]);
    const a = getMessage(db, 'a')!;
    expect(body.messages.at(-1)).toEqual({
      id: 'a', kind: 'direct', from: 'fred', to: 'bob', topic: null, text: 'a', content_type: 'text/plain',
      sent_at: 10, delivered_at: a.delivered_at, acked_at: a.acked_at,
    });
    expect(a.acked_at).toBeNumber();
    expect(db.prepare('SELECT * FROM messages ORDER BY id').all()).toEqual(before);
  });

  it('with, topic, since and until', async () => {
    put('a', 'fred', 'bob', Date.parse('2026-01-01T10:00Z'));
    put('b', 'bob+x', 'fred', Date.parse('2026-01-02T10:00Z'));
    put('c', 'carol', 'fred', Date.parse('2026-01-03T10:00Z'));
    put('d', 'bob', 'fred', Date.parse('2026-01-04T10:00Z'), 'news');
    put('e', 'carol', 'fred', Date.now() - 60_000, 'other');
    expect(await texts('fred', { with: 'bob' })).toEqual(['b', 'a']);
    expect(await texts('fred', { topic: 'news' })).toEqual(['d']);
    expect(await texts('fred', { since: '2026-01-02T10:00', until: '2026-01-03T10:00' })).toEqual(['c', 'b']);
    expect(await texts('fred', { since: '2h' })).toEqual(['e']);
    expect(await texts('fred', { until: '2h' })).toEqual(['d', 'c', 'b', 'a']);
    expect(await texts('fred', { with: 'bob', until: '2026-01-01T10:00Z' })).toEqual(['a']);
    expect((await all('fred', { with: 'bob', until: '2026-01-02T10:00Z', limit: '1' })).map(m => m.text)).toEqual(['b', 'a']);
  });

  it('a time ago, or an ISO date in UTC unless it says otherwise', () => {
    const now = Date.parse('2026-06-01T00:00Z');
    const iso = (v: string) => { const at = pastMoment(v, now); return at === null ? null : new Date(at).toISOString(); };
    expect(iso('2h')).toBe('2026-05-31T22:00:00.000Z');
    expect(iso('2026-05-01')).toBe('2026-05-01T00:00:00.000Z');
    expect(iso('2026-05-01T12:30:15')).toBe('2026-05-01T12:30:15.000Z');
    expect(iso('2026-05-01 12:30')).toBe('2026-05-01T12:30:00.000Z');
    expect(iso('2026-05-01T12:30+09:30')).toBe('2026-05-01T03:00:00.000Z');
    expect(['1', 'yesterday', '2026-13-01', '0h'].map(iso)).toEqual([null, null, null, null]);
  });

  it('refuses what it cannot answer, and says why', async () => {
    for (const q of [{ with: 'bob', topic: 'news' }, { with: 'a b' }, { since: 'soon' }, { until: '5' }, { limit: '0' }, { limit: '101' }, { cursor: 'x' }, { agent: 'bob' }]) {
      expect(await get('fred', q as unknown as Record<string, string>)).toMatchObject({ status: 400, body: { code: 'INVALID_REQUEST' } });
    }
  });

  it('pages: everything once, also when many share one moment and posts have many copies', async () => {
    for (let i = 0; i < 12; i++) {
      put(`in-${i}`, 'bob', 'fred', 100);
      put(`out-${i}`, 'fred', 'bob', 100);
      for (const to of ['bob', 'carol', 'freddy']) put(crypto.randomUUID(), 'fred', to, 100 + (i % 2), 'news', `post-${i}`);
    }
    const want = Array.from({ length: 12 }, (_, i) => [`in-${i}`, `out-${i}`, `post-${i}`]).flat().sort();
    for (const limit of ['1', '7', '36', '100']) expect((await all('fred', { limit })).map(m => m.text).sort()).toEqual(want);
  });

  it('a page of very long messages ends early, and the next goes on from there', () => {
    for (let i = 0; i < 7; i++) put(`m${i}`, 'bob', 'fred', i, null, 'x'.repeat(1_048_576));
    const first = ownHistory(db, 'fred', { limit: 100 });
    expect(first.messages.map(m => m.id)).toEqual(['m6', 'm5', 'm4', 'm3']);
    expect(first.next_cursor).toBe('3:m3');
    expect(ownHistory(db, 'fred', { limit: 100, before: { sentAt: 3, id: 'm3' } })).toMatchObject({ messages: [{ id: 'm2' }, { id: 'm1' }, { id: 'm0' }], next_cursor: null });
  });

  it('a post to a topic on another mesh goes by the name it was sent to', async () => {
    insertMessage(db, { id: 'r', kind: 'topic-publish', from_agent: 'fred', to_agent: 'hub:', topic: 'news', payload: 'r', sent_at: 1 });
    insertMessage(db, { id: 's', kind: 'topic-subscribe', from_agent: 'fred', to_agent: 'hub:', topic: 'news', payload: '', sent_at: 2 });
    expect((await get('fred', { topic: 'hub:news' })).body.messages).toMatchObject([{ kind: 'topic', to: null, topic: 'hub:news', text: 'r' }]);
    expect(await texts('fred', { topic: 'news' })).toEqual([]);
    expect(await texts('fred')).toEqual(['r']);
  });
});

describe('R-790: guards', () => {
  it('GUARD nobody else\'s messages, whatever is asked; a name that only starts the same is somebody else', async () => {
    put('mine', 'fred', 'bob', 10);
    put('bc', 'bob', 'carol', 20);
    put('cb', 'carol', 'bob', 30, 'news');
    put('dy-out', 'freddy', 'bob', 40);
    put('dy-in', 'bob', 'freddy', 50);
    put('dy-tag', 'bob', 'freddy+x', 60);
    put('dy-post', 'freddy', 'carol', 70, 'news');
    // Names the grammar refuses today, around the end of the range of aliases.
    put('odd-1', 'fred,', 'bob', 80);
    put('odd-2', 'bob', 'fred-x', 90);
    for (const q of [{}, { limit: '100' }, { with: 'bob' }, { since: '2000d' }, { cursor: '999:zzz' }, { cursor: '50:dy-in' }, { cursor: '20:bc' }] as Record<string, string>[]) {
      const got = await texts('fred', q);
      expect(got.filter((t: string) => t !== 'mine')).toEqual([]);
    }
    expect(await texts('fred')).toEqual(['mine']);
    expect(await texts('fred', { with: 'carol' })).toEqual([]);
    expect(await texts('fred', { with: 'freddy' })).toEqual([]);
    expect(await texts('fred', { topic: 'news' })).toEqual([]);
    expect(await texts('freddy')).toEqual(['dy-post', 'dy-tag', 'dy-in', 'dy-out']);
  });

  it('GUARD an agent made anew under an old name sees nothing of the old one', async () => {
    const t = Date.now() - 1000;
    put('old-out', 'fred', 'bob', t);
    put('old-in', 'bob', 'fred', t);
    put('old-tag', 'bob', 'fred+x', t);
    put('old-post', 'fred', 'bob', t, 'news');
    put('old-got', 'bob', 'fred', t, 'news');
    for (const id of ['old-in', 'old-tag', 'old-got']) markDelivered(db, id);
    expect(await texts('fred')).toHaveLength(5);
    deleteAgent(db, 'fred');
    const { registered_at } = registerAgent(db, { id: 'fred', token_hash: hashToken('fred-tok'), hostname: 'h' });
    put('old-last', 'bob', 'fred', registered_at);
    for (const q of [{}, { with: 'bob' }, { topic: 'news' }, { since: '3d' }, { with: 'bob', since: '3d' }, { cursor: `${t + 1}:x` }] as Record<string, string>[]) {
      expect(await texts('fred', q)).toEqual([]);
    }
    put('new', 'bob', 'fred', registered_at + 1);
    expect(await texts('fred')).toEqual(['new']);
    expect(await texts('fred', { with: 'bob' })).toEqual(['new']);
    // The other side was there all along, and logging in again changes nothing.
    expect(await texts('bob', { with: 'fred' })).toHaveLength(5);
  });

  it('GUARD a post of one\'s own is there once and doesn\'t say who got it', async () => {
    getOrCreateTopic(db, 'news', 'fred');
    for (const to of ['bob', 'carol', 'freddy']) { aclGrant(db, 'fred', to, 'test'); subscribe(db, to, 'news'); }
    put('old', 'fred+x', 'fred', 1); // so that a page can end at the keyed post
    const key = crypto.randomUUID();
    const post = async (headers: Record<string, string>) => (await fetch(`${base}/v1/topics/news/messages`, {
      method: 'POST', headers: { Authorization: 'Bearer fred-tok', ...headers }, body: JSON.stringify({ text: 'hello' }),
    })).json() as Promise<{ msg_id: string }>;
    const { msg_id } = await post({ 'Idempotency-Key': key });
    await Bun.sleep(3);
    await post({});
    const copies = db.prepare("SELECT id FROM messages WHERE id <> 'old'").all() as { id: string }[];
    expect(copies).toHaveLength(6);
    for (const { id } of copies) { markDelivered(db, id); db.prepare('UPDATE messages SET acked_at = 5 WHERE id = ?').run(id); }

    const { body } = await get('fred', { limit: '1' });
    const pages = (await all('fred', { limit: '1' })).slice(0, -1);
    expect(pages).toHaveLength(2);
    for (const m of pages) expect(m).toMatchObject({ kind: 'topic', from: 'fred', to: null, topic: 'news', text: 'hello', delivered_at: null, acked_at: null });
    expect(pages[1].id).toBe(msg_id);
    // A copy's id is made from the key and the subscriber, and fred knows the key.
    const second = await get('fred', { limit: '1', cursor: body.next_cursor });
    expect(second.body.next_cursor).toEndWith(`:${msg_id}`);
    const said = JSON.stringify([body, second.body, pages, (await get('fred', { topic: 'news', limit: '1' })).body]);
    for (const name of ['bob', 'carol', 'freddy']) expect(said).not.toContain(name);
    const made = copies.flatMap(({ id }) => id.split('/').slice(1));
    expect(made).toHaveLength(3);
    for (const part of made) expect(said).not.toContain(part);
    // Nor by a cursor of fred's own making, one character after the other.
    const at = pages[1].sent_at;
    const answers = await Promise.all(['', '/', '/0', '/4', '/8', '/c', '/g', '/~'].map(async end => JSON.stringify((await get('fred', { cursor: `${at}:${msg_id}${end}` })).body)));
    expect(new Set(answers).size).toBe(1);
    // The subscriber sees its own copy, under the id it was delivered with.
    const bobs = (await get('bob')).body.messages;
    expect(bobs).toHaveLength(2);
    for (const m of bobs) expect(m).toMatchObject({ from: 'fred', to: 'bob', delivered_at: expect.any(Number), acked_at: 5 });
  });
});

// The two new indexes must not draw in the queries that run all the time:
// SQLite picks an index by itself, and read a whole mailbox at each login.
describe('R-790: which index a query walks', () => {
  function plans(run: () => unknown): string[] {
    const prepare = db.prepare.bind(db);
    const out: string[] = [];
    db.prepare = ((sql: string) => {
      const st = prepare(sql);
      const wrap = (k: 'all' | 'get') => (...a: any[]) => {
        out.push((prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...a) as { detail: string }[]).map(r => r.detail).join(' | '));
        return st[k](...a);
      };
      return { all: wrap('all'), get: wrap('get') };
    }) as never;
    try { run(); } finally { db.prepare = prepare; }
    return out;
  }

  it('the queue of a login, and the border\'s, go by what is undelivered', () => {
    expect(plans(() => getPendingMessages(db, 'fred'))[0]).toContain('idx_messages_to_agent (to_agent=? AND delivered_at=?)');
    expect(plans(() => getUnackedDeliveredMessages(db, 'fred', 1))[0]).toContain('idx_messages_to_agent (to_agent=? AND delivered_at>?)');
    // R-808: a login's count, and what a stream has to get.
    expect(plans(() => countPendingFor(db, 'fred'))[0]).toContain('idx_messages_to_agent (to_agent=? AND delivered_at=?)');
    for (const kind of ['message', 'file'] as const) {
      expect(plans(() => mailKeys(db, kind, 'fred', null))[0]).toContain(`idx_${kind}s_to_agent (to_agent=? AND delivered_at=?)`);
      expect(plans(() => mailKeys(db, kind, 'fred', 1))[0]).toContain(`idx_${kind}s_to_agent (to_agent=? AND delivered_at>?)`);
    }
    expect(plans(() => db.prepare(DRAIN_OUTBOUND_SQL).all('p:', 'p;', 1, 1, 1))[0]).toContain('idx_messages_to_agent');
  });

  it('GET /messages walks back from the newest, as before', () => {
    expect(plans(() => queryMessages(db, { agent: 'fred', agentAliasesOf: 'fred' }))[0]).toContain('SCAN messages USING INDEX idx_messages_sent_at');
    expect(plans(() => queryMessages(db, { agent: 'fred' }))[0]).toContain('SCAN messages USING INDEX idx_messages_sent_at');
  });

  it('a history sorts and scans nothing', () => {
    put('a', 'fred+x', 'bob', 1);
    for (const o of [{}, { topic: 'news' }, { since: 1, until: 9 }, { before: { sentAt: 5, id: 'x' } }]) {
      const got = plans(() => ownHistory(db, 'fred', { limit: 20, ...o })).filter(p => p.includes('messages'));
      expect(got.length).toBeGreaterThan(3);
      for (const p of got) { expect(p).not.toContain('SCAN'); expect(p).not.toContain('TEMP B-TREE'); }
    }
  });
});
