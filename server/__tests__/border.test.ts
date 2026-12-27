import { describe, it, expect, beforeEach, afterEach } from 'bun:test';
import {
  openDb, registerAgent, aclGrant, insertOutboundPeer, getOutboundPeer,
  drainOutbound, expireStaleOutbound, markMessageFailed, countPendingMessages,
  listOutboundPeers, getMessage, DRAIN_OUTBOUND_SQL,
} from '../db.ts';
import { routeDirect, routeRelay, MAX_TTL_MS } from '../router.ts';
import { RELAY_DEDUPE_MS } from '../cleanup.ts';
import { startBorder, forwarders, borderEvents, Forwarder } from '../border.ts';
import { validateOutboundPeerUrl } from '../http-admin.ts';
import { renderMetrics, setPeerUpSource, incPeerRelay, incSent, incReceived, incAclDenied, incError, incTopicFanout, PARTY_FREE_LABELS, __resetMetricsForTest, incAdminAuth, incBytes, incMsgStatus} from '../metrics.ts';
import { Database } from 'bun:sqlite';
import type { WebSocket } from 'ws';
import { readFileSync, readdirSync, statSync, mkdtempSync } from 'fs';
import { join, dirname, resolve, relative } from 'path';
import { tmpdir } from 'os';
import { startWsServer, postAuthFrameMax } from '../ws-server.ts';
import { upsertPeer, aclCheck, getPeerByAlias } from '../db.ts';
import { hashToken } from '../auth.ts';
import { sourceFiles } from './helpers/source-files.ts';

// F2b — the OUTBOUND border. Tests here cover the parts that do not need a
// second live server: the drain query and its plan, the stale-window rule, the
// outcome taxonomy's effect on rows, the boot path in BOTH directions, and the
// protocol-version enumeration.

let db: Database;

beforeEach(() => {
  db = openDb(':memory:');
  registerAgent(db, { id: 'sender', token_hash: 'a'.repeat(64), hostname: 'h' });
});
afterEach(() => {
  for (const f of forwarders.values()) f.stop();
  forwarders.clear();
  borderEvents.removeAllListeners();
  db.close();
});

// #199: the walk moved to `./helpers/source-files.ts` — it was written here
// and in one-token-helper.test.ts byte-identically, and #143's derived walks
// needed a third copy. The INDEPENDENT re-implementation further down this file
// stays: that control exists to catch divergence between two walks, and sharing
// both halves would make it agree with itself.

// THE edge classifier, used by BOTH #131 guards below (the reader/specifier pin
// and the threshold walker). One function, so the two cannot disagree about
// what an import is, and so a single test can pin it against the tool.
//
// Deliberately Bun.Transpiler rather than a regex: this is the component whose
// behaviour the #131 invariant is about, and hand-parsing imports is where this
// class flips from fail-safe to fail-open — a value edge misread as erased
// returns clean on exactly the state the guard exists to catch.
function importSpecifiers(src: string): string[] {
  return new Bun.Transpiler({ loader: 'ts' }).scanImports(src).map(i => i.path);
}

// The repo layout, computed once. Everything below is expressed by RESOLVING
// specifiers against the importing file's directory rather than by matching a
// prefix string, because a prefix encodes an assumption about DEPTH — and the
// recursion in `sourceFiles()` encodes the opposite one.
//
// NOT REACHABLE TODAY. The recursion has never executed in either walked root:
// client/src has no subdirectories, and server/'s only one is __tests__, which
// is skipped. The recursion assumes nesting; the filter assumed depth 1. They
// coexisted only because nothing has ever been nested.
//
// That recursion was an UNEXECUTED PROMISE — visible support that half-worked:
// it collected the nested file and the filter then discarded its edge. That is
// worse than absent support, because a reader who sees the recursion infers
// depth is handled, and the inference is reasonable and wrong.
//
// Measured before the fix: a nested `server/sub/deep.ts` importing
// `'../../client/src/peer-client.ts'`, sized as a probe just over the
// threshold, passed all three guards — 3 pass, 0 fail — and never appeared in
// the printed rows. (The probe pair is recorded in #131; no size is repeated
// here, so the only figures in prose are the threshold and its bisection
// points.)
//
// Third defect in this filter stage, all three the same shape: the
// classification step was cheap to write and wrong at the edges.
const REPO_ROOT = join(import.meta.dir, '..', '..');
const SERVER_ROOT = join(REPO_ROOT, 'server');

/**
 * Cross-package edges out of one server source file, as repo-relative targets.
 *
 * CROSS-PACKAGE MEANS THE RESOLVED PATH LEAVES THE SERVER ROOT. `fromDir` is
 * the importing file's directory: without it the same specifier names different
 * targets at different depths, which is the assumption that made the previous
 * prefix-matching version fail open.
 *
 * NAME IT ACCURATELY: this tests "the resolved path escapes `server/` AT ALL",
 * not "escapes to `client/`". A `'../design/x.ts'` trips a guard whose name says
 * client. That is deliberate and it is the safe direction — a guard that fails
 * open when it under-reports should over-report — but a reader who assumes the
 * narrower meaning will be surprised, so it is said here rather than inferred.
 *
 * Two properties of this test worth knowing before changing it. Bare package
 * specifiers ('ws') resolve inside the root and are correctly in-package. And a
 * hypothetical `'../design/x.ts'` would count as cross-package even though it is
 * not client/ — that OVER-reports, which is the safe direction for a guard that
 * fails open when it under-reports.
 *
 * Scoped to server files by construction: it asks "does this leave server/",
 * so do not reuse it for the client walk.
 *
 * Verified equivalent to a client/-containment test on every real import in
 * server/ at this head — wire-version and border cross, http-admin and db do
 * not — so the swap changes no verdict today and only closes the depth hole.
 */
function crossPackageEdges(src: string, fromDir: string): string[] {
  return importSpecifiers(src)
    .map(spec => resolve(fromDir, spec))
    .filter(abs => relative(SERVER_ROOT, abs).startsWith('..'))
    .map(abs => relative(REPO_ROOT, abs));
}

/** Same resolution, for the reader pin's question (which module PROVIDES it). */
function resolvedSpecifiers(src: string, fromDir: string): string[] {
  return importSpecifiers(src)
    .filter(spec => spec.startsWith('.'))
    .map(spec => relative(REPO_ROOT, resolve(fromDir, spec)));
}

function peering(alias: string, rate = 600): void {
  insertOutboundPeer(db, {
    alias, url: `ws://127.0.0.1:7300`, token: 'SECRET-TOKEN-VALUE',
    assigned_alias: 'us', kinds: '["direct"]', rate_per_min: rate, created_at: Date.now(),
  });
}
function queue(alias: string, id: string): void {
  routeDirect(db, new Map(), 'sender', {
    type: 'send', msg_id: id, to: `${alias}:them`, payload: 'p', content_type: 'text/plain',
  } as never);
}

describe('F2b: the drain query', () => {
  it('is served by the to_agent index — SEARCH, no SCAN', () => {
    // The ORDER BY's temp b-tree is EXPECTED and is not a failure: asserting
    // the absence of temp structures would red for a reason unrelated to the
    // property under test, which is that the range does not full-scan.
    // EXPLAINs THE EXPORTED CONSTANT — the query drainOutbound actually runs.
    // This test previously analysed an inline COPY, so mutating drainOutbound
    // to a LIKE pattern (full scan on every enqueue) left it green: it pinned a
    // string that never executed.
    const plan = (db.prepare(`EXPLAIN QUERY PLAN ${DRAIN_OUTBOUND_SQL}`)
      .all('far:', 'far;', 0, 0, 10) as { detail: string }[]).map(r => r.detail).join(' | ');

    expect(plan).toContain('idx_messages_to_agent');
    expect(plan).not.toContain('SCAN');
  });

  it('returns only rows that are pending, unexpired, unfailed and inside the window', () => {
    peering('far');
    aclGrant(db, 'sender', 'far:them', 'admin');
    for (const id of ['ok', 'failed', 'delivered', 'stale']) queue('far', id);

    markMessageFailed(db, 'failed', 'RELAY_REFUSED', Date.now());
    db.prepare('UPDATE messages SET delivered_at = ? WHERE id = ?').run(Date.now(), 'delivered');
    db.prepare('UPDATE messages SET sent_at = ? WHERE id = ?').run(Date.now() - RELAY_DEDUPE_MS - 5000, 'stale');

    const rows = drainOutbound(db, 'far', Date.now(), RELAY_DEDUPE_MS, 100);
    expect(rows.map(r => r.id)).toEqual(['ok']);
  });

  it('a BYSTANDER alias is not drained — the prefix range is exact', () => {
    // 'far' must not drain 'farther'. A bare >= without the upper bound, or a
    // LIKE pattern, would.
    peering('far'); peering('farther');
    aclGrant(db, 'sender', 'far:them', 'admin');
    aclGrant(db, 'sender', 'farther:them', 'admin');
    queue('far', 'a'); queue('farther', 'b');

    expect(drainOutbound(db, 'far', Date.now(), RELAY_DEDUPE_MS, 100).map(r => r.id)).toEqual(['a']);
  });
});

describe('F2b: the dedupe window bounds the sender too', () => {
  it('a row older than RELAY_DEDUPE_MS is EXPIRED, never sent', () => {
    // The receiver forgets a remote msg_id after this window, so re-sending an
    // older row would be delivered a SECOND time. The two bounds are the same
    // constant on purpose.
    peering('far');
    aclGrant(db, 'sender', 'far:them', 'admin');
    queue('far', 'old');
    db.prepare('UPDATE messages SET sent_at = ? WHERE id = ?').run(Date.now() - RELAY_DEDUPE_MS - 5000, 'old');
    expect(countPendingMessages(db)).toBe(1);

    const expired = expireStaleOutbound(db, 'far', Date.now(), RELAY_DEDUPE_MS);

    expect(expired).toBe(1);
    expect(countPendingMessages(db)).toBe(0);
  });

  it('positive control: a row INSIDE the window is untouched', () => {
    peering('far');
    aclGrant(db, 'sender', 'far:them', 'admin');
    queue('far', 'fresh');

    expect(expireStaleOutbound(db, 'far', Date.now(), RELAY_DEDUPE_MS)).toBe(0);
    expect(countPendingMessages(db)).toBe(1);
  });
});

describe('F2b: a permanent refusal stops the row being pending', () => {
  it('failed_code + expires_at, and countPendingMessages excludes it', () => {
    peering('far');
    aclGrant(db, 'sender', 'far:them', 'admin');
    queue('far', 'refused');
    expect(countPendingMessages(db)).toBe(1);

    markMessageFailed(db, 'refused', 'RELAY_REFUSED', Date.now());

    const row = getMessage(db, 'refused')!;
    expect(row.failed_code).toBe('RELAY_REFUSED');
    // The row records WHY, rather than pretending it was delivered.
    expect(row.delivered_at).toBeNull();
    expect(countPendingMessages(db)).toBe(0);
  });
});

describe('F2b: the boot path — pinned in BOTH directions', () => {
  // A boot property pinned only in the starts-nothing direction is satisfied by
  // code that can never start. Both halves, or neither means anything.

  it('starts one forwarder per ENABLED row and none for a disabled one', () => {
    peering('one'); peering('two'); peering('paused');
    db.prepare('UPDATE outbound_peers SET enabled = 0 WHERE alias = ?').run('paused');

    const border = startBorder(db, new Map<string, WebSocket>());
    try {
      expect([...forwarders.keys()].sort()).toEqual(['one', 'two']);
    } finally {
      border.stopAll();
    }
  });

  it('the F2a inert property survives: no registry means nothing starts', () => {
    // startHttpAdmin's registry defaults to {} — no `create` — which is what
    // makes POST /outbound-peers answer 503. This pins that F2b did not
    // accidentally make the front half live by another route.
    peering('one');
    expect(forwarders.size).toBe(0);
  });
});

describe('F2b: mesh_peer_up (#108) and the peer-label flag', () => {
  // /metrics is UNAUTHENTICATED. With per-alias series it enumerates the whole
  // inter-org topology in both directions — and aliases are deliberately
  // meaningful names, so the labels ARE the disclosure. The exemption that made
  // unauthenticated /metrics acceptable rests on "the admin port is
  // internal-only", a DEPLOYMENT claim the code cannot enforce.
  // #200 — THE REGISTRY IS RESET BEFORE EACH CASE, because it is module-global
  // and bun runs the whole suite in ONE process. Without this, what these tests
  // see is whatever every other FILE happened to count first: the walk below
  // claimed to drive every declared metric and was borrowing three of them.
  //
  // Both tests in this describe drive their own emitters and assert on series
  // they produce, so the reset makes them more precise rather than narrower —
  // the identity-leak test now greps a document containing only what it caused.
  beforeEach(() => { __resetMetricsForTest(); });
  afterEach(() => { delete process.env.MESH_METRICS_IDENTITY_LABELS; setPeerUpSource(() => []); });

  it('DEFAULT: no peer alias AND no agent id appears anywhere in the bytes', () => {
    // The flag gates EVERY identity-bearing label, not only peer aliases — the
    // same unauthenticated reader enumerates LOCAL AGENT IDS from
    // mesh_agent_up, mesh_messages_sent_total, mesh_messages_received_total and
    // mesh_acl_denied_total. A label is a disclosure from the READER's
    // position, not from the labelled party's.
    peering('secret-partner');
    registerAgent(db, { id: 'secret-agent', token_hash: 'd'.repeat(64), hostname: 'h' });
    setPeerUpSource(() => listOutboundPeers(db).map(r => ({ alias: r.alias, up: false })));
    incPeerRelay('secret-partner', 'outbound', 'delivered');
    incSent({ kind: 'direct', from: 'secret-agent', to: 'secret-agent', topic: null }); incReceived('secret-agent', { kind: 'direct', from: 'secret-agent', to: 'secret-agent', topic: null }); incAclDenied('secret-agent');
    // A NON-identity label, counted so the control below is real: it only
    // emits a series once something has been counted.
    incError('ACL_DENIED');

    // SERIES LINES ONLY, not the whole document: `# HELP` prose legitimately
    // contains words like "sender", and an agent may be named that. Matching
    // prose would make this fail for a reason unrelated to disclosure — the
    // first run did exactly that. What must not carry an identity is the DATA.
    const out = renderMetrics(db)
      .split('\n').filter(l => l.length > 0 && !l.startsWith('#')).join('\n');
    // Grep the BYTES of those lines for every configured alias and every
    // registered agent id: a label leaking under an unexpected series name
    // would pass a per-series check and fail this.
    for (const alias of listOutboundPeers(db).map(r => r.alias)) {
      expect(out).not.toContain(alias);
    }
    for (const row of db.prepare('SELECT id FROM agents').all() as { id: string }[]) {
      expect(out).not.toContain(row.id);
    }
    expect(out).not.toContain('alias=');
    expect(out).not.toContain('from_agent=');
    expect(out).not.toContain('to_agent=');
    expect(out).not.toContain('agent=');
    // Positive controls: the aggregates ARE present, so "does not contain" is
    // not satisfied by an empty document — and mesh_errors_total, which carries
    // no identity, is unaffected by the flag.
    expect(out).toContain('mesh_peer_up_count');
    expect(out).toContain('mesh_agent_up_count');
    expect(out).toContain('mesh_errors_total');
  });

  // CANARY on the allowlist itself. Moving PARTY_FREE_LABELS beside the
  // emitters buys one authority, but it costs this: the constant is the
  // walker's ORACLE, so widening the constant makes the walker green — measured,
  // not assumed (adding 'agent' to it leaves the walk 24/24). The walk cannot
  // catch that, by construction.
  //
  // This pins the contents, so a widening is a deliberate edit to a test that
  // says why, rather than a silent one-word change that disarms the walk for
  // that label. It is not a correctness check — it is a speed bump with a
  // reason attached, and it is the only thing standing behind the walk.
  it('the party-free allowlist itself is pinned — widening it disarms the walk', () => {
    expect([...PARTY_FREE_LABELS].sort()).toEqual([
      'class', 'direction', 'error_code', 'kind', 'le', 'outcome', 'state', 'status',
    ]);
  });

  // THE PIN. The byte-grep above knows only the identities that exist in THIS
  // test; it cannot see a NEW labelled series someone adds later. This walks
  // every series actually emitted with the flag OFF and checks each label KEY
  // against a closed allowlist of party-free labels.
  //
  // "Identity-bearing" is defined as a category — any label whose value names a
  // party (an agent id or a peer alias) — rather than as a list, because a list
  // goes stale the moment someone adds a series. A category-shaped name is only
  // survivable if something enforces the category, and this is that something:
  // a mutant adding `mesh_x{agent="..."}` ungated reds it.
  it('DEFAULT: every emitted label key is on the party-free allowlist', () => {
    // The allowlist is PARTY_FREE_LABELS in metrics.ts, beside the emitters —
    // deliberately not defined here. A closed list that lives only in its test
    // gets widened by whoever is unblocking themselves; a list beside the
    // emitters is met by the person adding the label, and carries the value
    // domain that earns each entry.
    const PARTY_FREE = PARTY_FREE_LABELS;

    peering('p-one');
    registerAgent(db, { id: 'a-one', token_hash: 'e'.repeat(64), hostname: 'h' });
    setPeerUpSource(() => listOutboundPeers(db).map(r => ({ alias: r.alias, up: true })));
    incPeerRelay('p-one', 'outbound', 'delivered');
    incSent({ kind: 'direct', from: 'a-one', to: 'a-one', topic: null }); incReceived('a-one', { kind: 'direct', from: 'a-one', to: 'a-one', topic: null }); incAclDenied('a-one'); incError('ACL_DENIED');
    // #136's series. The walk's blind-spot arm reds on a declared-but-unexercised
    // metric, which is how this line came to exist rather than being remembered.
    incTopicFanout('filtered');
    // #200 — THE THREE THIS FIXTURE WAS BORROWING. With the registry reset, the
    // walk reported `mesh_admin_auth_total`, `mesh_bytes_total` and
    // `mesh_messages_total` as unwalked: the first is counted by the #161
    // admin-audit tests in ANOTHER FILE, the other two by other tests in THIS
    // one. The comment below has always said "this fixture drives every
    // declared metric"; until now it drove seven of ten and the process
    // supplied the rest.
    //
    // DRIVEN THROUGH THE EMITTERS, like the six above, and that is what "drives"
    // means here: the walk inspects LABEL KEYS, and an emitter call produces
    // exactly the series it inspects. Routing one of the ten through an HTTP
    // round-trip beside nine direct calls would make the odd one out look like
    // the correct one.
    incAdminAuth('success');
    incBytes('out', 128);
    incMsgStatus('direct', 'delivered');

    const rendered = renderMetrics(db).split('\n');
    const series = rendered.filter(l => l.length > 0 && !l.startsWith('#'));

    const offenders: string[] = [];
    for (const line of series) {
      const m = line.match(/^[a-z_]+\{([^}]*)\}/);
      if (m === null) continue;                 // unlabelled series
      for (const pair of m[1]!.split(',')) {
        const key = pair.split('=')[0]!.trim();
        if (key.length > 0 && !PARTY_FREE.has(key)) offenders.push(`${line.split('{')[0]}: ${key}`);
      }
    }
    expect(offenders).toEqual([]);

    // THE WALK'S OWN BLIND SPOT, made loud. A metric with no data emits no
    // series line, so the walk above simply cannot see its labels — three of
    // this test's findings (`outcome`, `le`, `status`) only became visible once
    // other tests in this file had populated their counters, which means a
    // green here is worth exactly as much as the fixture's coverage.
    //
    // So: derive the metric universe from the # TYPE lines, which render
    // unconditionally, and require every declared metric to be either walked or
    // named below. A new metric that this fixture does not exercise fails here
    // with its own name, rather than passing unexamined.
    const declared = rendered
      .filter(l => l.startsWith('# TYPE '))
      .map(l => l.split(' ')[2]!)
      .sort();
    const walked = new Set(series.map(l => l.split('{')[0]!.split(' ')[0]!.replace(/_(bucket|sum|count)$/, '')));
    const unwalked = declared.filter(n => !walked.has(n) && !walked.has(n.replace(/_(bucket|sum|count)$/, '')));

    // Empty is the goal: this fixture drives every declared metric. If a new
    // metric lands here, EXERCISE it above rather than adding it to this list —
    // an entry here is a label set nobody has ever checked.
    //
    // #200: THAT SENTENCE IS TRUE FOR THE FIRST TIME. It was written as a goal
    // and read as a fact, while three metrics were supplied by neighbours — a
    // green here meant "somebody in this process counted that", and the file
    // whose comment claimed to drive them was not the file that did. The
    // beforeEach reset is what turns the claim into a measurement; without it,
    // the next metric exercised only by an unrelated file reads as walked and
    // the sentence is false again by the same route.
    expect(unwalked).toEqual([]);
  });

  it('DEFAULT: #108 alertability survives — both states are always present', () => {
    // The point of #108 was that a series which only appears when up cannot be
    // alerted on. Aggregates keep that property: "peerings down" is a value
    // that moves, not a series that vanishes. What is withheld is WHICH one.
    peering('a'); peering('b');
    setPeerUpSource(() => [{ alias: 'a', up: true }, { alias: 'b', up: false }]);

    const out = renderMetrics(db);
    expect(out).toContain('mesh_peer_up_count{state="up"} 1');
    expect(out).toContain('mesh_peer_up_count{state="down"} 1');
  });

  it('FLAG ON: per-alias series appear, 0 and 1 for every configured peering', () => {
    process.env.MESH_METRICS_IDENTITY_LABELS = '1';
    peering('down-peer'); peering('up-peer');
    setPeerUpSource(() => [{ alias: 'down-peer', up: false }, { alias: 'up-peer', up: true }]);

    const out = renderMetrics(db);
    expect(out).toContain('mesh_peer_up{alias="down-peer"} 0');
    expect(out).toContain('mesh_peer_up{alias="up-peer"} 1');
  });
});

describe('F2b: the protocol version has exactly ONE definition', () => {
  // ENUMERATION BY VALUE across server/ and client/, not by the sites anyone
  // named. Grepping the IDENTIFIER finds only the sites already doing the right
  // thing — every site that needs fixing is invisible to that search, which is
  // how the third site (registration's 201 body) was missed the first time.
  //
  // A mutant re-introducing a literal at any reader is what this exists to
  // prevent.
  it('exactly one definition, and no bare `protocol: <number>` literal anywhere', () => {
    const root = join(import.meta.dir, '..', '..');
    const files = [...sourceFiles(join(root, 'server')), ...sourceFiles(join(root, 'client', 'src'))];
    expect(files.length).toBeGreaterThan(5);   // the walk found something

    const defs: string[] = [];
    const literals: string[] = [];
    for (const f of files) {
      const src = readFileSync(f, 'utf8');
      if (/export const PEER_PROTOCOL_VERSION\s*=/.test(src)) defs.push(f);
      // A literal in a `protocol:` position — the shape all three sites had.
      for (const m of src.matchAll(/protocol:\s*(\d+)/g)) literals.push(`${f}: ${m[0]}`);
    }

    expect(defs.length).toBe(1);
    expect(defs[0]).toContain(join('client', 'src', 'protocol.ts'));
    expect(literals).toEqual([]);
  });

  // #131. The definition stays in the wire module; what changed is HOW the
  // server side reads it. `server/wire-version.ts` is a bare re-export barrel
  // and is the only server-side file carrying a RUNTIME cross-package import of
  // it; `ws-server.ts` and `http-admin.ts` both read it from that barrel.
  //
  // The threshold is 51,200 B — the on-disk transpiler cache, fine-bisected at
  // 51,197 B -> 0 entries and 51,497 B -> 1. The failure only ever appeared at
  // an importer that was both cached and cross-package.
  //
  // BOTH the reader set and each reader's specifier come from
  // Bun.Transpiler, never from a regex over quotes. The earlier version matched
  // `from '…'` single-quoted only, and nothing in this repo enforces quote style
  // — no prettier, eslint, biome, dprint or .editorconfig, and no lint script.
  // 78 single-quoted imports and zero double-quoted ones is a habit, not a rule.
  // MEASURED: adding a new reader with double quotes left this test at 27 pass,
  // 0 fail — the reader was simply invisible, which is fail-OPEN on one
  // character. Membership is now decided by the transpiled output (so a mention
  // in a comment is not a read, and a type-only use is correctly erased) and the
  // specifier by scanImports.
  //
  // CAVEAT, so nobody "improves" this later: scanImports reports a
  // value-syntax import whose binding happens to be used only as a type,
  // because bun emits that edge. It is not a type-analysis oracle and must not
  // be tuned toward one — the question here is which module edges exist, which
  // is exactly what it answers.
  //
  // This pins the SPECIFIER, not just the definition, because the natural
  // tidy-up — "why is this reading a wire constant from a barrel?" — silently
  // reinstates the edge that was removed.
  //
  // Not a proof of mechanism: a removal of the only failing shape. #131 open.
  it('#131: every reader imports the constant from its pinned specifier', () => {
    const root = join(import.meta.dir, '..', '..');
    const transpiler = new Bun.Transpiler({ loader: 'ts' });
    const PROVIDER = /(?:protocol|wire-version|ws-server)\.ts$/;

    const readers: string[] = [];
    for (const f of [...sourceFiles(join(root, 'server')), ...sourceFiles(join(root, 'client', 'src'))]) {
      const src = readFileSync(f, 'utf8');
      let emitted: string;
      try { emitted = transpiler.transformSync(src); } catch { emitted = ''; }
      if (!/\bPEER_PROTOCOL_VERSION\b/.test(emitted)) continue;   // not a reader
      const providers = resolvedSpecifiers(src, dirname(f)).filter(p => PROVIDER.test(p));
      readers.push(`${f.slice(root.length + 1)} <- ${providers.length > 0 ? providers.sort().join(', ') : '(defines it)'}`);
    }

    console.log('#131 readers of PEER_PROTOCOL_VERSION, per Bun.Transpiler:');
    for (const r of readers) console.log(`  ${r}`);

    expect(readers.sort()).toEqual([
      'client/src/peer-client.ts <- client/src/protocol.ts',       // in-package
      'client/src/protocol.ts <- (defines it)',                    // the one definition
      // #143 moved the peer-registration handler out of http-admin.ts, and the
      // constant went with it. The invariant is unchanged and so is the
      // specifier: a server-side reader reaches the constant through
      // wire-version.ts, never across the package boundary.
      'server/admin-peers.ts <- server/wire-version.ts',           // must not cross
      'server/wire-version.ts <- client/src/protocol.ts',          // THE server-side cross-package edge
      'server/ws-server.ts <- server/wire-version.ts',             // inside the band; must not cross
    ]);
  });

  // #131 ENFORCED, not merely described. The comments above state the invariant
  // and comments do not fail. This is the assertion.
  //
  // THE EDGE SET COMES FROM THE TRANSPILER, NOT FROM A REGEX — and the reason is
  // the whole finding. Classifying imports by hand means deciding which ones are
  // erased, and a value edge misclassified as erased returns CLEAN on exactly
  // the state this guard exists to catch: it fails OPEN. Four separate
  // hand-parsed derivations of this same set were attempted across the lane and
  // every one of them was wrong at least once, including two of mine.
  //
  // `Bun.Transpiler.scanImports` is the component whose behaviour the invariant
  // is ABOUT, so it cannot disagree with the transpiler. It also covers the four
  // forms a `from`-anchored regex silently misses — side-effect import,
  // `export * from`, dynamic `import()`, `require()` — none of which exist in
  // server/ today, which is precisely why a regex would have kept looking right.
  // Comments need no stripping: the transpiler does not see them.
  //
  // The classifier both guards share is itself pinned against the tool, on every
  // import form, by *`#131: the edge classifier sees every import form`* below.
  // That test used to be this sentence — a claim of a positive control that
  // existed only as prose, with nothing feeding a synthetic source to anything.
  // Same class as the size invariant two commits earlier: described, not
  // enforced.
  // Pins OUR filter against the tool on every form an import can take. It is a
  // real assertion rather than a claim that one was run: both #131 guards are
  // only as good as this classifier, and if a future bun changes what
  // scanImports emits, this is what says so instead of the guards quietly
  // going blind.
  //
  // `import type` must be ABSENT — erased before any module edge exists, which
  // is why router.ts is not in the edge set. Everything else must be present,
  // including the four forms a `from`-anchored regex cannot see at all
  // (side-effect, `export *`, dynamic, require) and the double-quoted form that
  // was measured fail-open in the previous pin.
  //
  // Two kinds of true negative, and they catch different failures. `import type`
  // is absent because the TRANSPILER erases it. `./a-sibling.ts` and `'ws'` are
  // absent because OUR FILTER excludes them — and without those two lines a
  // classifier that dropped the filter and returned every import passed this
  // test, since everything else here is cross-package.
  //
  // The two commented-out imports — one line, one block — must also be absent.
  // That is the property which justified deleting this file's comment-stripping
  // code when the classifier moved to the transpiler; without it in the control,
  // that deletion rests on a claim rather than a check.
  it('#131: the edge classifier sees every import form, at any depth', () => {
    // Every form an import can take, written for a file directly under server/.
    const forms = (toClient: string) => [
      `import type { A } from '${toClient}/x-type.ts';`,          // erased
      `import { B } from '${toClient}/x-single.ts';`,
      `import { C } from "${toClient}/x-double.ts";`,             // quote style is not a rule here
      `import '${toClient}/x-side-effect.ts';`,                   // no `from` clause
      `export * from '${toClient}/x-star.ts';`,
      `const d = await import('${toClient}/x-dynamic.ts');`,
      `const e = require('${toClient}/x-require.ts');`,
      `// import { F } from '${toClient}/x-line-comment.ts';`,    // not code
      `/* import { G } from '${toClient}/x-block-comment.ts'; */`, // not code either
      // TRUE NEGATIVES FOR THE FILTER, distinct from the type import's true
      // negative for the transpiler. Measured: without these, a classifier that
      // returned EVERY import still passed — everything else here is
      // cross-package, so there was nothing for the filter to exclude.
      `import { H } from './a-sibling.ts';`,                      // in-package relative
      `import { WebSocket } from 'ws';`,                          // bare package
      `void [B, C, d, e, H, WebSocket];`,
    ].join('\n');

    const EXPECTED = [
      'client/x-double.ts',
      'client/x-dynamic.ts',
      'client/x-require.ts',
      'client/x-side-effect.ts',
      'client/x-single.ts',
      'client/x-star.ts',
    ];

    // Flat: a file directly under server/, which is every server file today.
    expect(crossPackageEdges(forms('../client'), join(REPO_ROOT, 'server')).sort()).toEqual(EXPECTED);

    // NESTED, two levels down, with the specifier that reaches the same targets
    // from there. Identical resolved set: depth is resolved, not assumed. This
    // is the case a `startsWith('../client/')` prefix could not see, and it is
    // how a nested oversize importer passed all three guards at 3 pass 0 fail.
    //
    // THIS CASE IS THE ONLY EXERCISER OF THE RECURSION AT :44 WHILE server/ IS
    // FLAT; DELETING IT AS REDUNDANT SILENTLY RESTORES DEPTH BLINDNESS WITH THE
    // SUITE GREEN. `sourceFiles()` skips __tests__, which is the only
    // subdirectory server/ has, so the recursion is dead code today — present,
    // never reached — which is why no run of the suite could have surfaced this
    // and why the finding had to be constructed by hand.
    const nestedDir = join(REPO_ROOT, 'server', 'a', 'b');
    expect(crossPackageEdges(forms('../../../client'), nestedDir).sort()).toEqual(EXPECTED);

    // FOUR LEVELS DOWN, and this case is the one that distinguishes "resolved"
    // from "widened until the cases we happened to write pass". Two depths can
    // both be satisfied by a filter that special-cases two depths; a third,
    // deeper one cannot be, short of actually resolving. The repo's controls
    // stopped at two levels, which is exactly the coverage a depth-1 prefix
    // would also have survived.
    const deepDir = join(REPO_ROOT, 'server', 'a', 'b', 'c');
    expect(crossPackageEdges(forms('../../../../client'), deepDir).sort()).toEqual(EXPECTED);

    // A relative specifier that resolves OUTSIDE client/ from that same nested
    // directory must not be counted — the prefix version had no way to ask.
    expect(crossPackageEdges(`import { Z } from '../../server/x.ts'; void Z;`, nestedDir)).toEqual([]);
  });

  it('#131: no server file with a runtime cross-package import reaches the cache threshold', () => {
    const THRESHOLD = 51_200;   // fine-bisected: 51,197 -> 0 cache entries, 51,497 -> 1
    const root = join(import.meta.dir, '..', '..');

    const rows: { file: string; size: number; specs: string[] }[] = [];
    let visited = 0;
    for (const f of sourceFiles(join(root, 'server'))) {
      visited++;
      const specs = crossPackageEdges(readFileSync(f, 'utf8'), dirname(f));
      if (specs.length > 0) rows.push({ file: f.slice(root.length + 1), size: statSync(f).size, specs });
    }

    // Print the rows, not just the verdict. This is load-bearing: the previous
    // hand-parsed version of this walker reported router.ts — an erased
    // `import type` — as a runtime edge, and the verdict was GREEN both before
    // and after that bug, because router.ts is far below the threshold either
    // way. Only the printed rows could show the detector was wrong.
    console.log('#131 runtime cross-package edges in server/, per Bun.Transpiler:');
    for (const r of rows) console.log(`  ${r.file} — ${r.size} B (margin ${THRESHOLD - r.size}) — ${r.specs.join(', ')}`);

    expect(rows.length).toBeGreaterThan(0);          // the walk found something

    // POPULATION CONTROL, and it is a different repair from the filter fix
    // above. That one made a walked file's edge visible; this one makes an
    // UNWALKED file loud. It would NOT have caught seat 2's finding — their
    // probe was walked, and its edge was filtered out — which is exactly why
    // both are needed: one covers "seen but misclassified", the other covers
    // "never seen at all", and a green on either says nothing about the other.
    //
    // WHAT IT CAN AND CANNOT SEE: catches divergence between the two walks;
    // blind to a defect in what they share. What moves both together is
    // invisible, and the shared substrate is small and worth naming: the skip
    // list (`node_modules`, `__tests__`), the `.ts` extension filter, and the
    // readdirSync/statSync pair. Change any of those and this control agrees
    // with itself while both walks are wrong.
    //
    // THE MUTANT THAT DISCHARGES THIS WAS MEASURED UNDER A MODIFIED TREE, and
    // saying so is the point. Disabling the recursion in either walker reds it
    // 17 vs 16 ONLY with a synthetic nested file present. On the SHIPPED tree
    // the recursion is unexercised — server/ is flat, its only subdirectories
    // are node_modules and __tests__, and both walks skip both — so the same
    // mutant changes nothing here: 1 pass, 0 fail. An earlier version of this
    // comment stated the 17-vs-16 figures in the present tense, which reads as
    // a property of the suite as it runs and is not one.
    //
    // What reopens it: the first real directory under server/. At that moment
    // this control starts doing work, and so does the #131 walker's own
    // recursion — which is why neither is deleted as dead.
    const independent: string[] = [];
    (function walk(dir: string): void {
      for (const name of readdirSync(dir)) {
        if (name === 'node_modules' || name === '__tests__') continue;
        const full = join(dir, name);
        if (statSync(full).isDirectory()) walk(full);
        else if (name.endsWith('.ts')) independent.push(full);
      }
    })(SERVER_ROOT);
    expect(visited).toBe(independent.length);

    const over = rows.filter(r => r.size >= THRESHOLD);
    expect(over.map(r => `${r.file} is ${r.size} B, at or over the ${THRESHOLD} B cache threshold with a runtime cross-package import (#131 reopens)`)).toEqual([]);
  });
});

// ════════════════════════════════════════════════════════════════════════════
// Link state: what the border says when a peering goes down, and what the
// #108 gauge reads while it is down.
//
// Both halves of one defect. An outbound peering pointed at a host it cannot
// reach (wrong port, wrong CA, far side down) logged NOTHING after
// `outbound_peering.created` and read UP for as long as it retried — the SDK
// reconnects forever underneath, and `connected` was `client !== null`, true
// from the moment start() constructed the client. The bus looked healthy and
// carried nothing.
// ════════════════════════════════════════════════════════════════════════════

function captureConsole(): { lines: string[]; restore: () => void } {
  const lines: string[] = [];
  const origErr = console.error;
  const origLog = console.log;
  const cap = (...a: unknown[]): void => { lines.push(a.map(String).join(' ')); };
  console.error = cap as typeof console.error;
  console.log = cap as typeof console.log;
  return { lines, restore: () => { console.error = origErr; console.log = origLog; } };
}

/** The captured lines that are THIS event, parsed. Anything else is noise. */
function eventsNamed(lines: string[], evt: string): Record<string, unknown>[] {
  return lines.flatMap(l => {
    try {
      const o = JSON.parse(l) as Record<string, unknown>;
      return o?.evt === evt ? [o] : [];
    } catch { return []; }
  });
}

describe('border: link state is logged on TRANSITIONS, and the gauge follows it', () => {
  it('an unreachable peering says so ONCE, names the cause, and reads DOWN', async () => {
    insertOutboundPeer(db, {
      alias: 'deadpeer', url: 'ws://127.0.0.1:9', token: 'SUPER-SECRET-TOKEN',
      assigned_alias: 'us', kinds: '["direct"]', rate_per_min: 600, created_at: Date.now(),
    });

    const cap = captureConsole();
    let border: ReturnType<typeof startBorder> | undefined;
    try {
      border = startBorder(db, new Map<string, WebSocket>());
      await new Promise(r => setTimeout(r, 1200));
    } finally { cap.restore(); }

    const down = eventsNamed(cap.lines, 'border.link_down');
    // ONE line, and this window is long enough to prove it is a collapse
    // rather than a single event: a failed attempt emits BOTH 'error' and
    // 'disconnect', and the SDK retries at 500ms — measured at 2 errors + 2
    // disconnects in 1200ms. A line per event would be ~5.7k/day per broken
    // peering once the backoff reaches its 30s floor.
    expect(down.length).toBe(1);
    expect(down[0]!.alias).toBe('deadpeer');
    // It must name the CAUSE. `String()` on what the socket delivers is the
    // literal "[object ErrorEvent]" — a line that says a peering is down and
    // cannot say why is the same silence one indirection along.
    expect(String(down[0]!.error)).not.toContain('[object');
    expect(String(down[0]!.error)).toContain('127.0.0.1:9');
    // C7: this forwarder is holding the token. The log is not.
    expect(cap.lines.join('\n')).not.toContain('SUPER-SECRET-TOKEN');
    // #108's gauge, whose stated purpose is the alert "this peering went to
    // 0". Read BEFORE stopAll, which would make 0 true for a different reason.
    expect(forwarders.get('deadpeer')!.connected).toBe(false);
    border?.stopAll();
  }, 20_000);
});

// ════════════════════════════════════════════════════════════════════════════
// Two real servers in one process. A stub PeerClient would prove the
// forwarder's bookkeeping and nothing about the wire; these drive B's actual
// WS server, so the relay is refused or accepted by the code that ships.
// ════════════════════════════════════════════════════════════════════════════

describe('F2b: end to end over two servers', () => {
  let bDb: Database;
  let bHandle: Awaited<ReturnType<typeof startWsServer>>;
  let bPort: number;
  let border: ReturnType<typeof startBorder>;

  beforeEach(async () => {
    bDb = openDb(':memory:');
    // A free port of the system's choosing: one picked here can be in use.
    bHandle = await startWsServer(0, bDb, 10_485_760, mkdtempSync(join(tmpdir(), 'mesh-f2b-')));
    bPort = bHandle.address().port;
    // B's side: an inbound peering for A, and a local recipient with an edge.
    registerAgent(bDb, { id: 'bob', token_hash: 'b'.repeat(64), hostname: 'h' });
    upsertPeer(bDb, {
      alias: 'ourmesh', token_hash: hashToken('PEER-TOKEN'), minted_by_key: 'k',
      kinds: '["direct"]', rate_per_min: 600,
    });
    aclGrant(bDb, 'ourmesh:sender', 'bob', 'admin');
  });
  afterEach(async () => {
    border?.stopAll();
    await bHandle.shutdown().catch(() => {});
    bDb.close();
  });

  function outboundToB(alias = 'far', rate = 600): void {
    insertOutboundPeer(db, {
      alias, url: `ws://127.0.0.1:${bPort}`, token: 'PEER-TOKEN',
      assigned_alias: 'ourmesh', kinds: '["direct"]', rate_per_min: rate, created_at: Date.now(),
    });
    aclGrant(db, 'sender', `${alias}:bob`, 'admin');
  }
  const wait = (ms: number) => new Promise(r => setTimeout(r, ms));

  it('relays a queued row and sets delivered_at ONLY on the peer ack', async () => {
    outboundToB();
    routeDirect(db, new Map(), 'sender', {
      type: 'send', msg_id: 'e2e-1', to: 'far:bob', payload: 'hello', content_type: 'text/plain',
    } as never);
    // Queued, not delivered — acceptance meant "queued for the border" (D8).
    expect(getMessage(db, 'e2e-1')!.delivered_at).toBeNull();

    border = startBorder(db, new Map<string, WebSocket>());
    await wait(900);

    expect(getMessage(db, 'e2e-1')!.delivered_at).not.toBeNull();
    // It arrived at B with the FQ sender, and B stored it for its local agent.
    const arrived = bDb.prepare('SELECT from_agent, to_agent FROM messages').all() as
      { from_agent: string; to_agent: string }[];
    expect(arrived.length).toBe(1);
    expect(arrived[0]!.from_agent).toBe('ourmesh:sender');
    expect(arrived[0]!.to_agent).toBe('bob');
  }, 20_000);

  it('a row with NO edge at B is refused permanently — failed_code, not a retry loop', async () => {
    outboundToB();
    // Remove B's inbound edge so the relay is refused on arrival.
    bDb.prepare('DELETE FROM acl').run();
    routeDirect(db, new Map(), 'sender', {
      type: 'send', msg_id: 'e2e-refused', to: 'far:bob', payload: 'p', content_type: 'text/plain',
    } as never);

    border = startBorder(db, new Map<string, WebSocket>());
    await wait(900);

    const row = getMessage(db, 'e2e-refused')!;
    expect(row.failed_code).toBe('RELAY_REFUSED');
    expect(row.delivered_at).toBeNull();
    // No longer pending: a permanent refusal is an outcome, not a pause.
    expect(countPendingMessages(db)).toBe(0);
  }, 20_000);

  it('a backlog drains without tripping the receiver — ZERO rate limits', async () => {
    // Sender-side pacing exists so we do not arrive at the receiver's limit and
    // get refused: the refusal costs a round trip AND counts against the
    // receiver's bucket, so being told to slow down is strictly worse than
    // having slowed down.
    outboundToB('far', 600);
    for (let i = 0; i < 120; i++) {
      routeDirect(db, new Map(), 'sender', {
        type: 'send', msg_id: `backlog-${i}`, to: 'far:bob', payload: 'p', content_type: 'text/plain',
      } as never);
    }

    border = startBorder(db, new Map<string, WebSocket>());
    await wait(1500);

    const metrics = renderMetrics(db);
    expect(metrics).not.toContain('outcome="rate_limited"');
    // And it made real progress rather than stalling.
    expect(countPendingMessages(db)).toBeLessThan(120);
  }, 20_000);

  it('a peering DOWN queues, and the row survives to be drained later', async () => {
    // Down is not revoked: the rows must survive, because the peering is
    // expected to come back.
    insertOutboundPeer(db, {
      alias: 'downp', url: 'ws://127.0.0.1:1', token: 'T',
      assigned_alias: 'ourmesh', kinds: '["direct"]', rate_per_min: 600, created_at: Date.now(),
    });
    aclGrant(db, 'sender', 'downp:bob', 'admin');
    routeDirect(db, new Map(), 'sender', {
      type: 'send', msg_id: 'down-1', to: 'downp:bob', payload: 'p', content_type: 'text/plain',
    } as never);

    border = startBorder(db, new Map<string, WebSocket>());
    await wait(700);

    expect(getMessage(db, 'down-1')!.delivered_at).toBeNull();
    expect(getMessage(db, 'down-1')!.failed_code).toBeNull();
    expect(countPendingMessages(db)).toBe(1);
  }, 20_000);

  it('receiver-side revocation ENDS the peering — no reconnect loop', async () => {
    // §5.6: AUTH_FAILED is fatal precisely because it will not recover
    // unaided. The rows are undeliverable from that instant, and this is the
    // door where nobody typed a command.
    outboundToB();
    routeDirect(db, new Map(), 'sender', {
      type: 'send', msg_id: 'rev-1', to: 'far:bob', payload: 'p', content_type: 'text/plain',
    } as never);
    // B revokes us between queueing and connecting.
    bDb.prepare('UPDATE peers SET disabled = 1 WHERE alias = ?').run('ourmesh');

    border = startBorder(db, new Map<string, WebSocket>());
    await wait(1200);

    expect(getOutboundPeer(db, 'far')?.enabled).toBe(0);
    expect(countPendingMessages(db)).toBe(0);      // rows expired by endOutboundPeering
    expect(aclCheck(db, 'sender', 'far:bob')).toBe(false);   // outbound edges gone
  }, 20_000);

  it('a peering that comes up says so ONCE and reads UP', async () => {
    outboundToB();
    const cap = captureConsole();
    try {
      border = startBorder(db, new Map<string, WebSocket>());
      await wait(900);
    } finally { cap.restore(); }

    const up = eventsNamed(cap.lines, 'border.link_up');
    expect(up.length).toBe(1);
    expect(up[0]!.alias).toBe('far');
    expect(forwarders.get('far')!.connected).toBe(true);
    // A healthy link reports nothing else. Without the transition guard the
    // reconnects would make this a log of attempts.
    expect(eventsNamed(cap.lines, 'border.link_down').length).toBe(0);
  }, 20_000);

  it('a REVOKED peering logs the revocation and NOT a link failure — one event, one line', async () => {
    insertOutboundPeer(db, {
      alias: 'far', url: `ws://127.0.0.1:${bPort}`, token: 'WRONG-TOKEN',
      assigned_alias: 'ourmesh', kinds: '["direct"]', rate_per_min: 600, created_at: Date.now(),
    });
    const cap = captureConsole();
    try {
      border = startBorder(db, new Map<string, WebSocket>());
      await wait(900);
    } finally { cap.restore(); }

    // AUTH_FAILED is fatal: onFatal logs it, disables the peering and stops the
    // forwarder — and the stop closes the socket, which fires 'disconnect'.
    // A link_down here would be a second line about a failure already named,
    // and it would say "connection closed" where the truth is "revoked".
    expect(eventsNamed(cap.lines, 'outbound_peering.revoked_by_receiver').length).toBe(1);
    expect(eventsNamed(cap.lines, 'border.link_down').length).toBe(0);
    expect(getOutboundPeer(db, 'far')?.enabled).toBe(0);
    // And a peering the far side refuses does not read UP.
    expect(forwarders.get('far')!.connected).toBe(false);
  }, 20_000);
});

// ════════════════════════════════════════════════════════════════════════════
// Hardening items (a)-(g)
// ════════════════════════════════════════════════════════════════════════════

describe('F2b (b): ttl is clamped on BOTH branches and negatives are refused', () => {
  it('sender side: an enormous ttl is clamped to MAX_TTL_MS, a negative is refused', () => {
    peering('far');
    aclGrant(db, 'sender', 'far:them', 'admin');

    routeDirect(db, new Map(), 'sender', {
      type: 'send', msg_id: 'huge', to: 'far:them', payload: 'p',
      content_type: 'text/plain', ttl_ms: 999_999_999_999,
    } as never);
    const row = getMessage(db, 'huge')!;
    // Clamped, not honoured: past the dedupe window the forwarder expires the
    // row anyway, so a longer ttl promises storage the system will not keep.
    expect(row.expires_at! - row.sent_at).toBeLessThanOrEqual(MAX_TTL_MS);

    const neg = routeDirect(db, new Map(), 'sender', {
      type: 'send', msg_id: 'neg', to: 'far:them', payload: 'p',
      content_type: 'text/plain', ttl_ms: -5,
    } as never);
    // REFUSED, not clamped to 0 — 0 already means ephemeral here, so mapping a
    // malformed value onto it would turn a bad frame into a different valid
    // request.
    expect(neg.ok).toBe(false);
    expect(getMessage(db, 'neg')).toBeNull();
  });

  it('receiver side: a peer relay with a negative ttl is RELAY_REFUSED', () => {
    registerAgent(db, { id: 'local-x', token_hash: 'c'.repeat(64), hostname: 'h' });
    upsertPeer(db, {
      alias: 'inbound', token_hash: hashToken('t'), minted_by_key: 'k',
      kinds: '["direct"]', rate_per_min: 600,
    });
    aclGrant(db, 'inbound:them', 'local-x', 'admin');

    const r = routeRelay(db, new Map(), getPeerByAlias(db, 'inbound')!, {
      type: 'relay', msg_id: 'r-neg', kind: 'direct',
      from: 'them', to: 'local-x', payload: 'p', ttl_ms: -1,
    });
    expect(r.ok).toBe(false);
  });
});

describe('F2b (a): a remote refusal cannot permanently slow us down', () => {
  it('the refill rate RECOVERS after a successful ack — asserted by throughput', () => {
    // Asserted by the QUESTION the system asks — how much may we send in the
    // next drain — rather than by reading the private field. A restore that
    // set the field without affecting pacing would pass a field read.
    //
    // Halving alone is a ONE-WAY RATCHET the far side controls: 600 -> 300 ->
    // ... -> 2, and it survives reconnect because MeshClient reconnects
    // internally so the constructor never re-runs. Restore-on-ack is the only
    // path back.
    const f = new Forwarder(db, {
      alias: 'far', url: 'ws://127.0.0.1:7300', token: 'T', assigned_alias: 'us',
      kinds: '["direct"]', rate_per_min: 600, enabled: 1, created_at: Date.now(), last_alive: null,
    }, new Map<string, WebSocket>());

    const probe = f as unknown as {
      refillPerMin: number;
      onSendError(row: { id: string }, err: { code?: string }): void;
      backoff: number;
    };

    peering('far');
    aclGrant(db, 'sender', 'far:them', 'admin');
    for (let i = 0; i < 3; i++) probe.onSendError({ id: `x${i}` }, { code: 'RATE_LIMITED' });
    expect(probe.refillPerMin).toBe(75);          // 600 -> 300 -> 150 -> 75

    // Now drive the REAL ack path — the same method the relay resolution
    // calls. Setting the field by hand here would have proved nothing about
    // whether an ack restores it.
    queue('far', 'acked');
    (f as unknown as { onSendAck(row: { id: string }): void })
      .onSendAck({ id: 'acked' });

    expect(probe.refillPerMin).toBe(600);
    expect(probe.backoff).toBe(1_000);   // BACKOFF_MIN_MS
    f.stop();
  });
});

describe('F2b (d)+(g): ONE url predicate, ws:// only for loopback', () => {
  it('accepts wss anywhere and ws only on loopback', () => {
    expect(validateOutboundPeerUrl('wss://far.example:7300').ok).toBe(true);
    expect(validateOutboundPeerUrl('ws://127.0.0.1:7300').ok).toBe(true);
    expect(validateOutboundPeerUrl('ws://localhost:7300').ok).toBe(true);
    // Plaintext to a remote host would put outbound_peers.token — a live
    // credential — on the wire on every reconnect.
    expect(validateOutboundPeerUrl('ws://far.example:7300').ok).toBe(false);
    expect(validateOutboundPeerUrl('http://far.example').ok).toBe(false);
    expect(validateOutboundPeerUrl('not a url').ok).toBe(false);
  });

  it('certificate verification is never disabled — source scan', () => {
    // The usual way this rule dies is one { rejectUnauthorized: false } added
    // to make a staging box work. A source scan is the only thing that catches
    // an option nobody's test exercises.
    const root = join(import.meta.dir, '..', '..');
    const files = [...sourceFiles(join(root, 'client', 'src')), join(root, 'server', 'border.ts')];
    for (const f of files) {
      expect(readFileSync(f, 'utf8')).not.toContain('rejectUnauthorized');
    }
  });
});

describe('F2b (c): the frame-size option agrees with the enforced limit', () => {
  it('maxPayload is the POST-AUTH frame limit — the value the R-69 guard enforces', async () => {
    // This test used to claim maxPayload "drops oversize frames before the
    // parser". It never did on Bun: the ws shim stores the option and never
    // passes it on (R-69, measured). The enforcement is now the size check in
    // the message handler, tested BEHAVIOURALLY in r69-frame-guard.test.ts.
    // What is left to pin here is that the option is not a different number:
    // on a runtime that honours it, 1.1 MB would refuse every file_send above
    // ~800 KB, and every heavily JSON-escaped 1 MiB message.
    const d = openDb(':memory:');
    const h = await startWsServer(0, d, 10_485_760, mkdtempSync(join(tmpdir(), 'mesh-mp-')));
    try {
      expect((h.wss as unknown as { options: { maxPayload: number } }).options.maxPayload).toBe(postAuthFrameMax(10_485_760));
      expect(postAuthFrameMax(10_485_760)).toBeGreaterThan(4 * Math.ceil(10_485_760 / 3));   // a full base64 file fits
      expect(postAuthFrameMax(1)).toBe(6 * 1_048_576 + 64 * 1024);                          // never below an escaped 1 MiB payload
    } finally {
      await h.shutdown().catch(() => {});
      d.close();
    }
  }, 20_000);
});

