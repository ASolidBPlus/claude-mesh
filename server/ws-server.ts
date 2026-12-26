import { WebSocketServer, WebSocket } from 'ws';
import { Database } from 'bun:sqlite';
import * as http from 'http';
import * as https from 'https';
import * as net from 'net';
import { ALIAS_SUFFIX_RE, getAgentById, setOnline, clearAllOnline, getPeerByAlias, touchPeer, touchAgent, touchAlive, touchResponded, getPendingMessages, markAcked, listAclPeers, insertReminder, listAgentReminders, getReminder, cancelReminder as dbCancelReminder, listAgents, isObserver, markTlsSeen, isTlsLatched, recordAgentConnection, setAgentStatus, clearAgentStatusIfSet, AGENT_STATUSES, type AgentStatus } from './db.ts';
import { validateToken } from './auth.ts';
import { PEER_PROTOCOL_VERSION } from './wire-version.ts';  // #131: via the tiny module, never cross-package from here
import { parseDuration } from './duration.ts';
import { cronValidate, cronNext, tzValidate, cronNextTz, isBareIso, bareIsoToUtc } from './cron.ts';
import {
  routeDirect, routeRelay, drainQueue, SendFrame,
  routePublish, routeSubscribe, routeUnsubscribe,
  routeFile, drainFileQueue, FileSendFrame,
  PublishFrame, SubscribeFrame, UnsubscribeFrame,
} from './router.ts';
import { incMsgStatus, incReceived, incBytes } from './metrics.ts';
import type { ServerTls } from './tls-config.ts';
import { recordCaller, normaliseIp } from './connections.ts';
import { PEER_REGISTER_ROUTE, FILE_ROUTE, MESSAGES_ROUTE, serveRoute, noteTokenRequest } from './http-admin.ts';
import { routeLabel } from './admin-ctx.ts';
import { STATIC_ONLY, authenticateAgentCredential, authenticateJwt, isOidcToken, subRefusal, type AgentAuthResult, type TokenAuth } from './token-auth.ts';

/** F1a (§5.1): the only inbound peer protocol this mesh speaks. A version is a
 *  property of a LIVE CONNECTION, never of a stored row (D7) — which is why it
 *  is checked at auth and not persisted on `peers`.
 *
 *  F2b: re-exported, not redefined. The definition is in the wire module
 *  (client/src/protocol.ts) because all three readers must agree by
 *  construction; keeping a copy here is exactly what let registration advertise
 *  a version auth rejected. */
export { PEER_PROTOCOL_VERSION };

export interface WsServerHandle {
  wss: WebSocketServer;
  agentIndex: Map<string, WebSocket>;
  /** F1a: alias -> the peer mesh's live socket. Separate from agentIndex on
   *  purpose: a peer is not an agent, and merging them would let one lookup
   *  return something with the other's semantics. */
  peerIndex: Map<string, WebSocket>;
  observerIndex: Map<string, WebSocket>;
  /** R-65: the first listener's address (the plaintext one when there is
   *  one). The WebSocketServer has no address of its own any more: it is fed
   *  by every listener (`noServer`). */
  address(): net.AddressInfo;
  /** R-65: every listener, by name. */
  listeners: { name: 'ws' | 'ws_tls'; scheme: 'ws' | 'wss'; server: http.Server }[];
  shutdown(): Promise<void>;
}

interface ConnState {
  ws: WebSocket;
  agentId: string | null;
  /** F1a: set iff this socket authenticated as a PEER MESH. Mutually exclusive
   *  with agentId by construction — the credential decides which, and #98's
   *  collision gates guarantee an alias and an agent id cannot coincide. */
  peerAlias: string | null;
  authed: boolean;
  /** R-65: the socket arrived on a TLS listener. Fixed at accept time from the
   *  listener it came through — never from anything the client says. */
  tls: boolean;
  /** R-65 M4: the TCP peer address, from the socket — never a header. Behind a
   *  proxy this is the proxy, which is the honest answer. */
  srcIp: string | null;
  /** R-335: the auth frame listed the `ack` capability, so this client acks
   *  each deliver frame after handling it and gets unacked rows again on its
   *  next login. Set at auth, never changed. */
  ackCapable: boolean;
  /** R-377: the agent row this session authenticated as (its token's owner).
   *  For a plain session it equals agentId; for an alias session agentId is
   *  the alias address `identity+suffix`. */
  identity: string | null;
  /** R-377: the alias address, or null for a plain session. */
  alias: string | null;
  /** R-406: `Authorization: Bearer` on the WebSocket upgrade, if any. Used
   *  only when the auth frame carries no token of its own. */
  upgradeBearer: string | null;
  /** R-406: closes the session at its access token's `exp`. */
  expiryTimer: ReturnType<typeof setTimeout> | null;
  /** R-406: the session's access-token `exp` (unix seconds), or null for a
   *  static-token session. Moves only on a successful re-auth. */
  tokenExp: number | null;
  /** R-723: the issuer whose token opened the session; null when it wasn't an OIDC one. */
  tokenIssuer: string | null;
}

/** R-335: how long after its first delivery an unacked row may be sent again
 *  to an ack-capable login. The bound for rows with no TTL (reminders, ttl:null
 *  sends), which would otherwise be redelivered forever. */
export const DEFAULT_REDELIVERY_WINDOW_MS = 3_600_000;

/** R-335: the auth frame's optional `capabilities`. The SHAPE is checked (an
 *  array of at most 16 non-empty strings of at most 64 characters) and names
 *  are not: a name this server doesn't know is ignored, so a newer client can
 *  list capabilities an older server lacks. Absent = no capabilities. */
function parseCapabilities(raw: unknown): string[] | null {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 16) return null;
  for (const c of raw) {
    if (typeof c !== 'string' || c.length === 0 || c.length > 64) return null;
  }
  return raw as string[];
}

/** The admin routes the WS listener also serves to an agent holding its own
 *  token (R-267 files, R-318 message history). The admin token is never
 *  accepted on this door. */
const AGENT_DOOR_ROUTES = [FILE_ROUTE, MESSAGES_ROUTE] as const;

interface PresenceState {
  pendingOfflineTimer: ReturnType<typeof setTimeout> | null; // armed offline-broadcast timer, or null
  onlineBroadcast: boolean; // true while peers currently believe this agent is online
}

// ──────────────────────────────────────────────────────────────────────────
// Post-auth frame dispatch
//
// Each post-auth frame type is a named handler taking a single FrameCtx; the
// POST_AUTH_HANDLERS map (frame type -> handler) replaces what was a 13-arm
// inline `if (frameType === 'x') {...}` chain, so static analysis sees the
// handlers as symbols and the dispatch as explicit map edges. Frame types are
// mutually-exclusive exact strings (no precedence/overlap), so an O(1) map is
// the natural structure. A non-string / unknown `type` falls through to the
// NOT_IMPLEMENTED error at the dispatch site, exactly as the if-chain did.
//
// Handlers run only post-auth, so `state.agentId` is non-null (the `!`
// assertions are preserved from the original inline blocks). All handlers are
// synchronous — there is no `await` in the dispatch path.
// ──────────────────────────────────────────────────────────────────────────

interface FrameCtx {
  ws: WebSocket;
  state: ConnState;
  db: Database;
  frame: Record<string, unknown>;
  parsed: unknown;
  agentIndex: Map<string, WebSocket>;
  observerIndex: Map<string, WebSocket>;
  maxFileBytes: number;
  filesDir: string;
}

/**
 * #143 — what the auth frame needs from the connection scope. Every field is a
 * LIVE reference (the maps are the server's own, not copies) and
 * `broadcastStatus` is the closure defined in startWsServer — passing a
 * snapshot of any of them would be the silent way to break this.
 */
interface AuthCtx {
  ws: WebSocket;
  state: ConnState;
  db: Database;
  frame: Record<string, unknown>;
  parsed: unknown;
  agentIndex: Map<string, WebSocket>;
  peerIndex: Map<string, WebSocket>;
  observerIndex: Map<string, WebSocket>;
  presenceState: Map<string, PresenceState>;
  broadcastStatus: (agentId: string, online: boolean, lastSeen: number, excludeWs: WebSocket | null) => void;
  /** R-65: true only when TLS runs BESIDE plaintext (side-by-side mode). */
  latchOnTls: boolean;
  redeliveryWindowMs: number;
  /** R-406: false when MESH_STATIC_TOKENS=off. */
  staticTokens: boolean;
  /** R-406: present when the credential was an OIDC access token, already
   *  verified (or refused) before this ran. */
  oidc?: AgentAuthResult;
}

/**
 * #143 — THE AUTH FRAME, lifted out of the connection callback verbatim.
 *
 * It was 312 lines inside a 567-line closure, and the reasoning in it is
 * load-bearing (C9 refusal folding, D11 ordering, #92 displacement), so it
 * moves WITH its comments and without a word changed.
 *
 * WHAT THE MOVE CHANGES, and it is the point: the two `return`s that ended
 * the peer and agent arms used to mean "stop handling this message", and
 * each was the only thing standing between a completed auth and the
 * post-auth dispatch. They now mean "leave this function", and the ONE
 * `return` at the call site carries what both used to. One site instead of
 * two is the safer shape — but only because the characterisation tests
 * added before this cut pin what those returns do, from the outside.
 *
 * The pre-auth guard (`messageHandled`, `clearTimeout(authTimer)`) stays at
 * the call site DELIBERATELY: it is about the socket's message stream, not
 * about the auth frame, and moving it would put the timer's lifetime in a
 * function that has no other reason to know about it.
 */
/**
 * R-65 M4 — ONE line per agent auth outcome, success and refusal alike:
 * `agent.auth` (or `observer.auth` for an observer) with the socket's src_ip
 * and the listener's scheme. The reason for a refusal is log-only; the wire
 * keeps its uniform answer (C9). The claimed id is capped: an unauthenticated
 * caller chooses it.
 */
function logAuth(db: Database, state: ConnState, agentId: string | null, fields: Record<string, unknown>): void {
  let observer = false;
  if (agentId !== null) {
    try { observer = isObserver(db, agentId); } catch (_) { /* logging never breaks auth */ }
  }
  console.log(JSON.stringify({
    evt: observer ? 'observer.auth' : 'agent.auth',
    agent_id: agentId === null ? null : agentId.slice(0, 128),
    src_ip: state.srcIp,
    tls: state.tls,
    ...fields,
    at: Date.now(),
  }));
}

function handleAuthFrame(ctx: AuthCtx): void {
  const { ws, state, db, frame, parsed, agentIndex, peerIndex, observerIndex, presenceState, broadcastStatus, latchOnTls, redeliveryWindowMs, staticTokens, oidc } = ctx;

  if (typeof parsed !== 'object' || parsed === null || frame.type !== 'auth') {
    try {
      ws.send(JSON.stringify({ type: 'error', code: 'AUTH_REQUIRED', message: 'first frame must be auth' }));
    } catch (_) { /* ignore */ }
    ws.close(1008, 'auth required');
    return;
  }

  // Auth frame handling
  const agentId = frame.agent_id;
  // R-406: an OIDC login may carry its token on the upgrade instead.
  const token = oidc !== undefined && frame.token === undefined ? '' : frame.token;

  if (typeof agentId !== 'string' || typeof token !== 'string') {
    // Logged BEFORE the send, so a socket that is already gone cannot skip it.
    logAuth(db, state, typeof agentId === 'string' ? agentId : null, { refused: 'malformed' });
    try {
      ws.send(JSON.stringify({ type: 'error', code: 'AUTH_FAILED', message: 'missing agent_id or token' }));
    } catch (_) { /* ignore */ }
    ws.close(1008, 'auth failed');
    return;
  }

  // R-335: an own-input refusal like the one above, so it says what was wrong
  // with what the caller sent and nothing about what exists here.
  const capabilities = parseCapabilities(frame.capabilities);
  if (capabilities === null) {
    logAuth(db, state, agentId, { refused: 'malformed_capabilities' });
    try {
      ws.send(JSON.stringify({ type: 'error', code: 'AUTH_FAILED', message: 'malformed capabilities (expected an array of up to 16 short strings)' }));
    } catch (_) { /* ignore */ }
    ws.close(1008, 'auth failed');
    return;
  }

  // R-377: an alias session, `<agent_id>+<alias>`, logged in with agent_id's
  // own token. Checked here as an own-input refusal, like the two above.
  const aliasRaw = frame.alias;
  if (aliasRaw !== undefined && (typeof aliasRaw !== 'string' || !ALIAS_SUFFIX_RE.test(aliasRaw))) {
    logAuth(db, state, agentId, { refused: 'malformed_alias' });
    try {
      ws.send(JSON.stringify({ type: 'error', code: 'AUTH_FAILED', message: 'malformed alias (expected 1-64 characters of A-Z a-z 0-9 _ . -)' }));
    } catch (_) { /* ignore */ }
    ws.close(1008, 'auth failed');
    return;
  }
  const aliasSuffix: string | null = aliasRaw === undefined ? null : aliasRaw;

  // ── F1a (§5.1): PEER AUTH ──────────────────────────────────
  //
  // THE DISCRIMINATOR IS THE CREDENTIAL, NEVER THE CLIENT'S FIELD.
  // A socket is a peer because its token authenticates against
  // peers.token_hash, and an agent because it authenticates against
  // agents.token_hash. `protocol` is validated only AFTER a peer
  // credential has matched, and is never consulted to decide which
  // table to try — otherwise a client could choose its own semantics
  // by setting a field, which is the whole class of bug that "trust
  // the credential, not the claim" exists to prevent.
  //
  // TABLES READ HERE: `peers` (this lookup) and `agents` (below).
  // The union is total for an authenticating id because #98's three
  // collision gates guarantee an alias and an agent id can never
  // coincide — so the alias-keyed lookup IS the credential lookup,
  // and there is no id for which both or neither could match.
  // R-406: an OIDC access token names an AGENT identity, never a peer.
  const peerRow = oidc !== undefined ? null : getPeerByAlias(db, agentId);
  if (peerRow !== null) {
    // ONE refusal for every peer-reachable failure, and it is
    // `unknown agent` — what a stranger already sees.
    //
    // Measured before choosing it. The three outcomes a prober can
    // reach are: nonexistent alias, real alias + wrong token, and
    // disabled alias + right token. Any message that differs between
    // them is an oracle:
    //   - a distinct DISABLED message tells a revoked peer that its
    //     key was revoked rather than mistyped (this was the bug —
    //     `invalid token` vs `unknown agent`, reproduced);
    //   - making all three `invalid token` would instead separate a
    //     real-alias-wrong-token from a nonexistent alias, trading a
    //     revocation oracle for an ALIAS-EXISTENCE one.
    // `unknown agent` is the only choice that adds no signal on
    // either axis, because it is already the answer to "who?".
    //
    // Handled INSIDE this branch rather than falling through to the
    // agent path. The fall-through produced the right string only
    // because #98's collision gates make an alias-shaped agent id
    // impossible — correct by a distant invariant is not the same as
    // correct, and this is a refusal path where that distinction is
    // the whole point.
    // FOLDED PER C9: disabled and wrong-token are one refusal.
    if (peerRow.disabled === 1 || !validateToken(token, peerRow.token_hash)) {
      try {
        ws.send(JSON.stringify({ type: 'error', code: 'AUTH_FAILED', message: 'unknown agent' }));
      } catch (_) { /* ignore */ }
      ws.close(1008, 'auth failed');
      return;
    }

    // (b) protocol AFTER the credential matched — ORDERED PER C9.
    // Cheap-checks-first is faster and tidier and would leak: a
    // protocol answer before the credential tells an unauthenticated
    // caller that the alias exists.
    const claimed = (frame as { protocol?: unknown }).protocol;
    if (claimed !== PEER_PROTOCOL_VERSION) {
      console.warn(JSON.stringify({
        evt: 'peer.protocol_mismatch', alias: agentId,
        claimed: claimed ?? null, supported: PEER_PROTOCOL_VERSION, at: Date.now(),
      }));
      try {
        ws.send(JSON.stringify({
          type: 'error', code: 'PROTOCOL_MISMATCH',
          message: `unsupported protocol; this mesh speaks ${PEER_PROTOCOL_VERSION}`,
        }));
      } catch (_) { /* ignore */ }
      ws.close(1008, 'protocol mismatch');
      return;
    }

    // (c) peer connection state. agentId stays NULL — a peer is not
    // an agent, and every agent-shaped path keys off agentId.
    state.authed = true;
    state.peerAlias = agentId;
    // NO auth-timer clear here. It used to sit on this line and it was a no-op:
    // the ONE caller clears the timer before dispatching into this function, so
    // this ran on an already-cleared timer. Measured before removing it — the
    // review-suggested black-box test (peer auth, wait past the 5 s timeout,
    // assert the socket lives) passes identically with and without the line,
    // because the property is defended twice over: the call-site clear AND the
    // timer callback's own `!state.authed` guard. A line no test can see is a
    // line no test should be written to freeze.
    //
    // What makes that safe is the call site, not this comment: the timer is
    // cleared on every path into here, pinned by the one-call-site test in
    // auth-seam.test.ts.

    // NEWER WINS (D11). ORDER IS LOAD-BEARING: index the new socket
    // FIRST, then close the old one.
    //
    // Measured, because the obvious order is wrong: closing first
    // fires the old socket's close handler BEFORE the set, at which
    // point the old socket is still the indexed one — so the close
    // path's identity guard passes, deletes, and the set immediately
    // re-adds. The guard becomes INERT, and a mutant removing it
    // survives (it did). Indexing first means the guard is doing real
    // work on the common path: the old socket sees that it is no
    // longer indexed and leaves the new one alone.
    //
    // It is also the order that survives the case the guard exists
    // for — a peer reconnecting because its old socket died, where
    // the dead socket's close event can arrive AFTER the new one has
    // authenticated and indexed.
    //
    // #105: NO BEHAVIOURAL TEST DISTINGUISHES THE TWO ORDERS.
    // Measured — inverted order WITH the guard is 646/0, identical to
    // what ships. THIS COMMENT IS THE CONTROL. The verification
    // procedure is the 2x2 mutation, order x guard: only the cell
    // with close-then-index AND no guard misbehaves, so neither
    // single mutant catches a regression here. A refactor that
    // restores close-then-index silently RE-INERTS the guard, with
    // every test still green.
    const existing = peerIndex.get(agentId);
    peerIndex.set(agentId, ws);
    if (existing !== undefined && existing !== ws) {
      try {
        existing.send(JSON.stringify({
          type: 'error', code: 'PEER_REPLACED',
          message: 'another socket authenticated for this alias',
        }));
      } catch (_) { /* ignore */ }
      try { existing.close(1008, 'peer replaced'); } catch (_) { /* ignore */ }
    }
    touchPeer(db, agentId);

    console.log(JSON.stringify({ evt: 'peer.connected', alias: agentId, at: Date.now() }));

    // (e) peer auth_ok: no queue fields — a peer has no mailbox here.
    try {
      ws.send(JSON.stringify({ type: 'auth_ok', peer: agentId, protocol: PEER_PROTOCOL_VERSION }));
    } catch (_) { /* ignore */ }

    // EXPLICIT EARLY RETURN. The agent post-auth block below uses the
    // LOCAL agentId variable and is not guarded by state.agentId, so
    // falling through would run setOnline / agentIndex.set / pending
    // drains / broadcastStatus for an id that names no agent.
    return;
  }

  // R-406: the credential's own verdict, before the frame's name is used. An
  // OIDC token was verified before this ran (its refusal reason is logged);
  // it names one identity, and the frame's agent_id must be that identity
  // (an alias is then `<identity>+<alias>`, as always). With
  // MESH_STATIC_TOKENS=off a static token is refused here. Every refusal is
  // the uniform AUTH_FAILED body; the reason goes to the log only, never the
  // token.
  const credentialRefusal = oidc !== undefined
    ? (!oidc.ok ? `oidc_${oidc.reason.toLowerCase()}` : oidc.agentId !== agentId ? 'oidc_identity_mismatch' : null)
    : (!staticTokens ? 'static_tokens_off' : null);
  if (credentialRefusal !== null) {
    logAuth(db, state, agentId, { refused: credentialRefusal, ...(oidc !== undefined ? { identity: oidc.ok ? oidc.agentId : oidc.claimed, issuer: oidc.issuer ?? null } : {}) });
    try {
      ws.send(JSON.stringify({ type: 'error', code: 'AUTH_FAILED', message: 'unknown agent' }));
    } catch (_) { /* ignore */ }
    ws.close(1008, 'auth failed');
    return;
  }

  const agent = getAgentById(db, agentId);
  if (agent === null) {
    logAuth(db, state, agentId, { refused: 'unknown_agent' });
    try {
      ws.send(JSON.stringify({ type: 'error', code: 'AUTH_FAILED', message: 'unknown agent' }));
    } catch (_) { /* ignore */ }
    ws.close(1008, 'auth failed');
    return;
  }

  // FOLDED PER C9 (#116). This said `invalid token` while an unknown
  // id six lines above says `unknown agent` — two answers to ONE
  // question ("may this caller in?"), which let an UNAUTHENTICATED
  // network caller enumerate agent ids by reading the difference.
  //
  // #104 folded the PEER path for exactly this and the agent path was
  // never folded, because the comparison that finds it is refusals
  // side by side, and #104 only put the PEER refusals side by side.
  //
  // The frame's own-input refusal above ('missing agent_id or token')
  // stays distinct: it answers a different question — what the caller
  // SENT — and reveals nothing about what exists here.
  if (oidc === undefined && !validateToken(token, agent.token_hash)) {
    logAuth(db, state, agentId, { refused: 'bad_token' });
    try {
      ws.send(JSON.stringify({ type: 'error', code: 'AUTH_FAILED', message: 'unknown agent' }));
    } catch (_) { /* ignore */ }
    ws.close(1008, 'auth failed');
    return;
  }

  // R-65 TLS LATCH — checked HERE: after the credential (so it answers only a
  // caller who already holds the token, and adds no oracle for one who does
  // not) and BEFORE setOnline and newer-wins below, so a refused plaintext
  // socket displaces nothing and changes no presence. The refusal is the
  // uniform AUTH_FAILED body; the reason goes to the log, not the wire.
  if (!state.tls && agent.tls_seen != null) {
    logAuth(db, state, agentId, { refused: 'tls_latched' });
    try {
      ws.send(JSON.stringify({ type: 'error', code: 'AUTH_FAILED', message: 'unknown agent' }));
    } catch (_) { /* ignore */ }
    ws.close(1008, 'auth failed');
    return;
  }
  // Recorded only where a plaintext WS listener exists BESIDE the TLS one.
  // On a #215 single-listener bus every auth is TLS and the admin listener is
  // plain, so latching there would refuse every agent's own /messages and
  // /files on the only HTTP door it has — the latch means "this agent has a
  // TLS path and must use it", which a compat bus cannot offer for HTTP.
  if (state.tls && latchOnTls) markTlsSeen(db, agentId);

  // R-377: the session's ADDRESS. Everything per-session below keys on it —
  // newer-wins, the queue, acks, the drain — so fred and fred+x hold separate
  // sessions and mailboxes, and a second login on the same alias displaces the
  // first. The credential, latch and connection report stay the row's
  // (`agentId`). Presence is the plain session's alone.
  const address = aliasSuffix === null ? agentId : `${agentId}+${aliasSuffix}`;
  const connectTime = Date.now();
  if (aliasSuffix === null) setOnline(db, agentId, true);

  state.authed = true;
  state.agentId = address;
  state.identity = agentId;
  state.alias = aliasSuffix === null ? null : address;
  state.ackCapable = capabilities.includes('ack');

  // #92 — NEWER WINS. A second successful auth for the same agent id
  // DISPLACES the first socket.
  //
  // Before this, agentIndex.set silently overwrote the entry while
  // the per-socket registry still held the first connection, authed,
  // carrying the same agentId: two live sockets for one identity.
  // Direct deliveries went to the newest via agentIndex, while the
  // orphaned first socket stayed a presence-broadcast candidate and
  // kept its authed state until it dropped on its own. Anything
  // iterating the registry saw a ghost.
  //
  // Displacing rather than refusing the second auth is the friendlier
  // half of the choice and matches what agentIndex already implied:
  // an agent reconnecting over a half-open socket (#67) must be able
  // to get back in, and refusing it would leave it locked out until
  // the heartbeat reaped a connection it cannot see.
  //
  // ORDER: index first, then close. The close is what makes the old
  // socket's own close handler run, and that handler deletes from
  // agentIndex only if the entry is still ITS socket — so setting the
  // new entry first is what stops the displaced socket's teardown
  // evicting the live one. Same shape as the peer path's D11.
  const displaced = agentIndex.get(address);
  agentIndex.set(address, ws);
  if (displaced !== undefined && displaced !== ws) {
    try {
      displaced.send(JSON.stringify({
        type: 'error', code: 'DISPLACED',
        message: 'displaced by a newer connection',
      }));
    } catch (_) { /* the socket may already be gone; displacement still stands */ }
    // A stated code, so the old client knows it was replaced rather
    // than dropped, and does not reconnect into a fight with itself.
    try { displaced.close(1008, 'displaced by a newer connection'); } catch (_) { /* ignore */ }
  }
  logAuth(db, state, agentId, { displaced: displaced !== undefined && displaced !== ws, ...(state.alias !== null ? { alias: state.alias } : {}), ...(oidc !== undefined ? { via: 'oidc', issuer: oidc.issuer ?? null } : {}) });
  // R-65 M6: the persisted per-agent report, and — for an observer — the
  // in-memory caller list too, which is where the operator looks for
  // non-agent callers.
  const scheme = state.tls ? 'wss' : 'ws';
  try {
    recordAgentConnection(db, agentId, scheme, state.srcIp);
    if (isObserver(db, agentId)) recordCaller(state.srcIp, 'observer', scheme);
  } catch (_) { /* the report never breaks auth */ }

  const pending = getPendingMessages(db, address);
  const queued = pending.length;

  // Count pending files without delivering yet (for auth_ok payload)
  const now = Date.now();
  const pendingFileRows = db.prepare(`
    SELECT COUNT(*) as cnt FROM files
    WHERE to_agent = ?
      AND delivered_at IS NULL
      AND (expires_at IS NULL OR expires_at >= ?)
  `).get(address, now) as { cnt: number };
  const queued_files = pendingFileRows.cnt;

  try {
    ws.send(JSON.stringify({ type: 'auth_ok', agent_id: address, queued, queued_files, ...(oidc?.ok === true && oidc.exp !== null ? { token_exp: oidc.exp } : {}) }));
  } catch (_) { /* ignore */ }
  drainQueue(db, address, ws, state.ackCapable ? Date.now() - redeliveryWindowMs : null);
  drainFileQueue(db, address, ws);

  // R-377: an alias session stops here. It neither announces nor changes
  // presence (fred online = the plain session), and it is never an observer.
  if (state.alias !== null) return;

  // Presence-debounce-aware online broadcast. Keys purely off
  // presenceState (NOT the ws object): `close` removes the old ws from
  // registry/agentIndex synchronously before any reconnect's auth runs
  // (single-threaded event loop), so a flap-back is detected here.
  const existing = presenceState.get(agentId);
  if (existing && existing.pendingOfflineTimer !== null) {
    // Flapped back inside the debounce window. Peers never saw offline
    // (timer hadn't fired). Cancel the pending offline AND suppress the
    // re-online broadcast — net zero churn. onlineBroadcast stays true.
    clearTimeout(existing.pendingOfflineTimer);
    existing.pendingOfflineTimer = null;
  } else if (existing && existing.onlineBroadcast) {
    // #152 — A DISPLACING AUTH IS NOT AN ARRIVAL.
    //
    // Reaching here means peers were told this agent is online and
    // have not been told otherwise: no offline was broadcast (that
    // deletes the state) and none is pending (that is the branch
    // above). The only way to auth into that is over a socket that
    // was already live for this id — a displacement — and the
    // displaced socket's own close correctly broadcasts nothing
    // (identity-guarded teardown, #92). Broadcasting online here put
    // an ARRIVAL WITH NO DEPARTURE on the presence stream.
    //
    // Direction was always safe: never an unpaired departure, no
    // reachable agent marked offline. The cost is to consumers that
    // count transitions or infer session boundaries from the stream
    // — mesh-chat's roster among them.
    //
    // KEYED ON PRESENCE, NOT ON THE SOCKET, and the reason needs no
    // prediction about future code. This branch suppresses a
    // broadcast because OBSERVERS ALREADY BELIEVE THIS AGENT IS
    // ONLINE — and `onlineBroadcast` IS that fact, the variable whose
    // meaning is the premise. The `displaced` local a few lines up is
    // EVIDENCE FOR the fact, not the fact. A branch should test its
    // own premise rather than a correlate; the day the two diverge,
    // code keyed on the correlate is wrong for a reason invisible at
    // the line.
    //
    // The two are equivalent today and that was checked rather than
    // assumed, structurally as well as by test: agentIndex.delete has
    // exactly one site, behind #92's identity guard, so no reachable
    // state separates them. A corollary of keying on the premise is
    // that a second path to a doubled socket is covered without being
    // remembered — a corollary, not the reason.
    //
    // PRE-EXISTING, NOT #145's. This block is byte-identical to
    // e3de095^ (verified). #145 changed how OFTEN it is reached, by
    // making displacement the deliberate reconnect path; it also
    // removed the spurious later departure that used to follow, which
    // was the dangerous half and a different defect.
  } else {
    // Genuinely fresh / long-offline connect: broadcast online as today.
    broadcastStatus(agentId, true, connectTime, ws);
    presenceState.set(agentId, { pendingOfflineTimer: null, onlineBroadcast: true });
  }

  // SAFETY INVARIANT: observerIndex is the SOLE set the tap fan-out writes
  // to. Membership is added here exactly once, ONLY iff isObserver(agentId)
  // (admin-granted), and removed on disconnect/revoke. There is no other
  // writer, so a non-observer connection can never receive a tap frame.
  // Wrapped so an observer-lookup failure can never break auth or delivery.
  try {
    if (isObserver(db, agentId)) {
      observerIndex.set(agentId, ws);
    }
  } catch (_) { /* tap must never affect auth or delivery */ }

  return;
}

/**
 * #143 — what a socket teardown needs from the connection scope. Same rule as
 * AuthCtx: every field is a LIVE reference, never a snapshot.
 */
export interface CloseCtx {
  ws: WebSocket;
  db: Database;
  registry: Map<WebSocket, ConnState>;
  connections: Set<WebSocket>;
  agentIndex: Map<string, WebSocket>;
  peerIndex: Map<string, WebSocket>;
  observerIndex: Map<string, WebSocket>;
  presenceState: Map<string, PresenceState>;
  presenceDebounceMs: number;
  broadcastStatus: (agentId: string, online: boolean, lastSeen: number, excludeWs: WebSocket | null) => void;
  clearAuthTimer: () => void;
}

/**
 * #143 — SOCKET TEARDOWN, lifted verbatim out of the connection callback.
 *
 * Both identity guards live here (#92 for agents, D11 for peers) and both are
 * the difference between a reconnect and an outage, so this moves with its
 * reasoning and nothing else.
 *
 * It has no early-return hazard of the kind the auth extraction had: every
 * `return` in it already meant "this teardown is done", and there is no code
 * after the handler to fall through to.
 */
export function handleSocketClose(ctx: CloseCtx): void {
  const { ws, db, registry, connections, agentIndex, peerIndex, observerIndex,
          presenceState, presenceDebounceMs, broadcastStatus, clearAuthTimer } = ctx;
  // LOAD-BEARING, and the only one of this file's auth-timer clears that is.
  // Every other clear sits on the MESSAGE path, so a socket that connects and
  // closes WITHOUT EVER SENDING reaches only this one. Measured with it removed
  // — three connect-and-close sockets, then a wait past the 5 s timeout:
  //
  //   with this line:     timer callbacks that ran 0, that acted 0
  //   without this line:  timer callbacks that ran 3, that acted 3
  //
  // NO BLACK-BOX TEST CAN SEE IT, which is why the suite stayed green under a
  // reviewer's no-op of this line and why the unit test beside it is not
  // ceremony. The callback's `ws.send` throws on a closed socket and is caught;
  // its `ws.close` is a no-op on one already closed. Nothing reaches the wire.
  //
  // THE COST IS RETENTION ONLY, and the number matters so nobody later
  // "hardens" this into something bigger than it is: one timer per
  // connect-and-close, holding that socket's `ws` and `state` for at most five
  // seconds. Bounded at 5 s x connection rate — an unnecessary hold, not an
  // amplifier.
  clearAuthTimer();
  connections.delete(ws);
  const connState = registry.get(ws);
  registry.delete(ws);

  // F1a: a peer socket branches FIRST and never touches agentIndex or
  // setOnline — those are agent semantics and a peer has none.
  //
  // IDENTITY-GUARDED delete (#92's shape): evict only if the indexed
  // socket IS this one. Without the guard a replaced socket's late
  // close evicts the REPLACEMENT, leaving the alias unroutable while a
  // healthy socket sits connected — the map and the world disagreeing
  // with nothing reporting it.
  if (connState?.peerAlias != null) {
    const alias = connState.peerAlias;
    if (peerIndex.get(alias) === ws) peerIndex.delete(alias);
    console.log(JSON.stringify({ evt: 'peer.disconnected', alias, at: Date.now() }));
    return;
  }

  if (connState && connState.authed && connState.agentId !== null) {
    const agentId = connState.agentId;

    // #92 — IDENTITY-GUARDED TEARDOWN, the other half of newer-wins.
    //
    // When a second auth displaces this socket, THIS handler runs for
    // the displaced one while the agent is still very much online on
    // the newer socket. Unguarded, it would delete the agentIndex entry
    // that now points at the LIVE socket, mark the agent offline, and
    // broadcast a presence departure — turning a successful reconnect
    // into an outage. The peer path has carried this guard since D11;
    // the agent path did not, which is why displacement could not be
    // added without it.
    //
    // A late close from an already-replaced socket is the same case and
    // is handled by the same test.
    if (agentIndex.get(agentId) !== ws) {
      try { registry.delete(ws); } catch (_) { /* never throw on close */ }
      return;
    }

    setOnline(db, agentId, false);
    agentIndex.delete(agentId);
    try { observerIndex.delete(agentId); } catch (_) { /* never throw on close */ }

    const disconnectTime = Date.now();
    const ps = presenceState.get(agentId);
    // Only schedule/emit offline if peers currently believe this agent
    // is online. (ps undefined is not reachable in the normal flow, but
    // the guard is conservatively safe.)
    if (ps && ps.onlineBroadcast) {
      if (presenceDebounceMs === 0) {
        // Legacy / debounce-disabled: broadcast offline immediately.
        broadcastStatus(agentId, false, disconnectTime, null);
        presenceState.delete(agentId);
      } else {
        // Debounced: arm a timer. If the agent reconnects before it
        // fires, the connect handler cancels it. If it fires, the agent
        // is still gone → offline.
        if (ps.pendingOfflineTimer !== null) clearTimeout(ps.pendingOfflineTimer);
        ps.pendingOfflineTimer = setTimeout(() => {
          // Reaching here means the connect handler did NOT cancel us →
          // still offline.
          broadcastStatus(agentId, false, Date.now(), null);
          presenceState.delete(agentId);
        }, presenceDebounceMs);
      }
    }
  }
}

// Handlers are synchronous TODAY. The return type admits a promise anyway so
// the dispatcher's guard is COLOUR-BLIND (#94): a guard whose coverage depends
// on handlers staying sync is one `async` keyword away from being disabled,
// with no line of the guard itself changing.
type FrameHandler = (ctx: FrameCtx) => void | Promise<void>;

function handlePing(ctx: FrameCtx): void {
  const { ws, state, db, frame } = ctx;
  const ts = frame.ts;
  const serverTs = Date.now();
  try {
    ws.send(JSON.stringify({ type: 'pong', ts, server_ts: serverTs }));
  } catch (_) { /* ignore */ }
  if (state.agentId !== null) {
    // A keepalive is proof of LIFE, not an act — so it stamps last_alive and
    // deliberately does NOT touch last_seen.
    //
    // This previously called touchAgent(). That was harmless while almost
    // nothing pinged, but now that the SDK heartbeats every 25s it would make
    // last_seen advance for every idle agent — silently converting a shipped
    // field from "last acted" into "last alive" for every consumer (the mesh
    // fleet views, orchestrator-MCP fleet_list/agent_detail, mesh-chat). Keeping
    // the two fields distinct is the whole point of last_alive.
    touchAlive(db, state.agentId);
  }
}

/**
 * #133 — the agent's LOOP reports that it is alive, as distinct from its
 * transport.
 *
 * WHY A SEPARATE FRAME rather than inferring it from traffic. Every existing
 * frame is sent by the plugin, and the plugin is a separate process that keeps
 * working while the agent's loop is stuck: an agent wedged for 55 minutes had a
 * last_alive fresh to the second. Advancing this on `send` or `publish` would
 * reproduce exactly that defect one field over, because the plugin emits those
 * on the agent's behalf too.
 *
 * SO THE SERVER SHIPS THIS INERT. Nothing sends `loop_alive` today; the emitter
 * is spawner#346, which must emit it from the turn loop rather than a timer.
 * Until then last_responded stays null everywhere, and null is the honest
 * answer — "we do not know whether the loop is alive" is what the roster could
 * truthfully say all along.
 *
 * WHAT THE SERVER CANNOT VERIFY, said here because the field is worth exactly
 * this much: it sees a socket and bytes, and cannot tell a loop-originated
 * frame from one a timer produced. last_responded is a CLAIM BY THE EMITTER,
 * like turn_status. The server's job is to keep that claim distinguishable from
 * the transport's, not to authenticate it — and the way it does that is by
 * having a frame nothing else sends.
 */
function handleLoopAlive(ctx: FrameCtx): void {
  const { state, db } = ctx;
  if (state.agentId === null) return;
  touchResponded(db, state.agentId);
  // A LIMITED AGENT THAT IS ACTING IS NO LONGER LIMITED. loop_alive is sent
  // only from the plugin's tool-call dispatch — the loop acting — so its
  // arrival is proof the limit has lifted, whatever set it. Clearing here
  // rather than waiting for an explicit `status: null` makes the clear robust
  // to the one miss that matters: the plugin failing to recognise the
  // harness's reset record, which would otherwise leave a working agent
  // labelled limited indefinitely. Conditional, so the per-turn cost is one
  // indexed no-op UPDATE.
  clearAgentStatusIfSet(db, state.agentId);
}

/**
 * The agent sets (or clears) its OWN status: `{type:'status', msg_id?,
 * status: 'limited' | null, detail?}`. See setAgentStatus for why it is an
 * enum and why this is self-scoped by construction — the frame carries no
 * target, and the row written is the socket's own authenticated agent.
 */
function handleStatus(ctx: FrameCtx): void {
  const { ws, state, db, parsed } = ctx;
  const f = parsed as Record<string, unknown>;
  const ref = typeof f.msg_id === 'string' ? f.msg_id : undefined;
  const reply = (frame: Record<string, unknown>): void => {
    try { ws.send(JSON.stringify(ref === undefined ? frame : { ...frame, ref })); } catch (_) { /* ignore */ }
  };
  const status = f.status;
  if (status !== null && !(AGENT_STATUSES as readonly unknown[]).includes(status)) {
    reply({ type: 'error', code: 'INVALID_STATUS', message: `status must be one of ${AGENT_STATUSES.map(s => JSON.stringify(s)).join(', ')} or null` });
    return;
  }
  if (f.detail !== undefined && f.detail !== null && typeof f.detail !== 'string') {
    reply({ type: 'error', code: 'INVALID_STATUS', message: 'detail must be a string' });
    return;
  }
  setAgentStatus(db, state.agentId!, status as AgentStatus | null, (f.detail as string | null | undefined) ?? null);
  reply({ type: 'ack', ok: true });
}

/**
 * R-377 — who a send from this session is from. A plain session sends as
 * itself. An alias session sends as its IDENTITY by default (`from: fred`,
 * with the alias shown beside it on live delivery, so replies reach the plain
 * session), or as the alias with `as: 'alias'` (`from: fred+x`, so replies come
 * back to it). Only for a local target: aliases don't cross a border. Nothing
 * the client puts in `from`, `identity` or `alias` is read.
 */
function sendOrigin(state: ConnState, f: { as?: unknown }, target: unknown): { from: string; viaAlias: string | null } {
  if (state.alias === null) return { from: state.agentId!, viaAlias: null };
  if (f.as === 'alias' && typeof target === 'string' && !target.includes(':')) return { from: state.alias, viaAlias: null };
  return { from: state.identity!, viaAlias: state.alias };
}

function handleSend(ctx: FrameCtx): void {
  const { ws, state, db, parsed, agentIndex, observerIndex } = ctx;
  const f = parsed as SendFrame;
  const origin = sendOrigin(state, f, f.to);
  const result = routeDirect(db, agentIndex, origin.from, f, observerIndex, origin.viaAlias);
  if (result.ok) {
    try {
      ws.send(JSON.stringify({ type: 'ack', ref: f.msg_id, ok: true }));
    } catch (_) { /* ignore */ }
  } else {
    try {
      ws.send(JSON.stringify({
        type: 'error',
        ref: f.msg_id,
        code: result.error_code,
        message: result.error_message,
      }));
    } catch (_) { /* ignore */ }
  }
}

function handleAck(ctx: FrameCtx): void {
  const { db, parsed, state } = ctx;
  const msgId = (parsed as Record<string, unknown>).msg_id;
  if (typeof msgId === 'string') {
    // R-335: scoped to the authenticated agent's own rows (see markAcked).
    markAcked(db, msgId, state.agentId!);
  }
}

function handlePublish(ctx: FrameCtx): void {
  const { ws, state, db, parsed, agentIndex, observerIndex } = ctx;
  const f = parsed as PublishFrame;
  const origin = sendOrigin(state, f, f.topic);
  const result = routePublish(db, agentIndex, origin.from, f, observerIndex, origin.viaAlias);
  if (result.ok) {
    try {
      ws.send(JSON.stringify({ type: 'ack', ref: f.msg_id, ok: true }));
    } catch (_) { /* ignore */ }
  } else {
    try {
      ws.send(JSON.stringify({
        type: 'error',
        ref: f.msg_id,
        code: result.error_code,
        message: result.error_message,
      }));
    } catch (_) { /* ignore */ }
  }
}

function handleSubscribe(ctx: FrameCtx): void {
  const { ws, state, db, parsed } = ctx;
  const f = parsed as SubscribeFrame;
  const result = routeSubscribe(db, state.agentId!, f);
  if (result.ok) {
    try {
      ws.send(JSON.stringify({ type: 'ack', ref: f.topic, ok: true }));
    } catch (_) { /* ignore */ }
  } else {
    try {
      ws.send(JSON.stringify({
        type: 'error',
        ref: f.topic,
        code: result.error_code,
        message: result.error_message,
      }));
    } catch (_) { /* ignore */ }
  }
}

function handleUnsubscribe(ctx: FrameCtx): void {
  const { ws, state, db, parsed } = ctx;
  const f = parsed as UnsubscribeFrame;
  const result = routeUnsubscribe(db, state.agentId!, f);
  if (result.ok) {
    try {
      ws.send(JSON.stringify({ type: 'ack', ref: f.topic, ok: true }));
    } catch (_) { /* ignore */ }
  } else {
    try {
      ws.send(JSON.stringify({
        type: 'error',
        ref: f.topic,
        code: result.error_code,
        message: result.error_message,
      }));
    } catch (_) { /* ignore */ }
  }
}


function handleFileSend(ctx: FrameCtx): void {
  const { ws, state, db, parsed, agentIndex, maxFileBytes, filesDir, observerIndex } = ctx;
  const f = parsed as FileSendFrame;
  // Validate required string fields: msg_id, to, filename, data
  if (typeof f.msg_id !== 'string' || typeof f.to !== 'string' ||
      typeof f.filename !== 'string' || typeof f.data !== 'string') {
    ws.send(JSON.stringify({
      type: 'error', ref: f.msg_id,
      code: 'INVALID_REQUEST',
      message: 'msg_id, to, filename, and data are required strings',
    }));
    return;
  }
  const origin = sendOrigin(state, f, f.to);
  const result = routeFile(db, agentIndex, origin.from, f, maxFileBytes, filesDir, observerIndex, origin.viaAlias);
  if (result.ok) {
    // #60: echo the stored file's id so the sender learns it (absent if dropped).
    ws.send(JSON.stringify({ type: 'ack', ref: f.msg_id, ok: true, file_id: result.fileId }));
  } else {
    ws.send(JSON.stringify({
      type: 'error', ref: f.msg_id,
      code: result.error_code,
      message: result.error_message,
      // W-1727: a resent file's first file_id, to its own sender
      ...(result.duplicateOf !== undefined ? { file_id: result.duplicateOf } : {}),
    }));
  }
}

function handleRemind(ctx: FrameCtx): void {
  const { ws, state, db, frame } = ctx;
  const text = frame.text;
  const when = frame.when;
  const recurring = frame.recurring === true;
  // ref-correlation: echo the REQUEST's msg_id on every reply when present.
  const reqMsgId = (typeof frame.msg_id === 'string' && frame.msg_id.length > 0) ? frame.msg_id : undefined;
  const refPart = reqMsgId ? { ref: reqMsgId } : {};

  if (typeof text !== 'string' || text.length === 0) {
    try {
      ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'INVALID_WHEN', message: 'text is required' }));
    } catch (_) { /* ignore */ }
    return;
  }
  if (Buffer.byteLength(text, 'utf8') > 4096) {
    try {
      ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'PAYLOAD_TOO_LARGE', message: 'text exceeds 4096 bytes' }));
    } catch (_) { /* ignore */ }
    return;
  }
  if (typeof when !== 'string' || when.length === 0) {
    try {
      ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'INVALID_WHEN', message: 'when is required' }));
    } catch (_) { /* ignore */ }
    return;
  }

  // Optional per-reminder IANA timezone. When present, cron fields and
  // bare offset-less ISO one-shots are interpreted as wall-clock in tz.
  const tzRaw = frame.tz;
  if (tzRaw !== undefined) {
    if (typeof tzRaw !== 'string' || !tzValidate(tzRaw)) {
      try {
        ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'INVALID_TZ', message: 'invalid IANA timezone' }));
      } catch (_) { /* ignore */ }
      return;
    }
  }
  const tz = (typeof tzRaw === 'string') ? tzRaw : null;

  let due_at: number;
  let schedule: string | null;

  if (recurring) {
    if (!cronValidate(when)) {
      try {
        ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'INVALID_CRON', message: 'invalid cron expression' }));
      } catch (_) { /* ignore */ }
      return;
    }
    const next = tz !== null ? cronNextTz(when, Date.now(), tz) : cronNext(when, Date.now());
    if (next === null) {
      try {
        ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'INVALID_CRON', message: 'no future occurrence found' }));
      } catch (_) { /* ignore */ }
      return;
    }
    due_at = next;
    schedule = when;
  } else {
    const dur = parseDuration(when);
    if (dur !== null) {
      // Duration → absolute (tz is a no-op, still recorded).
      due_at = Date.now() + dur;
      schedule = null;
    } else if (tz !== null && isBareIso(when)) {
      // Bare offset-less ISO + tz → interpret as wall-clock in tz.
      due_at = bareIsoToUtc(when, tz);
      schedule = null;
    } else {
      const parsedTime = new Date(when).getTime();
      if (Number.isFinite(parsedTime)) {
        if (parsedTime <= Date.now()) {
          try {
            ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'INVALID_WHEN', message: 'due time is in the past' }));
          } catch (_) { /* ignore */ }
          return;
        }
        due_at = parsedTime;
        schedule = null;
      } else {
        try {
          ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'INVALID_WHEN', message: 'when must be a duration (e.g. "90s"), ISO datetime, or cron expression with recurring=true' }));
        } catch (_) { /* ignore */ }
        return;
      }
    }
  }

  const rem = insertReminder(db, {
    id: crypto.randomUUID(),
    agent_id: state.agentId!,
    due_at,
    schedule,
    payload: text,
    created_at: Date.now(),
    tz,
  });
  try {
    ws.send(JSON.stringify({ type: 'ack', ...refPart, ok: true, reminder_id: rem.id, due_at: rem.due_at }));
  } catch (_) { /* ignore */ }
}

function handleListReminders(ctx: FrameCtx): void {
  const { ws, state, db, frame } = ctx;
  const reminders = listAgentReminders(db, state.agentId!);
  const resp: { type: string; ref?: string; reminders: unknown[] } = {
    type: 'reminders_list',
    reminders: reminders.map(r => ({
      id: r.id,
      due_at: r.due_at,
      schedule: r.schedule,
      payload: r.payload,
      created_at: r.created_at,
      last_fired_at: r.last_fired_at,
    })),
  };
  if (typeof frame.msg_id === 'string' && frame.msg_id.length > 0) resp.ref = frame.msg_id;
  try {
    ws.send(JSON.stringify(resp));
  } catch (_) { /* ignore */ }
}

function handleCancelReminder(ctx: FrameCtx): void {
  const { ws, state, db, frame } = ctx;
  const id = frame.id;
  // ref-correlation: echo the REQUEST's msg_id when present.
  const reqMsgId = (typeof frame.msg_id === 'string' && frame.msg_id.length > 0) ? frame.msg_id : undefined;
  const refPart = reqMsgId ? { ref: reqMsgId } : {};
  if (typeof id !== 'string' || id.length === 0) {
    try {
      ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'REMINDER_NOT_FOUND', message: 'reminder not found' }));
    } catch (_) { /* ignore */ }
    return;
  }
  const rem = getReminder(db, id);
  if (rem === null || rem.agent_id !== state.agentId!) {
    try {
      ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'REMINDER_NOT_FOUND', message: 'reminder not found' }));
    } catch (_) { /* ignore */ }
    return;
  }
  const cancelled = dbCancelReminder(db, id);
  if (!cancelled) {
    try {
      ws.send(JSON.stringify({ type: 'error', ...refPart, code: 'REMINDER_NOT_FOUND', message: 'reminder not found or already cancelled' }));
    } catch (_) { /* ignore */ }
    return;
  }
  try {
    ws.send(JSON.stringify({ type: 'ack', ...refPart, ok: true }));
  } catch (_) { /* ignore */ }
}

function handleListPresence(ctx: FrameCtx): void {
  const { ws, state, db, frame } = ctx;
  // Self-authed: post-auth dispatch only runs after authed===true, so
  // state.agentId is non-null here (the first-frame gate rejects an
  // unauthed list_presence with AUTH_REQUIRED + close 1008).
  const caller = state.agentId!;
  const all = listAgents(db);
  // ACL-filtered roster: agents the caller is ACL-related to, plus self.
  // #11: one ACL query for the whole roster rather than one per agent.
  const peers = listAclPeers(db, caller);
  const result = all
    .filter(a => a.id === caller || peers.has(a.id))
    .map(a => ({
      id: a.id, online: a.online === 1, last_seen: a.last_seen, last_alive: a.last_alive ?? null, last_responded: a.last_responded ?? null,
      status: a.status ?? null, status_detail: a.status_detail ?? null, status_at: a.status_at ?? null,
    }));
  const resp: { type: string; ref?: string; agents: typeof result } = { type: 'presence_list', agents: result };
  if (typeof frame.msg_id === 'string' && frame.msg_id.length > 0) resp.ref = frame.msg_id;
  try {
    ws.send(JSON.stringify(resp));
  } catch (_) { /* ignore */ }
}

// Frame type -> handler. Exact-string keys, mutually exclusive (no precedence),
// so map order is behavior-irrelevant. A type absent from this map (or a
// non-string type) falls through to NOT_IMPLEMENTED at the dispatch site.
// Exported as a TEST SEAM, matching http-admin's ROUTES: the dispatcher's
// crash guard (#94) can only be proven by making a handler throw, and a guard
// that is never made to fail is not a guard. Production code must not mutate
// this map.
/** R-377: a frame only the plain session may send. Status is presence, which
 *  is the plain session's; reminders belong to the agent row. */
function plainSessionOnly(handler: FrameHandler): FrameHandler {
  return (ctx) => {
    if (ctx.state.alias === null) return handler(ctx);
    const ref = typeof ctx.frame.msg_id === 'string' && ctx.frame.msg_id.length > 0 ? { ref: ctx.frame.msg_id } : {};
    try {
      ctx.ws.send(JSON.stringify({ type: 'error', ...ref, code: 'NOT_ALLOWED', message: `${String(ctx.frame.type)} belongs to the plain session; log in without an alias for it` }));
    } catch (_) { /* ignore */ }
  };
}

export const POST_AUTH_HANDLERS: Record<string, FrameHandler> = {
  ping: handlePing,
  loop_alive: handleLoopAlive,   // #133
  status: plainSessionOnly(handleStatus),
  send: handleSend,
  ack: handleAck,
  publish: handlePublish,
  subscribe: handleSubscribe,
  unsubscribe: handleUnsubscribe,
  file_send: handleFileSend,
  remind: plainSessionOnly(handleRemind),
  list_reminders: plainSessionOnly(handleListReminders),
  cancel_reminder: plainSessionOnly(handleCancelReminder),
  list_presence: handleListPresence,
};

/**
 * R-69 — FRAME SIZE, enforced here because nothing else does on Bun.
 *
 * Bun's `ws` shim stores `maxPayload` and never passes it on: frames are
 * handled by Bun's native WebSocket layer, whose only limit is its default
 * 16 MiB per message (measured: 16 MiB delivered, 16 MiB + 1 closed; a 32 MiB
 * message in fragments closed). A JS listener on the raw socket sees none of
 * the bytes, so the earliest point JS can act is the 'message' event — after
 * Bun has buffered the frame, BEFORE it is parsed. That is where these apply.
 *
 * PRE-AUTH, the only legal frame is the auth frame (an id, a token, a protocol
 * number), so the limit is small: an unauthenticated socket cannot make the bus
 * parse anything large. POST-AUTH, the largest legal frame is a `file_send`
 * carrying a base64 file of up to maxFileBytes, so the limit follows that
 * (with envelope headroom) — and never below POST_AUTH_FRAME_FLOOR.
 *
 * THE FLOOR IS 6 × 1 MiB, NOT 1 MiB. The router's 1 MiB cap counts the RAW
 * payload; on the wire it is JSON-escaped, and a control character becomes
 * \u00XX — six bytes for one. A legal, heavily escaped 1 MiB payload is
 * therefore a ~6 MiB frame, and a lower floor would close (1009) a sender that
 * did nothing wrong — on a peer socket, the same row is resent on every
 * reconnect, so that would be a close loop.
 */
export const POST_AUTH_FRAME_FLOOR = 6 * 1_048_576 + 64 * 1024;
export const PRE_AUTH_FRAME_MAX = 16 * 1024;
export function postAuthFrameMax(maxFileBytes: number): number {
  return Math.max(POST_AUTH_FRAME_FLOOR, 4 * Math.ceil(maxFileBytes / 3) + 64 * 1024);
}

/**
 * R-69 — UNAUTHENTICATED SOCKETS ARE COUNTED. Bun still buffers up to 16 MiB
 * per socket before the guard above can speak, so the remaining exposure is
 * MANY sockets. Pre-auth sockets are capped globally and per source address
 * (normalised); a socket stops counting the moment it authenticates or
 * closes. At a cap, the upgrade is refused with a 503 before any WebSocket
 * exists. The auth deadline (5 s from connect, AUTH_TIMEOUT) bounds how long
 * any one of them can hold its slot.
 */
export const PRE_AUTH_LIMITS = { global: 64, perIp: 8 };
const PREAUTH_LOG_INTERVAL_MS = 60_000;

export function startWsServer(
  port: number | 'off',
  db: Database,
  maxFileBytes: number = 10_485_760,
  filesDir: string = '/data/files',
  presenceDebounceMs: number = 0,   // 0 = immediate (legacy). Production passes config value.
  observerIndex: Map<string, WebSocket> = new Map(),   // NEW — defaulted
  tls: ServerTls | null = null,   // MESH_TLS_CERT + MESH_TLS_KEY; null = plain HTTP, as before
  // R-65 M1: a TLS listener BESIDE the plaintext one. Absent = the #215 shape,
  // byte for byte: one listener at `port`, TLS iff `tls` is set. With it,
  // `port` is the PLAINTEXT listener (or 'off') and `tlsPort` serves TLS with
  // the same certificate. server.ts enforces the pairing rules; this function
  // trusts them and refuses only what it cannot serve.
  opts: { tlsPort?: number; preAuth?: { global: number; perIp: number }; redeliveryWindowMs?: number; tokenAuth?: TokenAuth } = {},
): Promise<WsServerHandle> {
  // R-406: how agent credentials are checked; today's static tokens unless told otherwise.
  const tokenAuth = opts.tokenAuth ?? STATIC_ONLY;
  return new Promise((resolve, reject) => {
    // #87: reconcile the durable `online` flag with reality BEFORE binding the
    // listener. Nothing can be connected yet — agentIndex is created empty a
    // few lines below and no socket has been accepted — so this is exact, not
    // an approximation. Any agent that survived the restart re-asserts online
    // on its reconnect, which the client does automatically.
    const staleOnline = clearAllOnline(db);
    if (staleOnline > 0) {
      console.log(JSON.stringify({
        evt: 'presence.stale_online_cleared', count: staleOnline, at: Date.now(),
      }));
    }

    // Create an HTTP server explicitly so we can track and destroy its sockets
    // #22 — unauthenticated liveness, on the WS listener rather than the admin
    // port. THE CHOICE OF LISTENER IS THE DESIGN DECISION, so it is written
    // down: #127 exists so an operator CAN restrict the admin port
    // (MESH_ADMIN_BIND), and a liveness endpoint that disappears when someone
    // takes that option is worse than none — the orchestrator would report the
    // bus dead exactly when it was hardened. The WS port must be reachable by
    // every agent and peering, so it is the one an orchestrator can always
    // reach. (spawner-v2 reads the boot log and admin API today; this does not
    // remove that path, it adds one that survives a restricted admin bind.)
    //
    // Before this, a plain GET here HUNG: http.createServer() had no request
    // handler, so Node never answered and the caller timed out. Nothing can
    // have depended on that, which is why adding a handler is safe.
    //
    // NO READINESS VARIANT. /readyz would have to mean "ready to take traffic",
    // which is only a distinct question once there is a second instance to
    // shift traffic to (#23, parked). A /readyz that always agreed with
    // /healthz would be a promise the system cannot keep.
    // R-271: refused tokens on the agent door are logged — at most ONE line per
    // source address per interval, carrying how many were suppressed since that
    // address's last line, so a scanner cannot turn the log into a flood. The
    // map is keyed by an address an outsider chooses, so it is bounded: at the
    // cap the entry logged longest ago is evicted. The token is never logged.
    const FILE_REFUSAL_LOG_MS = 60_000;
    const FILE_REFUSAL_KEYS_MAX = 1024;
    const fileRefusals = new Map<string, { last: number; suppressed: number }>();
    const logFileRefusal = (req: http.IncomingMessage, refused: string, tls: boolean, route: typeof FILE_ROUTE): void => {
      const ip = normaliseIp(req.socket.remoteAddress) ?? 'unknown';
      const now = Date.now();
      const seen = fileRefusals.get(ip);
      if (seen !== undefined && now - seen.last < FILE_REFUSAL_LOG_MS) { seen.suppressed++; return; }
      if (seen === undefined && fileRefusals.size >= FILE_REFUSAL_KEYS_MAX) {
        let oldestKey: string | null = null; let oldest = Infinity;
        for (const [k, v] of fileRefusals) if (v.last < oldest) { oldest = v.last; oldestKey = k; }
        if (oldestKey !== null) fileRefusals.delete(oldestKey);
      }
      console.log(JSON.stringify({
        evt: 'agent.http', refused, route: routeLabel(req.method, route), src_ip: ip, tls, listener: 'ws',
        suppressed_since_last: seen?.suppressed ?? 0, at: now,
      }));
      fileRefusals.set(ip, { last: now, suppressed: 0 });
    };
    const onRequest = (req: http.IncomingMessage, res: http.ServerResponse, scheme: 'ws' | 'wss'): void => {
      if (req.method === 'GET' && (req.url === '/healthz' || req.url === '/healthz/')) {
        // db_ok is a real query, not a flag: an open handle to a corrupt or
        // closed database would answer `true` to anything cheaper, and the
        // failure this endpoint exists to catch is exactly "the process is up
        // and the store is not".
        let db_ok = false;
        try { db.prepare('SELECT 1').get(); db_ok = true; } catch (_) { db_ok = false; }
        // NOTHING THAT VARIES PER PROCESS. An earlier version returned
        // uptime_ms, which is a restart fingerprint: any peer that can reach
        // this port learns when the bus last restarted, and unlike the ACL or
        // the tap there is no reachability argument for it — this endpoint is
        // unauthenticated by design. Liveness needs the store check and nothing
        // else, so the store check is all it returns.
        const body = JSON.stringify({ db_ok });
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
        res.end(body);
        return;
      }
      // PEER REGISTRATION — the one admin route that also faces peers. A
      // peer's operator posts a one-time key, which is neither the admin
      // token nor an agent token; on the admin port alone, a cross-host
      // registration forced that port onto the network, where /metrics is
      // unauthenticated and every other route is one token away. Here it
      // rides the port peers must reach anyway, and inherits its TLS.
      //
      // ONE ROUTE, TWO DOORS: the same route object and the same wrapper
      // (serveRoute: crash guard + mutation record) as the admin listener, so
      // there is no second rule to drift. Served only while the route is
      // handler-authenticated: if it were ever changed to need the admin
      // token, this door closes rather than serving it without one. Nothing
      // else from the admin table is reachable here.
      if (PEER_REGISTER_ROUTE.auth === 'handler' && req.method === PEER_REGISTER_ROUTE.method) {
        const url = new URL(req.url ?? '/', 'http://localhost');
        const params = PEER_REGISTER_ROUTE.match(url.pathname);
        if (params !== null) {
          void serveRoute(PEER_REGISTER_ROUTE, {
            req, res, db, url, params, agentIndex, observerIndex, peerIndex,
            forwarders: {}, maxFileBytes, filesDir, auth: { mode: 'unauthenticated' }, oidcIssuers: tokenAuth.oidc?.issuers ?? [],
          }, 'ws');
          return;
        }
      }
      // R-267 — FILE DOWNLOAD, the one node operation that was admin-port-only.
      // An agent that can reach only this port (a placed agent behind a TLS
      // front) fetches its files here. Its rules, all pinned by
      // r267-files-ws-port.test.ts:
      //   - the AGENT token only. The admin token is never checked here, so it
      //     never has to cross the network to fetch a file; it gets the same
      //     401 as no token;
      //   - the SAME route object and handler as the admin port — the same
      //     node scoping (sender or recipient) and the same 404 for "not
      //     yours" as for "missing";
      //   - the R-65 latch: a TLS-latched agent is refused on plaintext;
      //   - the same agent.http line and connection report, via the shared
      //     noteTokenRequest.
      //
      // R-318 — MESSAGE HISTORY through the same door and the same rules, so a
      // chat stack can read `GET /messages` here instead of on the admin port.
      // GET only, and these two routes are the whole door (AGENT_DOOR_ROUTES):
      // nothing else from the admin table answers here.
      const url = new URL(req.url ?? '/', 'http://localhost');
      for (const route of AGENT_DOOR_ROUTES) {
        if (req.method !== route.method) continue;
        const params = route.match(url.pathname);
        if (params !== null) {
          const tls = scheme === 'wss';
          const unauthorized = (): void => {
            res.writeHead(401, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'unauthorized' }));
          };
          const header = req.headers['authorization'];
          if (typeof header !== 'string' || !header.startsWith('Bearer ')) {
            logFileRefusal(req, 'no_token', tls, route);
            unauthorized();
            return;
          }
          // R-406: a static token or an OIDC access token, the same rules as
          // WS auth (token-auth.ts). Verification is async; the answer waits.
          void (async () => {
            const who = await authenticateAgentCredential(db, header.slice('Bearer '.length), tokenAuth);
            if (!who.ok) {
              logFileRefusal(req, who.reason === 'UNKNOWN_TOKEN' ? 'bad_token' : `${who.reason.toLowerCase()}`, tls, route);
              unauthorized();
              return;
            }
            if (!tls && isTlsLatched(db, who.agentId)) {
              console.log(JSON.stringify({
                evt: 'agent.http', principal: 'agent', agent_id: who.agentId, route: routeLabel(req.method, route),
                src_ip: normaliseIp(req.socket.remoteAddress), tls, listener: 'ws', refused: 'tls_latched', at: Date.now(),
              }));
              unauthorized();
              return;
            }
            const auth = { mode: 'agent' as const, agentId: who.agentId };
            noteTokenRequest(db, req, auth, routeLabel(req.method, route), tls, 'ws');
            await serveRoute(route, {
              req, res, db, url, params, agentIndex, observerIndex, peerIndex,
              forwarders: {}, maxFileBytes, filesDir, auth, oidcIssuers: tokenAuth.oidc?.issuers ?? [],
            }, 'ws');
          })();
          return;
        }
      }
      // Everything else keeps the previous shape as closely as anything can:
      // a plain 404 rather than a hang. An unroutable request now gets an
      // answer, which is strictly better for a caller and reveals nothing.
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'not found' }));
    };
    // NATIVE TLS, ON THIS LISTENER ONLY. With a cert and key the same handler
    // and the same WebSocketServer sit behind https instead of http, so
    // /healthz, every agent and every peering cross TLS together — and every
    // client of this bus must then dial wss:// and trust the CA. The admin
    // listener is deliberately NOT coupled to this: it is meant to be bound to
    // loopback (MESH_ADMIN_BIND) and never cross hosts. No hot reload: the
    // certificate is read once at boot, and rotating it is a restart.
    //
    // R-65: ONE STATE, ONE OR TWO DOORS. Each listener is its own http(s)
    // server, and every one of them hands its upgrades to the SAME
    // WebSocketServer — so registry, agentIndex, peerIndex, observerIndex and
    // presenceState stay single, and newer-wins works across ports. The scheme
    // is stamped on the connection by the listener it came through.
    const sideBySide = opts.tlsPort !== undefined;
    if (sideBySide && tls === null) {
      reject(new Error('a TLS listener needs MESH_TLS_CERT and MESH_TLS_KEY'));
      return;
    }
    if (!sideBySide && port === 'off') {
      reject(new Error("the WS port can be 'off' only beside a TLS listener"));
      return;
    }
    const listenerSpecs: { name: 'ws' | 'ws_tls'; port: number; scheme: 'ws' | 'wss' }[] = sideBySide
      ? [
        ...(port === 'off' ? [] : [{ name: 'ws' as const, port, scheme: 'ws' as const }]),
        { name: 'ws_tls' as const, port: opts.tlsPort!, scheme: 'wss' as const },
      ]
      : [{ name: 'ws' as const, port: port as number, scheme: tls === null ? 'ws' as const : 'wss' as const }];
    const listeners = listenerSpecs.map(spec => ({
      spec,
      server: spec.scheme === 'wss'
        ? https.createServer({ cert: tls!.cert, key: tls!.key }, (req, res) => onRequest(req, res, spec.scheme))
        : http.createServer((req, res) => onRequest(req, res, spec.scheme)),
    }));
    // (c) Drop oversize frames at the CONNECTION level, before JSON.parse.
    //
    // The 1 MiB payload check in the router runs AFTER parsing, so a 100 MiB
    // frame was already fully buffered and parsed before anything refused it —
    // the cost is paid before the guard speaks. maxPayload makes the ws library
    // fail the frame and close, so a hostile size never reaches the parser.
    //
    // Headroom above the payload cap because the frame carries envelope too
    // (type, ids, content_type); the ROUTER's 1 MiB check is still the payload
    // authority and is unchanged.
    // NOT ENFORCED ON BUN (R-69, see PRE_AUTH_FRAME_MAX). Kept, at the real
    // post-auth limit, so that on a runtime that does honour it the two agree
    // — 1.1 MB here would refuse every file_send above ~800 KB.
    const frameMax = postAuthFrameMax(maxFileBytes);
    const wss = new WebSocketServer({ noServer: true, maxPayload: frameMax });
    const preAuthLimits = opts.preAuth ?? PRE_AUTH_LIMITS;
    let preAuthTotal = 0;
    const preAuthByIp = new Map<string, number>();
    const preAuthLog: Record<'global' | 'per_ip', { last: number; suppressed: number }> = {
      global: { last: 0, suppressed: 0 }, per_ip: { last: 0, suppressed: 0 },
    };
    /** Reserve a pre-auth slot for `ip`, or null at a cap. The returned release is idempotent. */
    const reservePreAuth = (ip: string): (() => void) | null => {
      const n = preAuthByIp.get(ip) ?? 0;
      const scope = preAuthTotal >= preAuthLimits.global ? 'global' : n >= preAuthLimits.perIp ? 'per_ip' : null;
      if (scope !== null) {
        const l = preAuthLog[scope];
        const now = Date.now();
        if (now - l.last >= PREAUTH_LOG_INTERVAL_MS) {
          console.log(JSON.stringify({
            evt: 'ws.preauth_refused', scope, src_ip: ip, suppressed_since_last: l.suppressed,
            limit: scope === 'global' ? preAuthLimits.global : preAuthLimits.perIp, at: now,
          }));
          l.last = now; l.suppressed = 0;
        } else {
          l.suppressed++;
        }
        return null;
      }
      preAuthTotal++;
      preAuthByIp.set(ip, n + 1);
      let released = false;
      return () => {
        if (released) return;
        released = true;
        preAuthTotal--;
        const left = (preAuthByIp.get(ip) ?? 1) - 1;
        if (left <= 0) preAuthByIp.delete(ip); else preAuthByIp.set(ip, left);
      };
    };
    for (const { spec, server } of listeners) {
      server.on('upgrade', (req: http.IncomingMessage, socket: net.Socket, head: Buffer) => {
        const release = reservePreAuth(normaliseIp(socket.remoteAddress) ?? 'unknown');
        if (release === null) {
          try { socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'); } catch (_) { /* ignore */ }
          try { socket.destroy(); } catch (_) { /* ignore */ }
          return;
        }
        // Released on auth, or when the RAW socket closes — which fires for an
        // upgraded socket's close (measured on Bun and Node's ws) AND for a
        // handshake that is aborted before any WebSocket exists, the case a
        // WebSocket 'close' listener could never see. Either way, once.
        socket.once('close', release);
        wss.handleUpgrade(req, socket, head, (ws: WebSocket) => wss.emit('connection', ws, req, spec.scheme, release));
      });
    }
    const connections = new Set<WebSocket>();
    const sockets = new Set<net.Socket>();
    // Connection registry: ws -> state
    const registry = new Map<WebSocket, ConnState>();
    // Reverse index: agentId -> ws
    const agentIndex = new Map<string, WebSocket>();
    // F1a: alias -> peer socket. In memory ONLY, and deliberately so: it is the
    // online truth for peers, and after #87 a durable liveness claim that
    // outlives the process is exactly what must not exist. A restart clears it,
    // which is correct — no peer is connected to a process that just started.
    const peerIndex = new Map<string, WebSocket>();
    // Per-agent presence debounce state (Sprint 15). Keyed by agentId.
    const presenceState = new Map<string, PresenceState>();
    let shutdownStarted = false;

    // Broadcast an agent_status frame to all currently-connected, authed peers
    // that are ACL-related to `agentId`. ACL is re-checked LIVE at fire time.
    // Pass the connecting ws as `excludeWs` on connect; null on disconnect (the
    // disconnecting ws is already removed from `registry`).
    //
    // #11: ONE ACL query per presence event, not one per connected peer. The
    // recipient set is computed up front and the registry is filtered in
    // memory; "live at fire time" is unchanged, since the single query runs at
    // fire time too. Previously an N-peer mesh cost N queries per event.
    //
    // ONE INTENDED BEHAVIOUR DELTA, stated because it hides inside a change
    // advertised as pure performance. registry is keyed by SOCKET, so an agent
    // holding a second live connection appears in it twice. Previously, if that
    // agent also had a self-edge row in acl, aclRelated(A, A) was true and its
    // own status frame went to its other socket. listAclPeers excludes self, so
    // it no longer does. Intended — an agent does not need its own presence
    // event — and the only reachable case requires both a second socket AND a
    // self-edge, but it is a behaviour change and is pinned by a test.
    function broadcastStatus(agentId: string, online: boolean, lastSeen: number, excludeWs: WebSocket | null) {
      const subject = getAgentById(db, agentId);
      const statusMsg = JSON.stringify({ type: 'agent_status', agent_id: agentId, online, last_seen: lastSeen, last_alive: subject?.last_alive ?? null, last_responded: subject?.last_responded ?? null, status: subject?.status ?? null, status_detail: subject?.status_detail ?? null, status_at: subject?.status_at ?? null });
      const peers = listAclPeers(db, agentId);
      for (const [otherWs, otherState] of registry) {
        if (otherWs === excludeWs) continue;
        if (otherState.authed && otherState.agentId !== null && peers.has(otherState.agentId)) {
          try { otherWs.send(statusMsg); } catch (_) { /* ignore */ }
        }
      }
    }

    // Track all raw TCP sockets so we can destroy them on shutdown
    for (const { server } of listeners) {
      server.on('connection', (socket: net.Socket) => {
        sockets.add(socket);
        socket.once('close', () => sockets.delete(socket));
      });
      server.on('error', reject);
    }
    wss.on('error', reject);

    // #127, symmetry: MESH_WS_BIND for the agent/peer listener. Same default —
    // absent means every interface, unchanged (`host: undefined` binds `::`
    // exactly as listen(port) does, verified, so the default is unchanged by
    // construction rather than by a branch).
    //
    // Named separately from MESH_ADMIN_BIND on purpose: the two ports have
    // DIFFERENT audiences. The WS port must be reachable by every agent and
    // every peering; the admin port need only be reachable by operators and the
    // spawner stack. One variable for both would force the more permissive.
    const wsBindHost = process.env.MESH_WS_BIND;
    Promise.all(listeners.map(({ spec, server }) => new Promise<void>((res) => {
      server.listen({ port: spec.port, host: wsBindHost }, () => res());
    }))).then(() => {
      // #139 shipped MESH_WS_BIND without this line, which made the two ports
      // asymmetric in exactly the way that matters: the admin port announces
      // where it bound and what is unauthenticated on it, while the port every
      // agent and peering must reach announced nothing. A deployer restricting
      // one and not the other had no way to see it. Same shape as the admin
      // line, and it fires when nothing is set — the case that needs telling.
      for (const { spec, server } of listeners) {
        const addr = server.address();
        const bound = typeof addr === 'object' && addr !== null ? `${addr.address}:${addr.port}` : String(addr);
        const onTls = spec.scheme === 'wss';
        console.log(JSON.stringify({
          evt: 'ws.listening',
          // R-65: named only when there is more than one door to name, so the
          // single-listener line stays exactly what #215's verifiers read.
          ...(sideBySide ? { listener: spec.name } : {}),
          bind: wsBindHost ?? '(all interfaces)',
          bound,
          // Printed when OFF too, for the same reason as the rest of this line:
          // a verifier must be able to PROVE which one it is, and "no field"
          // cannot be told apart from "a build that predates the field". What
          // is said about the certificate comes from the CERT — never the key.
          tls: onTls,
          ...(!onTls ? {} : {
            tls_subject: tls!.info.subject,
            tls_sans: tls!.info.sans,
            tls_not_after: tls!.info.not_after,
          }),
          note: wsBindHost === undefined
            ? 'agent/peer port bound to ALL interfaces — every agent and peering must reach it, so restricting it is a deployment decision with reachability consequences'
            : 'agent/peer port restricted; every agent and peering must be able to reach this address',
          at: Date.now(),
        }));
      }
      wss.on('connection', (ws: WebSocket, req: http.IncomingMessage, scheme: 'ws' | 'wss', releasePreAuth: () => void = () => {}) => {
        connections.add(ws);

        const state: ConnState = {
          ws, agentId: null, peerAlias: null, authed: false, tls: scheme === 'wss',
          srcIp: normaliseIp(req.socket.remoteAddress), ackCapable: false, identity: null, alias: null,
          upgradeBearer: (() => {
            const h = req.headers['authorization'];
            return typeof h === 'string' && h.startsWith('Bearer ') ? h.slice('Bearer '.length) : null;
          })(),
          expiryTimer: null,
          tokenExp: null,
          tokenIssuer: null,
        };
        registry.set(ws, state);

        // #143: NO local `authed` mirror. It used to sit here beside
        // `state.authed`, set at both assignment sites together and read by
        // different consumers — the pre-auth guard and the auth timer read the
        // local, the presence fan-out and the close handler read the field.
        // One fact with two homes is the shape this repo keeps finding drift
        // in; here it also blocked the extraction below, because a captured
        // mutable local cannot move into a named function without becoming a
        // return value or a holder.
        //
        // Safe by CONSTRUCTION (exactly two assignment sites, both setting
        // both) and confirmed by MEASUREMENT (instrumented at all three read
        // sites, the two never diverged across 805 tests). The construction is
        // the argument; the measurement only says nothing contradicted it.
        let messageHandled = false;
        // R-406: while an OIDC token is being verified (async), later frames
        // wait here and are replayed in order once auth completes, rather
        // than being dropped as pre-auth extras. Bounded.
        let authInFlight = false;
        const waiting: WebSocket.RawData[] = [];

        const authTimer = setTimeout(() => {
          if (!state.authed) {
            try {
              ws.send(JSON.stringify({ type: 'error', code: 'AUTH_TIMEOUT', message: 'no auth frame received within 5 seconds' }));
            } catch (_) { /* ignore */ }
            ws.close(1008, 'auth timeout');
          }
        }, 5000);

        const onMessage = (data: WebSocket.RawData): void => {
          if (authInFlight) {
            if (waiting.length < 64) waiting.push(data);
            else { try { ws.close(1008, 'too many frames before auth'); } catch (_) { /* ignore */ } }
            return;
          }
          // R-65 review: a socket that is no longer OPEN — closed by rotate, by
          // displacement, by a refusal — processes NOTHING more. close() only
          // starts the handshake, and a peer that ignores it would otherwise
          // keep being served until the close timeout.
          if (ws.readyState !== WebSocket.OPEN) return;
          // R-69: SIZE BEFORE PARSE. Bun has buffered the frame (it cannot be
          // stopped earlier from JS); it is not parsed, routed or answered.
          const size = typeof data === 'string' ? Buffer.byteLength(data)
            : Array.isArray(data) ? data.reduce((n, b) => n + b.length, 0)
            : (data as Buffer | ArrayBuffer).byteLength;
          const limit = state.authed ? frameMax : PRE_AUTH_FRAME_MAX;
          if (size > limit) {
            console.log(JSON.stringify({
              evt: 'ws.frame_too_large', authed: state.authed, agent_id: state.agentId ?? state.peerAlias,
              size, limit, src_ip: state.srcIp, tls: state.tls, at: Date.now(),
            }));
            try { ws.close(1009, 'message too big'); } catch (_) { /* ignore */ }
            // The close frame first, so the client learns why; then the socket
            // goes whether or not the client ever answers.
            setTimeout(() => { try { ws.terminate(); } catch (_) { /* ignore */ } }, 500).unref?.();
            return;
          }
          let parsed: unknown;
          try {
            parsed = JSON.parse(data.toString());
          } catch (_) {
            if (!state.authed) {
              if (messageHandled) return;
              messageHandled = true;
              clearTimeout(authTimer);
              try {
                ws.send(JSON.stringify({ type: 'error', code: 'AUTH_REQUIRED', message: 'first frame must be auth' }));
              } catch (_) { /* ignore */ }
              ws.close(1008, 'auth required');
            }
            return;
          }

          const frame = parsed as Record<string, unknown>;

          if (!state.authed) {
            // Pre-auth: only process first frame
            if (messageHandled) return;
            messageHandled = true;
            clearTimeout(authTimer);

            // #143: the auth frame itself is handled by a named function. The
            // `return` below is the one both arms used to carry individually —
            // without it a completed auth falls through to the post-auth
            // dispatch below, which is what auth-seam.test.ts pins.
            const authCtx = {
              ws, state, db, frame, parsed,
              agentIndex, peerIndex, observerIndex, presenceState, broadcastStatus,
              latchOnTls: sideBySide,
              redeliveryWindowMs: opts.redeliveryWindowMs ?? DEFAULT_REDELIVERY_WINDOW_MS,
              staticTokens: tokenAuth.staticTokens,
            };
            // One call site for the auth frame, whichever way the credential
            // was checked (#143's pin).
            const completeAuth = (oidc?: AgentAuthResult): void => {
              handleAuthFrame(oidc === undefined ? authCtx : { ...authCtx, oidc });
              // Authenticated (agent or peer): no longer an unauthenticated socket.
              if (!state.authed) return;
              releasePreAuth();
              if (oidc?.ok === true && oidc.exp !== null) { state.tokenExp = oidc.exp; state.tokenIssuer = oidc.issuer; armExpiry(oidc.exp); }
            };
            // R-406: an OIDC access token — in the frame, or on the upgrade
            // when the frame has none — is verified first (async), then the
            // same auth runs with the verdict. With OIDC off a JWT is not a
            // candidate and fails as any unknown static token does.
            const presented = typeof frame.token === 'string' ? frame.token : frame.token === undefined ? state.upgradeBearer : null;
            if (tokenAuth.oidc !== null && frame.type === 'auth' && presented !== null && isOidcToken(presented)) {
              authInFlight = true;
              void authenticateJwt(db, presented, tokenAuth).then((verdict) => {
                authInFlight = false;
                if (ws.readyState !== WebSocket.OPEN) return;
                completeAuth(verdict);
                if (state.authed) for (const d of waiting.splice(0)) onMessage(d);
              });
              return;
            }
            completeAuth();
            return;
          }

          // Post-auth frame dispatch — handlers are named module-level functions
          // keyed by frame type in POST_AUTH_HANDLERS. A non-string or unknown
          // type falls through to NOT_IMPLEMENTED, exactly as the prior if-chain.
          const frameType = frame.type;

          // R-406: re-auth on the live socket, so a short-lived access token
          // can be renewed without reconnecting (which would flap presence).
          if (state.peerAlias === null && frameType === 'auth') {
            reauth(frame);
            return;
          }

          // ── F1a (§5.1): the peer frame ALLOWLIST ────────────────────────
          //
          // A peer socket may send `relay` and `ping`, nothing else. Written as
          // an ALLOWLIST, not a denylist of agent frames: a denylist silently
          // admits every frame type added later, and the failure mode there is
          // a peer reaching an agent-only path with peer credentials.
          //
          // The reverse is guarded too — `relay` from an AGENT socket. Without
          // it, an agent could relay as though it were a mesh, which is the
          // forge #98's collision gates make impossible at the identity level
          // and this makes impossible at the frame level.
          if (state.peerAlias !== null) {
            if (frameType === 'ping') {
              // A peer's proof of life. Stamps last_seen and nothing else: no
              // `online` column exists on `peers`, and after #87 a durable
              // liveness claim is precisely what must not be invented.
              touchPeer(db, state.peerAlias);
              try { ws.send(JSON.stringify({ type: 'pong' })); } catch (_) { /* ignore */ }
              return;
            }
            if (frameType !== 'relay') {
              try {
                ws.send(JSON.stringify({
                  type: 'error', code: 'NOT_ALLOWED',
                  message: 'peer sockets may send relay or ping only',
                  ...(typeof frame.msg_id === 'string' ? { ref: frame.msg_id } : {}),
                }));
              } catch (_) { /* ignore */ }
              return;
            }
            // F1b: the relay itself. Handled here rather than through
            // POST_AUTH_HANDLERS because those receive an agent ctx and this
            // needs the peer row — routing it through the agent map would mean
            // reconstructing peer identity from a structure that does not hold
            // it.
            const peerRow = getPeerByAlias(db, state.peerAlias);
            if (peerRow === null) {
              // The row vanished under a live socket (deleted between auth and
              // now). Fail closed; the sweep will close the socket.
              try {
                ws.send(JSON.stringify({ type: 'error', code: 'RELAY_REFUSED', message: 'relay refused' }));
              } catch (_) { /* ignore */ }
              return;
            }
            const relayResult = routeRelay(db, agentIndex, peerRow, frame as never, observerIndex);
            try {
              if (relayResult.ok) {
                ws.send(JSON.stringify({
                  type: 'ack', ok: true,
                  ...(typeof frame.msg_id === 'string' ? { ref: frame.msg_id } : {}),
                }));
              } else {
                ws.send(JSON.stringify({
                  type: 'error', code: relayResult.code, message: 'relay refused',
                  ...(relayResult.ref !== undefined ? { ref: relayResult.ref } : {}),
                }));
              }
            } catch (_) { /* ignore */ }
            return;
          } else if (frameType === 'relay') {
            try {
              ws.send(JSON.stringify({
                type: 'error', code: 'NOT_ALLOWED',
                message: 'relay is a peer frame',
                ...(typeof frame.msg_id === 'string' ? { ref: frame.msg_id } : {}),
              }));
            } catch (_) { /* ignore */ }
            return;
          }

          const handler = typeof frameType === 'string' ? POST_AUTH_HANDLERS[frameType] : undefined;
          if (handler !== undefined) {
            // #171 — THE ACT-PATH WRITER for `last_seen`, which had none.
            //
            // `touchAgent` is the only writer that means "acted", and since #67
            // took its call off the keepalive path it had no production caller
            // at all: the field's remaining writer was `setOnline`, so
            // "last acted" was a CONNECT STAMP and every consumer reading it as
            // activity showed the fleet idle since its last reconnect.
            //
            // ONE SITE, HERE, rather than five inside the handlers, because
            // this is the one place every agent-originated frame passes through
            // and a per-handler copy is a list that goes stale the next time a
            // frame type is added.
            //
            // BEFORE the handler, so a REFUSED act counts: the field is "last
            // acted", not "last succeeded", and an agent whose sends are all
            // being refused is an agent doing something. An operator asking
            // "is this thing alive and trying" needs that answer.
            //
            // TWO EXCLUSIONS, and both are the same argument one level apart:
            //   ping       — the transport, answered by the mesh PLUGIN while
            //                the agent's loop may be stuck (#67). This is the
            //                exclusion that removal was for.
            //   loop_alive — the LOOP's proof of life, emitted every turn
            //                whether the agent did anything or not (#133).
            //                COUNTING IT WOULD MAKE `last_seen` A SECOND
            //                `last_responded` — "the loop is running" wearing a
            //                name that promises "the agent acted" — which is
            //                the conflation #133 exists to prevent. The lane
            //                confirmed this exclusion; it is not an oversight
            //                to be tidied away.
            //
            // The issue asked for `ping` alone; `loop_alive` shipped between
            // its filing and this fix, and including it would have undone #133
            // by accident.
            if (frameType !== 'ping' && frameType !== 'loop_alive' && state.agentId !== null) {
              touchAgent(db, state.agentId);
            }
            // #94 CLASS FIX, the same guard #68 gave the HTTP dispatcher. A
            // handler throw here used to reach the process with no
            // uncaughtException handler installed anywhere in server/ — so ANY
            // unexpected throw on ANY frame killed the mesh and flapped every
            // channel until a restart. A duplicate msg_id was merely the
            // reachable instance; the defect is that one client's bad frame
            // could stop the bus for everyone.
            //
            // The refusal is per-SOCKET, not per-process: the sender learns its
            // frame failed, every other connection is untouched, and the
            // process stays up. Logged because a caught crash that says nothing
            // is a crash nobody fixes.
            // COLOUR-BLIND by construction: a synchronous throw and a rejected
            // promise are the same event to this dispatcher. Today every
            // handler is sync and the try/catch alone would do — but the ws
            // 'message' listener does not await, so the moment any handler
            // becomes async its rejection becomes an unhandled rejection and
            // kills the process again, with no line of THIS code changing.
            // The HTTP plane already paid for exactly that (#68).
            const report = (err: unknown) => {
              console.error(JSON.stringify({
                evt: 'ws.handler_threw',
                frame_type: frameType,
                agent: state.agentId,
                error: (err as Error)?.message ?? String(err),
                at: Date.now(),
              }));
              try {
                ws.send(JSON.stringify({
                  type: 'error',
                  code: 'INTERNAL',
                  message: 'internal error handling frame',
                  ...(typeof frame.msg_id === 'string' ? { ref: frame.msg_id } : {}),
                }));
              } catch (_) { /* socket already gone; nothing further to do */ }
            };
            try {
              const maybe = handler({ ws, state, db, frame, parsed, agentIndex, observerIndex, maxFileBytes, filesDir });
              // Thenable check rather than `instanceof Promise`: a handler may
              // return a promise from another realm or a non-native thenable,
              // and this guard must not care which.
              if (maybe !== undefined && maybe !== null && typeof (maybe as PromiseLike<void>).then === 'function') {
                (maybe as PromiseLike<void>).then(undefined, report);
              }
            } catch (err) {
              report(err);
            }
            return;
          }

          // Unknown frame type after auth
          try {
            ws.send(JSON.stringify({ type: 'error', code: 'NOT_IMPLEMENTED', message: 'frame type not implemented' }));
          } catch (_) { /* ignore */ }
        };
        ws.on('message', onMessage);

        // R-406: a session opened with an OIDC access token ends when the
        // token does. The client is told why (a typed code), then the socket
        // closes with the same reason; a client with a token provider simply
        // reconnects with a fresh one.
        /**
         * R-406: an `auth` frame on an authenticated OIDC session. Accepted
         * only if the token verifies, is from the issuer the session began with
         * (R-723), names the same identity (and the `sub` that identity is bound to there), keeps the same alias, and expires later than the current one; then the session's
         * deadline moves. Anything else is refused with REAUTH_REFUSED and the
         * session stays exactly as it was (its old deadline included).
         */
        const reauth = (frame: Record<string, unknown>): void => {
          const ref = typeof frame.msg_id === 'string' && frame.msg_id.length > 0 ? { ref: frame.msg_id } : {};
          const refuse = (reason: string): void => {
            console.log(JSON.stringify({ evt: 'agent.reauth', agent_id: state.agentId, refused: reason, at: Date.now() }));
            try { ws.send(JSON.stringify({ type: 'error', ...ref, code: 'REAUTH_REFUSED', message: `re-auth refused (${reason}); the session is unchanged` })); } catch (_) { /* ignore */ }
          };
          if (tokenAuth.oidc === null || state.tokenExp === null) return refuse('not_an_oidc_session');
          const token = frame.token;
          if (typeof token !== 'string' || !isOidcToken(token)) return refuse('malformed');
          if (frame.agent_id !== state.identity) return refuse('identity_changed');
          const suffix = state.alias === null ? undefined : state.alias.slice(state.identity!.length + 1);
          if (frame.alias !== suffix) return refuse('alias_changed');
          const before = state.tokenExp;
          void tokenAuth.oidc.verify(token).then((v) => {
            if (ws.readyState !== WebSocket.OPEN) return;
            if (!v.ok) return refuse(`oidc_${v.reason.toLowerCase()}`);
            // R-723: an agent that moves to another issuer logs in anew.
            if (v.issuer !== state.tokenIssuer) return refuse('issuer_changed');
            if (v.identity !== state.identity) return refuse('identity_changed');
            // The subject the name is bound to (token-auth.ts), checked here too:
            // a re-auth is a login, so it is held to the same binding (and an
            // admin's unbind or rebind takes effect at the next re-auth).
            const binding = subRefusal(db, v.identity, v.issuer, v.sub);
            if (binding !== null) return refuse(binding === 'missing' ? 'agent_gone' : binding.toLowerCase());
            if (state.tokenExp === null || v.exp <= before || v.exp <= state.tokenExp) return refuse('exp_not_later');
            state.tokenExp = v.exp;
            armExpiry(v.exp);
            console.log(JSON.stringify({ evt: 'agent.reauth', agent_id: state.agentId, ok: true, at: Date.now() }));
            try { ws.send(JSON.stringify({ type: 'ack', ...ref, ok: true, token_exp: v.exp })); } catch (_) { /* ignore */ }
          });
        };

        const armExpiry = (exp: number): void => {
          if (state.expiryTimer !== null) clearTimeout(state.expiryTimer);
          const ms = Math.min(Math.max(exp * 1000 - Date.now(), 0), 2_147_000_000);
          state.expiryTimer = setTimeout(() => {
            console.log(JSON.stringify({ evt: 'agent.session_expired', agent_id: state.agentId, at: Date.now() }));
            try { ws.send(JSON.stringify({ type: 'error', code: 'TOKEN_EXPIRED', message: 'the access token expired; reconnect with a fresh one' })); } catch (_) { /* ignore */ }
            try { ws.close(4001, 'TOKEN_EXPIRED'); } catch (_) { /* ignore */ }
            setTimeout(() => { try { ws.terminate(); } catch (_) { /* ignore */ } }, 500).unref?.();
          }, ms);
          state.expiryTimer.unref?.();
        };

        ws.on('close', () => {
          if (state.expiryTimer !== null) clearTimeout(state.expiryTimer);
          handleSocketClose({
            ws, db, registry, connections, agentIndex, peerIndex, observerIndex,
            presenceState, presenceDebounceMs, broadcastStatus,
            clearAuthTimer: () => clearTimeout(authTimer),
          });
        });
      });

      const handle: WsServerHandle = {
        wss,
        address: () => listeners[0]!.server.address() as net.AddressInfo,
        listeners: listeners.map(({ spec, server }) => ({ name: spec.name, scheme: spec.scheme, server })),
        agentIndex,
        peerIndex,
        observerIndex,
        shutdown(): Promise<void> {
          if (shutdownStarted) {
            return Promise.resolve();
          }
          shutdownStarted = true;

          // Clear all pending offline-broadcast timers so they don't leak or
          // fire post-shutdown.
          for (const [, ps] of presenceState) {
            if (ps.pendingOfflineTimer !== null) {
              clearTimeout(ps.pendingOfflineTimer);
              ps.pendingOfflineTimer = null;
            }
          }
          presenceState.clear();

          // Mark all authenticated agents offline before closing
          for (const [, state] of registry) {
            if (state.authed && state.agentId !== null) {
              try {
                setOnline(db, state.agentId, false);
              } catch (_) { /* ignore */ }
            }
          }

          return new Promise((res) => {
            // Send close code 1001 to all connected WebSocket clients
            for (const ws of connections) {
              try {
                ws.close(1001, 'Going Away');
              } catch (_) { /* ignore */ }
            }

            // After 5-second window: force-terminate any remaining
            const forceTimeout = setTimeout(() => {
              for (const ws of connections) {
                try { ws.terminate(); } catch (_) { /* ignore */ }
              }
              for (const sock of sockets) {
                try { sock.destroy(); } catch (_) { /* ignore */ }
              }
            }, 5000);

            // Stop accepting new connections, then destroy all underlying TCP sockets
            // so each server.close() resolves promptly
            wss.close(() => {
              // wss (http server) closed
            });

            // Give 100ms for close frames to flush, then destroy TCP sockets
            // so the HTTP server can close
            setTimeout(() => {
              clearTimeout(forceTimeout);
              for (const ws of connections) {
                try { ws.terminate(); } catch (_) { /* ignore */ }
              }
              for (const sock of sockets) {
                try { sock.destroy(); } catch (_) { /* ignore */ }
              }
              let open = listeners.length;
              for (const { server } of listeners) server.close(() => { if (--open === 0) res(); });
              // Safety: resolve even if a server's close hangs
              setTimeout(res, 500);
            }, 100);
          });
        },
      };

      resolve(handle);
    });
  });
}
