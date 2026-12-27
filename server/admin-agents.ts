/**
 * #143 — Admin routes for agents (`/agents`).
 *
 * MOVED FROM `http-admin.ts`, unchanged. That file held every admin route in
 * one 100 KB module; this is a mechanical split along URL families, with no
 * behaviour change and no comment dropped — the reasoning that sat at each
 * site moved with it.
 */
// #143: this comment travelled from http-admin.ts with the code it explains.
// The only filesystem call in this module. File BYTES are written and read
// through Bun.write/Bun.file; this is the delete side, and it matches
// cleanup.ts's unlink so the two behave identically on a missing path.
import { unlinkSync } from 'fs';
import { AgentStream } from './agent-stream.ts';
import {
  generateToken, hashToken,
} from './auth.ts';
import {
  Agent, RESERVED_ALIAS, agentIdRefusal, clearTlsLatch, deleteAgent, rotateAgentToken, getAgentById, getLivePeerKeyForAlias, getPeerByAlias, listAgents, registerAgent, allOidcSubs, bindOidcSubIfUnbound, oidcSubsOf, setOidcSub, updateAgent,
} from './db.ts';
import type { AdminCtx } from './admin-ctx.ts';
import { readBody, formatAgent, recordAdminAuth } from './admin-ctx.ts';
import { listCallers } from './connections.ts';

/** R-377: the live alias sessions (`id+*`) of agent `id`. */
function aliasSessions(agentIndex: AdminCtx['agentIndex'], id: string) {
  const prefix = `${id}+`;
  return [...agentIndex].filter(([address]) => address.startsWith(prefix)).map(([, ws]) => ws);
}

/**
 * End every live login of agent `id`, whichever way it came in: its socket or
 * stream, its observer socket, and all its aliases' (R-377). Returns how many.
 */
function endLogins(ctx: AdminCtx, id: string, code: string, message: string): number {
  const links = new Set([ctx.agentIndex.get(id), ctx.observerIndex.get(id), ...aliasSessions(ctx.agentIndex, id)].filter((s): s is NonNullable<typeof s> => s !== undefined));
  for (const link of links) {
    try { link.send(JSON.stringify({ type: 'error', code, message })); } catch { /* ignore */ }
    try { link.close(1008, message); } catch { /* ignore */ }
    // close() only STARTS the handshake: a client holding a stolen token can
    // ignore it and keep sending until the 30 s close timeout. terminate()
    // ends the socket now; the frame and code above are already written.
    try { link.terminate(); } catch { /* ignore */ }
  }
  return links.size;
}

export async function handleAgentPost(ctx: AdminCtx): Promise<void> {
  const { req, res, db } = ctx;
  const raw = await readBody(req);
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(raw);
  } catch {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'invalid JSON' }));
    return;
  }

  const id = body.id;
  const hostname = body.hostname;

  if (typeof id !== 'string' || !id) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'id is required' }));
    return;
  }

  if (typeof hostname !== 'string' || !hostname) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'hostname is required' }));
    return;
  }

  if (getAgentById(db, id) !== null) {
    res.writeHead(409, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'agent already exists' }));
    return;
  }

  // Optional namespace (#41): a string sets it, absent leaves it null. The bus
  // attaches no semantics to the value.
  let namespace: string | null = null;
  if (Object.prototype.hasOwnProperty.call(body, 'namespace')) {
    if (body.namespace !== null && typeof body.namespace !== 'string') {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'namespace must be a string or null' }));
      return;
    }
    namespace = body.namespace as string | null;
  }

  // F0b (§6) — id rules that only bind NEW agents. Existing ids are untouched:
  // a validation change must not make a live agent unable to re-register, so
  // legacy ':' ids are reported at boot instead (see server.ts) rather than
  // being retroactively rejected here.
  if (id.includes(':')) {
    // ':' separates mesh from agent in a remote id. A local id containing one
    // would be indistinguishable from a remote address.
    //
    // F4 adds a SECOND reason and deliberately no second guard: `topic:` is the
    // local topic-principal prefix, so an agent born in that range would be an
    // ACL principal two different subsystems disagree about. This check already
    // refuses every such id; a `topic:`-specific guard beside it would be a
    // second rule for one question, which is how the two drift apart.
    // Pre-existing `topic:*` ids are reported at boot (server.ts), never
    // retroactively rejected.
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: "agent id must not contain ':'" }));
    return;
  }
  // #187 — the CHARACTER GRAMMAR, read from `agentIdRefusal` rather than
  // restated. `registerAgent` enforces the same rule and THROWS, which would
  // reach the dispatcher as a 500; this door exists so a malformed id is
  // answered as the 400 it is. The ':' check above stays where it is because
  // its message names the specific reason, and the grammar would otherwise
  // answer it with a less useful one.
  const grammarRefusal = agentIdRefusal(id);
  if (grammarRefusal !== null) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: grammarRefusal }));
    return;
  }
  if (id === RESERVED_ALIAS) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: `agent id '${RESERVED_ALIAS}' is reserved` }));
    return;
  }
  // Same collision as the mint-side check, from the other direction: whichever
  // is created second is the one refused.
  //
  // TABLES READ, and why their union covers the state space: `peers` (a peer
  // that has registered) and `peer_keys` (one that has been minted but not yet
  // registered). A peer alias can only exist in those two states, so together
  // they are total. The mint-side gate reads `agents` and `peer_keys`, which is
  // the same argument from the other side.
  //
  // The gap this closes was NOT an unpinned gate — both gates were pinned. It
  // was two pinned gates whose union missed a state, which mutation cannot
  // find: every mutant of either gate died correctly while the hole stayed
  // open. It was found by asking what tables each gate reads.
  //
  // BOTH tables are consulted, and the peer_keys half is the one that matters:
  // a MINTED-but-not-yet-registered key lives only in peer_keys, so a gate that
  // looked at `peers` alone let this sequence through —
  //   mint key "x" -> register agent "x" (gate passes, peers is empty)
  //     -> peer registers with its key -> upsertPeer("x") succeeds
  // producing ONE id with TWO identities and no error at any step. Minting IS a
  // creation, so under the rule above the agent is the one refused.
  if (getPeerByAlias(db, id) !== null || getLivePeerKeyForAlias(db, id, Date.now()) !== null) {
    res.writeHead(409, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'agent id collides with an existing peer alias' }));
    return;
  }

  const rawToken = generateToken();
  const token_hash = hashToken(rawToken);
  const agent = registerAgent(db, { id, token_hash, hostname, namespace });

  // #161: names the agent created, and NOTHING about the token minted for it —
  // not the token, not its hash, not its length. This response body is the one
  // place the secret exists; the audit line beside it must not become a second.
  console.log(JSON.stringify({
    evt: 'agent.registered', agent_id: id, hostname, namespace, at: Date.now(),
  }));
  res.writeHead(201, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ...formatAgent(agent, {}, null), token: rawToken }));
}

export function handleAgentGet(ctx: AdminCtx): void {
  const { res, db, url } = ctx;
  const onlineOnly = url.searchParams.get('online') === 'true';
  const agents = listAgents(db, onlineOnly);
  const subs = allOidcSubs(db);
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(agents.map((a) => formatAgent(a, subs.get(a.id) ?? {}, ctx.oidcIssuers[0] ?? null))));
}

export function handleAgentById(ctx: AdminCtx): void {
  const { res, db, params } = ctx;
  const id = params.id;
  const agent = getAgentById(db, id);
  if (agent === null) {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'agent not found' }));
    return;
  }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(formatAgent(agent, oidcSubsOf(db, agent.id), ctx.oidcIssuers[0] ?? null)));
}

/**
 * R-65: clear an agent's TLS latch, so it may authenticate over plaintext
 * again. The way back for an agent latched by mistake, or moved off TLS on
 * purpose; the next TLS auth latches it again. Admin only. The dispatcher's
 * admin.mutation record names the agent.
 */
export function handleAgentTlsLatchDelete(ctx: AdminCtx): void {
  const { res, db, params } = ctx;
  const id = params.id as string;
  if (!clearTlsLatch(db, id)) {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'agent not found' }));
    return;
  }
  console.log(JSON.stringify({ evt: 'agent.tls_latch_cleared', agent_id: id, at: Date.now() }));
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ id, tls_latched: false }));
}

/**
 * R-65 M5 — rotate an agent's token. The new token is returned ONCE and
 * logged nowhere; ACL edges, namespace and the TLS latch are kept (only the
 * hash changes). Every live socket authenticated as the id — its agent socket
 * and its observer socket — is CLOSED, with a reason that is not
 * displacement, so a live socket opened with a captured token is not left
 * running and an offline victim reconnecting later cannot displace anything:
 * the old token is refused from this instant, on WS and HTTP alike.
 */
export function handleAgentRotate(ctx: AdminCtx): void {
  const { res, db, params } = ctx;
  const id = params.id as string;
  const token = generateToken();
  if (!rotateAgentToken(db, id, hashToken(token))) {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'agent not found' }));
    return;
  }
  const closed = endLogins(ctx, id, 'TOKEN_ROTATED', 'token rotated');
  console.log(JSON.stringify({ evt: 'agent.token_rotated', agent_id: id, closed_sockets: closed, at: Date.now() }));
  // A credential in the body: never cached by anything between here and the operator.
  res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify({ id, token }));
}

/**
 * R-65 M6 — the connection report. Per agent: PERSISTED on its row. Per
 * non-agent caller: in memory since boot, and `since_boot` says when that
 * window began. `listeners` is every listener the bus runs, `off` included, so
 * "no plaintext listener" can be read from here rather than inferred.
 */
export function handleConnectionsGet(ctx: AdminCtx): void {
  const { res, db } = ctx;
  const agents = (db.prepare('SELECT id, last_scheme, last_src_ip, last_auth_at, last_plaintext_at FROM agents ORDER BY id').all() as
    { id: string; last_scheme: string | null; last_src_ip: string | null; last_auth_at: number | null; last_plaintext_at: number | null }[]);
  const { since_boot, callers } = listCallers();
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ since_boot, listeners: ctx.listeners ?? [], agents, callers }));
}

export function handleAgentDelete(ctx: AdminCtx): void {
  const { res, db, params } = ctx;
  const id = params.id;
  const agent = getAgentById(db, id);
  if (agent === null) {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'agent not found' }));
    return;
  }
  let purgedPaths: string[];
  try {
    // #161 + #91: ONE agent.deleted event, emitted below after the unlink so it
    // can carry the purge counts too. #161 added one here and #91 added one
    // there; the fields merge rather than the events multiplying — two events
    // with one name is how a log stops being countable.
    purgedPaths = deleteAgent(db, id);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.writeHead(409, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'delete failed', detail: msg }));
    return;
  }
  // #91/#85: unlink AFTER the rows are gone, never before — a crash between
  // the two leaves an orphan file, never a row pointing at missing bytes. An
  // unlink failure is logged, never fatal: leaked bytes are recoverable, a
  // half-finished delete reported as a 409 is not (the identity is already
  // gone by the time we get here).
  // R-377: an alias session logged in with the deleted agent's token; it goes
  // with the agent.
  // R-800: its stream too, on the main mailbox as on any other.
  const main = ctx.agentIndex.get(id as string);
  for (const sock of [...(main instanceof AgentStream ? [main] : []), ...aliasSessions(ctx.agentIndex, id as string)]) {
    try { sock.send(JSON.stringify({ type: 'error', code: 'AGENT_DELETED', message: 'agent deleted' })); } catch { /* ignore */ }
    try { sock.terminate(); } catch { /* ignore */ }
  }
  let unlinked = 0;
  for (const p of purgedPaths) {
    try { unlinkSync(p); unlinked++; } catch (err) {
      console.warn(`[admin] file bytes not unlinked (row already removed): ${p}: ${(err as Error).message}`);
    }
  }
  console.log(JSON.stringify({
    evt: 'agent.deleted', agent_id: id,
    purged_files: purgedPaths.length, unlinked, at: Date.now(),
  }));
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: true }));
}

export async function handleAgentPatch(ctx: AdminCtx): Promise<void> {
  const { req, res, db, params } = ctx;
  const id = params.id as string; // idMatch always populates :id
  if (getAgentById(db, id) === null) {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'agent not found' }));
    return;
  }

  const raw = await readBody(req);
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(raw);
  } catch {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'invalid JSON' }));
    return;
  }

  // R-454: mesh:agents:bind (fleet-mesh-manager) may do exactly one thing
  // here: a conditional bind, {oidc_sub: "<string>", if_unbound: true}, for
  // the primary issuer or the one `oidc_issuer` names (R-723), and nothing
  // else, so it can never overwrite, unbind or change anything more.
  if (ctx.auth.mode === 'admin' && ctx.auth.grantedBy === 'mesh:agents:bind') {
    const keys = Object.keys(body ?? {}).sort();
    const exact = typeof body === 'object' && body !== null && !Array.isArray(body)
      && ['if_unbound,oidc_sub', 'if_unbound,oidc_issuer,oidc_sub'].includes(keys.join())
      && (body.oidc_issuer === undefined || typeof body.oidc_issuer === 'string')
      && body.if_unbound === true && typeof body.oidc_sub === 'string';
    if (!exact) {
      recordAdminAuth(req, 'failure', 'scope_missing', 'admin', { sub: ctx.auth.sub, issuer: ctx.auth.issuer });
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'mesh:agents:bind allows only {"oidc_sub": "<subject>", "if_unbound": true}, with or without "oidc_issuer"; anything else needs mesh:agents:write', code: 'SCOPE_MISSING' }));
      return;
    }
  }

  // Genuine PARTIAL update: only fields PRESENT in the body are touched. An
  // omitted field is left exactly as-is (never nulled). metadata is REPLACE
  // (not merge) — consumers do read-modify-write.
  const fields: { metadata?: string; namespace?: string | null } = {};

  if (Object.prototype.hasOwnProperty.call(body, 'metadata')) {
    const metadata = body.metadata;
    if (typeof metadata !== 'object' || metadata === null || Array.isArray(metadata)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'metadata must be a JSON object' }));
      return;
    }
    const serialized = JSON.stringify(metadata);
    if (Buffer.byteLength(serialized, 'utf8') > 4096) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'metadata exceeds 4096 bytes' }));
      return;
    }
    fields.metadata = serialized;
  }

  if (Object.prototype.hasOwnProperty.call(body, 'namespace')) {
    if (body.namespace !== null && typeof body.namespace !== 'string') {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'namespace must be a string or null' }));
      return;
    }
    fields.namespace = body.namespace as string | null;
  }

  // R-406 / W-1514 H3: an admin binds the agent's name to an OIDC subject (or
  // unbinds it with null). A login never binds an existing row, so this is how
  // a row that predates OIDC is let in. Under mesh:agents:write.
  let oidcSub: { value: string | null } | null = null;
  if (Object.prototype.hasOwnProperty.call(body, 'oidc_sub')) {
    const v = body.oidc_sub;
    if (v !== null && (typeof v !== 'string' || v === '' || v.length > 256)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'oidc_sub must be a non-empty string (at most 256 characters) or null' }));
      return;
    }
    oidcSub = { value: v };
  }

  // R-723: whose subject it is. Absent means the primary issuer, as it did when
  // there was only one (null when OIDC is off: the first issuer's, later).
  let issuer = ctx.oidcIssuers[0] ?? null;
  if (Object.prototype.hasOwnProperty.call(body, 'oidc_issuer')) {
    const v = body.oidc_issuer;
    if (oidcSub === null || typeof v !== 'string' || !ctx.oidcIssuers.includes(v)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'oidc_issuer must be one of the issuers this mesh takes, beside an oidc_sub', code: 'OIDC_ISSUER_UNKNOWN' }));
      return;
    }
    issuer = v;
  }

  // R-454: `if_unbound: true` binds only a row that is unbound (or already
  // bound to the same subject), so a caller binding at spawn (spawner-web) can
  // never overwrite someone else's binding. It needs a string oidc_sub.
  let ifUnbound = false;
  if (Object.prototype.hasOwnProperty.call(body, 'if_unbound')) {
    if (typeof body.if_unbound !== 'boolean' || (body.if_unbound && typeof oidcSub?.value !== 'string')) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'if_unbound must be a boolean, and true only with a string oidc_sub' }));
      return;
    }
    ifUnbound = body.if_unbound;
  }
  const by = ctx.auth.mode === 'admin' ? { by_sub: ctx.auth.sub ?? null, by_issuer: ctx.auth.issuer ?? null } : { by_sub: null, by_issuer: null };

  const before = oidcSub === null || issuer === null ? undefined : oidcSubsOf(db, id)[issuer];
  // The bind, the check and the other fields in one transaction: a refused
  // conditional bind changes nothing.
  const updated = db.transaction(() => {
    if (oidcSub !== null) {
      if (ifUnbound) {
        if (!bindOidcSubIfUnbound(db, id, issuer, oidcSub.value as string)) return null;
      } else {
        setOidcSub(db, id, issuer, oidcSub.value);
      }
    }
    return updateAgent(db, id, fields);
  })();
  if (updated === null) {
    console.log(JSON.stringify({ evt: 'agent.oidc_sub_refused', agent_id: id, oidc_issuer: issuer, reason: 'OIDC_SUB_BOUND', ...by, at: Date.now() }));
    res.writeHead(409, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'the agent is bound to another subject; unbind it (oidc_sub: null) first to rebind', code: 'OIDC_SUB_BOUND' }));
    return;
  }
  if (oidcSub !== null) {
    // R-808: whoever held the name may be logged in with it still, and would get
    // the next holder's messages until their token runs out. An access token
    // isn't kept per login, so all of the agent's go; one whose credential is
    // still good comes back. A first binding, or the same again, ends nothing.
    const ended = before !== undefined && before !== oidcSub.value ? endLogins(ctx, id, 'UNBOUND', 'the name was unbound or bound to somebody else') : 0;
    console.log(JSON.stringify({
      evt: 'agent.oidc_sub_set', agent_id: id, oidc_sub: oidcSub.value, oidc_issuer: issuer,
      ...(ifUnbound ? { if_unbound: true } : {}), ...(ended > 0 ? { closed_sockets: ended } : {}),
      // Who did it: the admin's own `sub` when they used an access token.
      ...by,
      at: Date.now(),
    }));
  }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(formatAgent(updated as Agent, oidcSubsOf(db, id), ctx.oidcIssuers[0] ?? null)));
}

