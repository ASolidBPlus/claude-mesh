/**
 * R-406 — the one place an agent credential is turned into an agent, for
 * every door that takes one: WS auth (ws-server), the agent-token routes on
 * the admin port (http-admin -> admin-ctx) and on the agent port (ws-server's
 * agent door). The admin token is never handled here.
 *
 * A credential is either a per-agent static token (hex, looked up by hash, as
 * always) or an OIDC access token (a JWT, verified by oidc.ts). Static tokens
 * can be switched off (MESH_STATIC_TOKENS=off); a JWT is refused unless OIDC
 * is configured. An OIDC identity that isn't on the mesh yet is created on its
 * first valid login and bound to the token's `sub`. An existing agent logs in
 * by OIDC only once an admin has bound it (W-1514 H3): unbound is refused
 * (OIDC_UNBOUND), and a different `sub` is refused (SUB_MISMATCH), so a row
 * that predates OIDC, or a name renamed or reused in the issuer, can't be
 * taken over.
 *
 * R-723: with more than one issuer, a name is bound at each of them apart. A
 * token's `sub` is compared only with the one bound for the issuer that signed
 * it, and an extra issuer creates no agent unless its config says it may.
 */
import type { Database } from 'bun:sqlite';
import { generateToken, hashToken } from './auth.ts';
import { RESERVED_ALIAS, agentIdRefusal, oidcSubState, setOidcSub, getAgentByToken, getLivePeerKeyForAlias, getPeerByAlias, registerAgent } from './db.ts';
import { OIDC_CLOCK_SKEW_S, looksLikeJwt, type OidcRefusal, type OidcVerifier } from './oidc.ts';

export interface TokenAuth {
  oidc: OidcVerifier | null;
  staticTokens: boolean;
}

/** Today's behaviour: static tokens only. */
export const STATIC_ONLY: TokenAuth = { oidc: null, staticTokens: true };

export type AgentAuthResult =
  | { ok: true; agentId: string; via: 'static' | 'oidc'; exp: number | null; created: boolean; /** Who signed the token; null for a static one. */ issuer: string | null; /** Who the token is for at that issuer; null for a static one. */ sub: string | null }
  | { ok: false; reason: OidcRefusal | 'OIDC_OFF' | 'STATIC_TOKENS_OFF' | 'UNKNOWN_TOKEN' | 'IDENTITY_UNAVAILABLE' | 'SUB_MISMATCH' | 'OIDC_UNBOUND'; claimed: string | null; issuer?: string | null };

export const isOidcToken = (token: string) => looksLikeJwt(token);

/**
 * Verify a JWT and make sure its identity is an agent here. The token itself
 * is never logged by anything this calls.
 */
export async function authenticateJwt(db: Database, token: string, auth: TokenAuth): Promise<AgentAuthResult> {
  if (auth.oidc === null) return { ok: false, reason: 'OIDC_OFF', claimed: null };
  const v = await auth.oidc.verify(token);
  if (!v.ok) return { ok: false, reason: v.reason, claimed: v.claimed, issuer: v.issuer };
  const no = (reason: Extract<AgentAuthResult, { ok: false }>['reason']) => ({ ok: false as const, reason, claimed: v.identity, issuer: v.issuer });
  const binding = subRefusal(db, v.identity, v.issuer, v.sub);
  if (binding !== 'missing') {
    if (binding !== null) return no(binding);
    return { ok: true, agentId: v.identity, via: 'oidc', exp: v.exp, created: false, issuer: v.issuer, sub: v.sub };
  }
  // R-723: a free name can't be taken through an issuer that isn't meant to bring in new agents.
  if (!v.autoCreate) return no('OIDC_UNBOUND');
  // First login: registration's rules for a new id (handleAgentPost), and no
  // token anyone holds. The hash is of a random value thrown away at once, so
  // the agent's only way in is the issuer.
  if (agentIdRefusal(v.identity) !== null) return no('BAD_IDENTITY');
  if (v.identity === RESERVED_ALIAS || getPeerByAlias(db, v.identity) !== null || getLivePeerKeyForAlias(db, v.identity, Date.now()) !== null) {
    return no('IDENTITY_UNAVAILABLE');
  }
  db.transaction(() => {
    registerAgent(db, { id: v.identity, token_hash: hashToken(generateToken()), hostname: `claude-${v.identity}` });
    setOidcSub(db, v.identity, v.issuer, v.sub);
  })();
  console.log(JSON.stringify({ evt: 'agent.registered', agent_id: v.identity, via: 'oidc', issuer: v.issuer, at: Date.now() }));
  return { ok: true, agentId: v.identity, via: 'oidc', exp: v.exp, created: true, issuer: v.issuer, sub: v.sub };
}

/**
 * Why an OIDC login (or re-auth, ws-server) as `id` with `issuer`'s `sub` is
 * refused, or null when the row is bound to that `sub` there; 'missing' when there is no row.
 */
export function subRefusal(db: Database, id: string, issuer: string, sub: string): 'SUB_MISMATCH' | 'OIDC_UNBOUND' | 'missing' | null {
  const state = oidcSubState(db, id, issuer, sub);
  return state === 'bound' ? null : state === 'unbound' ? 'OIDC_UNBOUND' : state === 'mismatch' ? 'SUB_MISMATCH' : 'missing';
}

/** Any agent credential presented to an HTTP door. */
export async function authenticateAgentCredential(db: Database, token: string, auth: TokenAuth): Promise<AgentAuthResult> {
  if (isOidcToken(token)) return authenticateJwt(db, token, auth);
  if (!auth.staticTokens) return { ok: false, reason: 'STATIC_TOKENS_OFF', claimed: null };
  const agent = getAgentByToken(db, token);
  return agent === null ? { ok: false, reason: 'UNKNOWN_TOKEN', claimed: null } : { ok: true, agentId: agent.id, via: 'static', exp: null, created: false, issuer: null, sub: null };
}

/**
 * R-768: does a credential accepted a while ago still stand for the same agent?
 * An HTTP request is let in on its headers, but its body can take minutes, and
 * the agent may be removed or its token replaced meanwhile. A row that only has
 * the same name doesn't count.
 *
 * Synchronous on purpose: the caller acts in the same breath, so nothing can
 * change in between. An access token's signature isn't checked again, since that
 * can't have changed.
 */
export function stillSameAgent(db: Database, token: string, who: Extract<AgentAuthResult, { ok: true }>): boolean {
  if (who.issuer === null || who.sub === null) return getAgentByToken(db, token)?.id === who.agentId;
  if (who.exp !== null && Date.now() >= (who.exp + OIDC_CLOCK_SKEW_S) * 1000) return false;
  return subRefusal(db, who.agentId, who.issuer, who.sub) === null;
}
