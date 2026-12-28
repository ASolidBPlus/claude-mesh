/**
 * R-406 — log in with a standard OAuth 2.0 access token (an RFC 9068 JWT)
 * from a configured OIDC issuer. Off unless configured.
 *
 * What a token must be, all checked here:
 *   - signed by a key in the issuer's JWKS (RFC 7517), found through its
 *     discovery document (OIDC Discovery / RFC 8414) fetched over the pinned
 *     MESH_OIDC_CA_FILE only — or, for a mesh that runs alone, a local
 *     MESH_OIDC_JWKS_FILE through the same verifier. With MESH_OIDC_KEYS_URL
 *     both are fetched from that internal base instead of the issuer's public
 *     origin (whose rotating certificate can't be pinned): the document must
 *     still name the public issuer, and its jwks_uri the issuer's origin;
 *   - header `typ: at+jwt`, an asymmetric algorithm (RS256 or ES256, never
 *     `none` or HS*), and a `kid` that is in the JWKS;
 *   - `iss` exactly the issuer, `aud` containing MESH_OIDC_AUDIENCE, `exp`
 *     (and `nbf`) within a small fixed skew;
 *   - an identity claim (preferred_username, or `sub` by MESH_OIDC_ID_CLAIM)
 *     that is a valid mesh agent id, and a `sub` (RFC 9068 requires one; an
 *     agent's name is bound to it, token-auth.ts);
 *   - an agent's own token: no `act` (not delegated), and `client_id` equal
 *     to the identity (W-1514 M9);
 *   - signed by a key from a key set at most JWKS_MAX_AGE_MS old, or, while
 *     the issuer is unreachable, at most JWKS_STALE_LIMIT_MS (W-1514 M7).
 *
 * The admin API takes a token from the same issuer for a second audience,
 * MESH_OIDC_ADMIN_AUDIENCE (`verifyAdmin`): same keys, same checks, its
 * caller named by `sub`, and what it may do by its `scope` claim.
 *
 * R-723: more issuers beside that one, the PRIMARY, by MESH_OIDC_EXTRA_ISSUERS.
 * Each has a verifier of its own (keys, cache, retry, stale limit), and a
 * token's unverified `iss` only picks which one checks it, `iss` included.
 * W-2847: that list may also stand alone; its first entry is then the primary,
 * by its entry's own rules (certificate, algorithms, `auto_create`).
 *
 * jose does the JOSE work (signature, algorithms, claims); this module decides
 * which issuer, which keys and which identity, and turns every refusal into a
 * stable reason code for the log. Nothing here logs a token.
 */
import { readFileSync } from 'fs';
import { createLocalJWKSet, decodeJwt, errors, jwtVerify, type JSONWebKeySet, type JWTPayload } from 'jose';
import { LOCAL_ID_RE } from './db.ts';

/** What a token may be signed with, unless its issuer's entry names others (R-723). */
export const OIDC_ALGORITHMS = ['RS256', 'ES256'] as const;
const ALLOWED_ALGORITHMS = ['RS256', 'ES256', 'EdDSA'] as const;
export type OidcAlgorithm = (typeof ALLOWED_ALGORITHMS)[number];
export const OIDC_CLOCK_SKEW_S = 30;
/** An unknown `kid` refetches the JWKS at most this often. */
export const JWKS_REFETCH_MIN_MS = 60_000;
/**
 * W-1514 M7: a key set older than this is refetched before it is trusted
 * again, so a key the issuer drops stops verifying within minutes.
 */
export const JWKS_MAX_AGE_MS = 5 * 60_000;
/**
 * While the issuer can't be reached, a stale key set keeps verifying for at
 * most this long after its last successful load; after that, every token is
 * OIDC_NOT_READY until a refetch succeeds.
 */
export const JWKS_STALE_LIMIT_MS = 60 * 60_000;
const FETCH_TIMEOUT_MS = 5_000;

export interface OidcConfig {
  issuer: string;
  audience: string;
  idClaim: 'preferred_username' | 'sub';
  /** Discovery over this CA, or null when a local JWKS file is used instead. */
  caFile: string | null;
  jwksFile: string | null;
  /**
   * MESH_OIDC_KEYS_URL: an internal https base that serves the issuer's
   * discovery document and JWKS, or null to fetch them from the issuer itself.
   */
  keysUrl?: string | null;
  /** MESH_OIDC_ADMIN_AUDIENCE: the admin API's audience, or null (no admin tokens). */
  adminAudience?: string | null;
}

/** R-723: an entry of MESH_OIDC_EXTRA_ISSUERS: an issuer beside the primary, or the primary itself where the list stands alone. */
export interface ExtraIssuer extends OidcConfig {
  algorithms: readonly OidcAlgorithm[];
  /**
   * May a first login create an agent that isn't on the mesh yet?
   * MESH_OIDC_ISSUER always may (R-406); an entry has to say, so none may by
   * omission.
   */
  autoCreate: boolean;
}

export interface TokenAuthConfig {
  /** The primary issuer: MESH_OIDC_ISSUER, or without it the first of MESH_OIDC_EXTRA_ISSUERS (W-2847). */
  oidc: OidcConfig | ExtraIssuer | null;
  /** The others of MESH_OIDC_EXTRA_ISSUERS; absent when there are none. */
  extraIssuers?: ExtraIssuer[];
  /** MESH_STATIC_TOKENS: per-agent tokens accepted (the default) or not. */
  staticTokens: boolean;
  /** MESH_ADMIN_STATIC_TOKEN: MESH_ADMIN_TOKEN (and _PREV) accepted (the default) or not. */
  adminStaticToken: boolean;
  /** MESH_METRICS_STATIC_TOKEN: MESH_METRICS_TOKEN accepted (the default) or not. */
  metricsStaticToken: boolean;
}

export type ConfigParse = { ok: true; config: TokenAuthConfig } | { ok: false; error: string };

/**
 * The only settings: MESH_OIDC_ISSUER, MESH_OIDC_AUDIENCE, MESH_OIDC_CA_FILE,
 * MESH_OIDC_ID_CLAIM, MESH_OIDC_JWKS_FILE, MESH_OIDC_ADMIN_AUDIENCE,
 * MESH_OIDC_KEYS_URL, MESH_OIDC_EXTRA_ISSUERS (parseExtraIssuers), and the
 * switches MESH_STATIC_TOKENS, MESH_ADMIN_STATIC_TOKEN and
 * MESH_METRICS_STATIC_TOKEN. All unset is exactly today. Half a configuration,
 * a file that can't be read, or a switch that would leave nobody able to get
 * in refuses to start.
 */
export function parseTokenAuthConfig(env: Record<string, string | undefined>): ConfigParse {
  const v = (k: string) => { const s = env[k]; return s === undefined || s === '' ? null : s; };
  const issuer = v('MESH_OIDC_ISSUER');
  const audience = v('MESH_OIDC_AUDIENCE');
  const caFile = v('MESH_OIDC_CA_FILE');
  const jwksFile = v('MESH_OIDC_JWKS_FILE');
  const idClaimRaw = v('MESH_OIDC_ID_CLAIM');
  const adminAudience = v('MESH_OIDC_ADMIN_AUDIENCE');
  const keysUrl = v('MESH_OIDC_KEYS_URL');

  const switches: Record<string, boolean> = {};
  for (const name of ['MESH_STATIC_TOKENS', 'MESH_ADMIN_STATIC_TOKEN', 'MESH_METRICS_STATIC_TOKEN']) {
    const raw = v(name);
    if (raw !== null && raw !== 'on' && raw !== 'off') return { ok: false, error: `${name} must be "on" or "off", got "${raw}"` };
    switches[name] = raw !== 'off';
  }
  const staticTokens = switches.MESH_STATIC_TOKENS!;
  const adminStaticToken = switches.MESH_ADMIN_STATIC_TOKEN!;
  const metricsStaticToken = switches.MESH_METRICS_STATIC_TOKEN!;
  const extra = parseExtraIssuers(v('MESH_OIDC_EXTRA_ISSUERS'));
  if (!extra.ok) return { ok: false, error: `MESH_OIDC_EXTRA_ISSUERS: ${extra.error}` };
  // W-2847: the list alone, with no issuer of the settings' own: its first entry
  // is the primary. A setting left over from one would say nothing: refused.
  const listAlone = issuer === null && extra.issuers.length > 0;
  const leftOver = ['MESH_OIDC_AUDIENCE', 'MESH_OIDC_CA_FILE', 'MESH_OIDC_JWKS_FILE', 'MESH_OIDC_ID_CLAIM', 'MESH_OIDC_ADMIN_AUDIENCE', 'MESH_OIDC_KEYS_URL'].filter((name) => v(name) !== null);
  if (listAlone && leftOver.length > 0) return { ok: false, error: `${leftOver.join(', ')} set without MESH_OIDC_ISSUER: with MESH_OIDC_EXTRA_ISSUERS alone, each issuer's settings are in its entry` };
  if (extra.issuers.some((e) => e.issuer === issuer)) return { ok: false, error: `MESH_OIDC_EXTRA_ISSUERS: ${issuer} is already MESH_OIDC_ISSUER` };
  // An off switch with nothing in its place locks everyone out of that door.
  const noAdminTokens = adminAudience === null && extra.issuers.every((e) => e.adminAudience === null);
  const missing = listAlone ? '"admin_audience" in MESH_OIDC_EXTRA_ISSUERS' : 'MESH_OIDC_ADMIN_AUDIENCE';
  if (noAdminTokens && !adminStaticToken) return { ok: false, error: `MESH_ADMIN_STATIC_TOKEN=off with no ${missing}: nobody could use the admin API` };
  if (noAdminTokens && !metricsStaticToken) return { ok: false, error: `MESH_METRICS_STATIC_TOKEN=off with no ${missing}: nobody could scrape /metrics` };
  // W-1514 L12: with OIDC on, which static tokens still work is said, not
  // defaulted, so a switch-on can't leave one on by omission.
  const unset = ['MESH_STATIC_TOKENS', 'MESH_ADMIN_STATIC_TOKEN', 'MESH_METRICS_STATIC_TOKEN'].filter((name) => v(name) === null);
  const unsaid = { ok: false as const, error: `${listAlone ? 'MESH_OIDC_EXTRA_ISSUERS' : 'MESH_OIDC_ISSUER'} is set, so ${unset.join(', ')} must each be set to "on" or "off"` };

  if (listAlone) {
    if (unset.length > 0) return unsaid;
    const [first, ...rest] = extra.issuers;
    return { ok: true, config: { oidc: first!, ...(rest.length === 0 ? {} : { extraIssuers: rest }), staticTokens, adminStaticToken, metricsStaticToken } };
  }

  if (issuer === null && audience === null && caFile === null && jwksFile === null && idClaimRaw === null && adminAudience === null && keysUrl === null) {
    if (!staticTokens) return { ok: false, error: 'MESH_STATIC_TOKENS=off with no MESH_OIDC_ISSUER: no agent could log in' };
    return { ok: true, config: { oidc: null, staticTokens, adminStaticToken, metricsStaticToken } };
  }
  if (issuer === null) return { ok: false, error: 'MESH_OIDC_* is partly set but MESH_OIDC_ISSUER is not' };
  if (audience === null) return { ok: false, error: 'MESH_OIDC_ISSUER is set but MESH_OIDC_AUDIENCE is not' };
  // Distinct, so an agent's login token can never be an admin credential.
  if (adminAudience === audience) return { ok: false, error: 'MESH_OIDC_ADMIN_AUDIENCE must differ from MESH_OIDC_AUDIENCE' };
  let url: URL;
  try { url = new URL(issuer); } catch { return { ok: false, error: 'MESH_OIDC_ISSUER is not a URL' }; }
  if (url.protocol !== 'https:') return { ok: false, error: 'MESH_OIDC_ISSUER must be https' };
  if (idClaimRaw !== null && idClaimRaw !== 'preferred_username' && idClaimRaw !== 'sub') {
    return { ok: false, error: 'MESH_OIDC_ID_CLAIM must be "preferred_username" or "sub"' };
  }
  if (keysUrl !== null) {
    let k: URL;
    try { k = new URL(keysUrl); } catch { return { ok: false, error: 'MESH_OIDC_KEYS_URL is not a URL' }; }
    if (k.protocol !== 'https:') return { ok: false, error: 'MESH_OIDC_KEYS_URL must be https' };
    if (jwksFile !== null) return { ok: false, error: 'MESH_OIDC_KEYS_URL is for discovery; it can\'t be used with MESH_OIDC_JWKS_FILE' };
  }
  if (jwksFile === null && caFile === null) return { ok: false, error: 'MESH_OIDC_ISSUER needs MESH_OIDC_CA_FILE (discovery over the pinned CA), or MESH_OIDC_JWKS_FILE for a local JWKS' };
  for (const [name, file] of [['MESH_OIDC_CA_FILE', caFile], ['MESH_OIDC_JWKS_FILE', jwksFile]] as const) {
    if (file === null) continue;
    try { readFileSync(file); } catch (err) { return { ok: false, error: `${name} can't be read: ${(err as Error).message}` }; }
  }
  if (jwksFile !== null) {
    const parsed = parseJwks(readFileSync(jwksFile, 'utf8'));
    if (parsed === null) return { ok: false, error: 'MESH_OIDC_JWKS_FILE is not a JWKS ({"keys": [...]})' };
  }
  if (unset.length > 0) return unsaid;
  return {
    ok: true,
    config: {
      oidc: { issuer, audience, idClaim: idClaimRaw ?? 'preferred_username', caFile: jwksFile === null ? caFile : null, jwksFile, keysUrl, adminAudience },
      ...(extra.issuers.length === 0 ? {} : { extraIssuers: extra.issuers }),
      staticTokens, adminStaticToken, metricsStaticToken,
    },
  };
}

const EXTRA_ISSUER_FIELDS = new Set(['issuer', 'audience', 'admin_audience', 'keys_url', 'id_claim', 'ca_file', 'public_ca', 'algorithms', 'auto_create']);

/** An https URL, or null. */
const httpsUrl = (raw: unknown): string | null => {
  if (typeof raw !== 'string') return null;
  try { return new URL(raw).protocol === 'https:' ? raw : null; } catch { return null; }
};

/**
 * MESH_OIDC_EXTRA_ISSUERS (R-723): inline JSON (starts with `[`) or a path to a
 * JSON file, as MESH_METRICS_CLASSES. A list of issuers beside the primary, or
 * the primary and those beside it (W-2847).
 * Every refusal names the entry by its 1-based position. What an entry leaves
 * out is the narrow choice: no admin API, no EdDSA, no agent created by a
 * login. How its certificate is checked has no default, so an unpinned one is
 * always written down.
 */
export function parseExtraIssuers(raw: string | null): { ok: true; issuers: ExtraIssuer[] } | { ok: false; error: string } {
  if (raw === null) return { ok: true, issuers: [] };
  let text = raw;
  if (!raw.trimStart().startsWith('[')) {
    try { text = readFileSync(raw, 'utf8'); } catch (err) {
      return { ok: false, error: `not inline JSON (no leading "[") and the file ${JSON.stringify(raw)} can't be read: ${(err as Error).message}` };
    }
  }
  let doc: unknown;
  try { doc = JSON.parse(text); } catch (err) { return { ok: false, error: `not valid JSON: ${(err as Error).message}` }; }
  if (!Array.isArray(doc)) return { ok: false, error: 'must be a JSON array of issuers' };

  const issuers: ExtraIssuer[] = [];
  for (let i = 0; i < doc.length; i++) {
    const e = doc[i] as Record<string, unknown>;
    const refuse = (reason: string) => ({ ok: false as const, error: `issuer ${i + 1}: ${reason}` });
    if (e === null || typeof e !== 'object' || Array.isArray(e)) return refuse('must be an object');
    const unknown = Object.keys(e).find((k) => !EXTRA_ISSUER_FIELDS.has(k));
    if (unknown !== undefined) return refuse(`unknown field ${JSON.stringify(unknown)}; allowed: ${[...EXTRA_ISSUER_FIELDS].join(', ')}`);

    const issuer = httpsUrl(e.issuer);
    if (issuer === null) return refuse('"issuer" must be an https URL');
    if (issuers.some((x) => x.issuer === issuer)) return refuse(`${issuer} is listed twice`);
    if (typeof e.audience !== 'string' || e.audience === '') return refuse('"audience" must be a non-empty string');
    if (e.admin_audience !== undefined && (typeof e.admin_audience !== 'string' || e.admin_audience === '')) return refuse('"admin_audience" must be a non-empty string');
    // Distinct, so an agent's login token can never be an admin credential.
    if (e.admin_audience === e.audience) return refuse('"admin_audience" must differ from "audience"');
    if (e.keys_url !== undefined && httpsUrl(e.keys_url) === null) return refuse('"keys_url" must be an https URL');
    if (e.id_claim !== undefined && e.id_claim !== 'preferred_username' && e.id_claim !== 'sub') return refuse('"id_claim" must be "preferred_username" or "sub"');
    if (e.public_ca !== undefined && e.public_ca !== true) return refuse('"public_ca" can only be true; leave it out to pin "ca_file"');
    if ((e.ca_file === undefined) === (e.public_ca === undefined)) return refuse('give exactly one of "ca_file" (a pinned CA) or "public_ca": true (any publicly trusted certificate)');
    if (e.ca_file !== undefined) {
      if (typeof e.ca_file !== 'string' || e.ca_file === '') return refuse('"ca_file" must be a path');
      try { readFileSync(e.ca_file); } catch (err) { return refuse(`"ca_file" can't be read: ${(err as Error).message}`); }
    }
    if (e.algorithms !== undefined && (!Array.isArray(e.algorithms) || e.algorithms.length === 0 || !e.algorithms.every((a) => ALLOWED_ALGORITHMS.includes(a as OidcAlgorithm)))) {
      return refuse(`"algorithms" must be a non-empty list of ${ALLOWED_ALGORITHMS.join(', ')}`);
    }
    if (e.auto_create !== undefined && typeof e.auto_create !== 'boolean') return refuse('"auto_create" must be true or false');
    issuers.push({
      issuer,
      audience: e.audience,
      idClaim: (e.id_claim as OidcConfig['idClaim'] | undefined) ?? 'preferred_username',
      caFile: (e.ca_file as string | undefined) ?? null,
      jwksFile: null,
      keysUrl: (e.keys_url as string | undefined) ?? null,
      adminAudience: (e.admin_audience as string | undefined) ?? null,
      algorithms: (e.algorithms as OidcAlgorithm[] | undefined) ?? OIDC_ALGORITHMS,
      autoCreate: e.auto_create === true,
    });
  }
  return { ok: true, issuers };
}

function parseJwks(text: string): JSONWebKeySet | null {
  try {
    const doc = JSON.parse(text) as { keys?: unknown };
    return Array.isArray(doc.keys) ? (doc as JSONWebKeySet) : null;
  } catch {
    return null;
  }
}

/** Why a token was refused: stable codes for the log, never the token. */
export type OidcRefusal =
  | 'OIDC_NOT_READY' | 'MALFORMED' | 'WRONG_TYP' | 'BAD_ALG' | 'NO_KID' | 'UNKNOWN_KID' | 'BAD_SIGNATURE'
  | 'WRONG_ISSUER' | 'WRONG_AUDIENCE' | 'EXPIRED' | 'NOT_YET_VALID' | 'NO_IDENTITY' | 'BAD_IDENTITY' | 'NO_SUB'
  | 'ADMIN_OFF' | 'ACTOR_TOKEN' | 'CLIENT_MISMATCH' | 'UNKNOWN_ISSUER';

/**
 * A refusal: why, and what the token claimed. `issuer` is the configured issuer
 * whose verifier refused it, null when the token named none of them.
 */
type Refused = { ok: false; reason: OidcRefusal; claimed: string | null; issuer: string | null };

/**
 * `issuer` is whose word this is: `sub` means something only beside it (R-723).
 * `autoCreate` is whether that issuer may bring in a name the mesh doesn't have.
 */
export type OidcResult = { ok: true; identity: string; sub: string; exp: number; issuer: string; autoCreate: boolean } | Refused;

/** An admin token: who (`sub`) and what it may do (`scope`, RFC 9068 §2.2.3). */
export type OidcAdminResult = { ok: true; sub: string; scopes: ReadonlySet<string>; exp: number; issuer: string } | Refused;

/** Longest `sub` kept, for a log line or a binding. */
const SUB_MAX = 256;

/**
 * `scope` as RFC 9068 and RFC 8693 carry it: one string, space-separated. Any
 * other shape (absent, an array, a number) is no scopes at all, so it grants
 * nothing.
 */
export function scopesOf(payload: JWTPayload): ReadonlySet<string> {
  const raw = payload.scope;
  if (typeof raw !== 'string') return new Set();
  return new Set(raw.split(' ').filter((s) => s !== ''));
}

/** A compact JWS shape: three base64url parts. Static mesh tokens are hex, so never match. */
export const looksLikeJwt = (t: string) => /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(t);

export interface OidcVerifier {
  /** Every issuer whose tokens this takes, the primary first. */
  readonly issuers: readonly [string, ...string[]];
  /** Whether any of them has an admin audience: if none has, no admin access token is accepted. */
  readonly takesAdmin: boolean;
  /** True once a JWKS has loaded (every issuer's, for more than one); until then that issuer's tokens are OIDC_NOT_READY. */
  ready(): boolean;
  verify(token: string): Promise<OidcResult>;
  /** The same checks against MESH_OIDC_ADMIN_AUDIENCE; ADMIN_OFF when it is unset. */
  verifyAdmin(token: string): Promise<OidcAdminResult>;
  stop(): void;
}

/** What an issuer's tokens may be signed with, and whether they may bring in new agents: fixed for MESH_OIDC_ISSUER, an entry's own. */
export const issuerRules = (config: OidcConfig | ExtraIssuer): Pick<ExtraIssuer, 'algorithms' | 'autoCreate'> =>
  'autoCreate' in config ? config : { algorithms: OIDC_ALGORITHMS, autoCreate: true };

/**
 * R-723: one verifier over several issuers, the primary first. With one issuer
 * it is that issuer's verifier itself, so nothing changes for it.
 */
export function createOidcVerifiers(first: OidcConfig, extra: readonly ExtraIssuer[], deps: Parameters<typeof createOidcVerifier>[1] = {}): OidcVerifier {
  const primary = createOidcVerifier(first, deps);
  if (extra.length === 0) return primary;
  const all = [primary, ...extra.map((c) => createOidcVerifier(c, deps))];
  const byIssuer = new Map(all.map((v) => [v.issuers[0], v]));
  /** The claims before any check: enough to pick a verifier and to name a refusal in the log, never to trust. */
  const unverified = (token: string): JWTPayload => { try { return decodeJwt(token); } catch { return {}; } };
  const pick = (token: string, claim: 'preferred_username' | 'sub'): OidcVerifier | Refused => {
    const claims = unverified(token);
    const v = typeof claims.iss === 'string' ? byIssuer.get(claims.iss) : undefined;
    const claimed = claims[claim];
    return v ?? { ok: false, reason: 'UNKNOWN_ISSUER', claimed: typeof claimed === 'string' ? claimed.slice(0, 128) : null, issuer: null };
  };
  return {
    issuers: [first.issuer, ...extra.map((c) => c.issuer)],
    takesAdmin: all.some((v) => v.takesAdmin),
    ready: () => all.every((v) => v.ready()),
    verify: async (token) => { const v = pick(token, 'preferred_username'); return 'verify' in v ? v.verify(token) : v; },
    verifyAdmin: async (token) => { const v = pick(token, 'sub'); return 'verify' in v ? v.verifyAdmin(token) : v; },
    stop: () => { for (const v of all) v.stop(); },
  };
}

/**
 * The verifier of one issuer. With discovery, the first load runs in the background and
 * retries with backoff: an issuer that is down at boot never stops the mesh,
 * it only refuses OIDC logins until the keys load (static tokens are
 * unaffected). `fetchImpl` and `now` are seams for tests.
 */
export function createOidcVerifier(
  config: OidcConfig | ExtraIssuer,
  deps: { fetchImpl?: typeof fetch; now?: () => number; log?: (fields: Record<string, unknown>) => void } = {},
): OidcVerifier {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const now = deps.now ?? Date.now;
  const log = deps.log ?? ((f) => console.log(JSON.stringify({ evt: 'oidc', ...f, at: Date.now() })));
  const { algorithms, autoCreate } = issuerRules(config);
  // null = the publicly trusted CAs, which only `public_ca` (or a local JWKS file, never fetched) leads to.
  const ca = config.caFile === null ? null : readFileSync(config.caFile, 'utf8');
  let keys: ReturnType<typeof createLocalJWKSet> | null = null;
  let kids = new Set<string>();
  let lastFetch = 0;
  /** When the key set in use was loaded (M7: its age). */
  let loadedAt = 0;
  let inflight: Promise<void> | null = null;
  let stopped = false;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;

  const install = (jwks: JSONWebKeySet) => {
    keys = createLocalJWKSet(jwks);
    kids = new Set(jwks.keys.map((k) => k.kid).filter((k): k is string => typeof k === 'string'));
    loadedAt = now();
  };

  const getJson = async (url: string): Promise<unknown> => {
    const res = await fetchImpl(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS), ...(ca === null ? {} : { tls: { ca } }) } as RequestInit);
    if (!res.ok) throw new Error(`${url} answered ${res.status}`);
    return res.json();
  };

  /** Discovery, then the JWKS it names. Both over the pinned CA. */
  const keysUrl = config.keysUrl ?? null;
  const keysBase = (keysUrl ?? config.issuer).replace(/\/$/, '');
  const fetchKeys = async (): Promise<void> => {
    lastFetch = now();
    const disco = (await getJson(`${keysBase}/.well-known/openid-configuration`)) as { issuer?: unknown; jwks_uri?: unknown };
    if (disco.issuer !== config.issuer) throw new Error('the discovery document names a different issuer');
    if (typeof disco.jwks_uri !== 'string' || !disco.jwks_uri.startsWith('https://')) throw new Error('the discovery document has no https jwks_uri');
    let jwksUrl = disco.jwks_uri;
    if (keysUrl !== null) {
      // The document names the public URL; the keys come from the same path
      // (and query) on the internal base, never from the public origin.
      let u: URL;
      try { u = new URL(disco.jwks_uri); } catch { throw new Error('the discovery document\'s jwks_uri is not a URL'); }
      if (u.origin !== new URL(config.issuer).origin) throw new Error('the discovery document\'s jwks_uri is not on the issuer\'s origin');
      jwksUrl = `${keysBase}${u.pathname}${u.search}`;
    }
    const jwks = await getJson(jwksUrl);
    if (parseJwks(JSON.stringify(jwks)) === null) throw new Error('jwks_uri did not answer a JWKS');
    install(jwks as JSONWebKeySet);
    log({ outcome: 'jwks_loaded', issuer: config.issuer, keys: kids.size });
  };
  /** One refetch at a time, however many verifies want it. */
  const refetch = (): Promise<void> => (inflight ??= fetchKeys().finally(() => { inflight = null; }));

  if (config.jwksFile !== null) {
    install(parseJwks(readFileSync(config.jwksFile, 'utf8'))!);
    log({ outcome: 'jwks_loaded', issuer: config.issuer, keys: kids.size, source: 'file' });
  } else {
    let delay = 1_000;
    const attempt = () => {
      if (stopped) return;
      fetchKeys().catch((err) => {
        log({ outcome: 'jwks_unavailable', issuer: config.issuer, error: (err as Error).message, retry_ms: delay });
        retryTimer = setTimeout(attempt, delay);
        retryTimer.unref?.();
        delay = Math.min(delay * 2, 60_000);
      });
    };
    attempt();
  }

  const claimedOf = (token: string, claim: string): string | null => {
    try {
      const v = decodeJwt(token)[claim];
      return typeof v === 'string' ? v.slice(0, 128) : null;
    } catch { return null; }
  };

  /** Signature, header and registered claims for one audience: the payload, or why not. */
  const check = async (token: string, audience: string): Promise<{ ok: true; payload: JWTPayload } | { ok: false; reason: OidcRefusal }> => {
    const no = (reason: OidcRefusal) => ({ ok: false as const, reason });
    if (keys === null) return no('OIDC_NOT_READY');
    // W-1514 M7: a key set past its maximum age is refetched first (at most
    // once a minute while that fails), so a key the issuer has dropped stops
    // verifying. If the issuer can't be reached the cached set is kept, but
    // only up to JWKS_STALE_LIMIT_MS after its last good load.
    if (config.jwksFile === null && now() - loadedAt > JWKS_MAX_AGE_MS) {
      // A verify that arrives while a refetch is running waits for it, rather
      // than trusting the set that refetch may be about to drop a key from.
      if (inflight !== null) {
        try { await inflight; } catch { /* logged by the caller that started it */ }
      } else if (now() - lastFetch >= JWKS_REFETCH_MIN_MS) {
        try { await refetch(); } catch (err) { log({ outcome: 'jwks_stale_refetch_failed', issuer: config.issuer, error: (err as Error).message, age_ms: now() - loadedAt }); }
      }
      if (now() - loadedAt > JWKS_STALE_LIMIT_MS) return no('OIDC_NOT_READY');
    }
    let header: { alg?: unknown; kid?: unknown; typ?: unknown };
    try {
      header = JSON.parse(Buffer.from(token.split('.')[0]!, 'base64url').toString('utf8')) as typeof header;
    } catch { return no('MALFORMED'); }
    if (!(algorithms as readonly unknown[]).includes(header.alg)) return no('BAD_ALG');
    if (typeof header.kid !== 'string' || header.kid === '') return no('NO_KID');
    if (!kids.has(header.kid)) {
      // A rotated key: refetch, but at most once a minute, so a stream of
      // made-up kids can't make the mesh hammer the issuer.
      if (config.jwksFile === null && now() - lastFetch >= JWKS_REFETCH_MIN_MS) {
        try { await refetch(); } catch (err) { log({ outcome: 'jwks_refetch_failed', issuer: config.issuer, error: (err as Error).message }); }
      }
      if (!kids.has(header.kid)) return no('UNKNOWN_KID');
    }
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(token, keys, {
        issuer: config.issuer,
        audience,
        algorithms: [...algorithms],
        typ: 'at+jwt',
        clockTolerance: OIDC_CLOCK_SKEW_S,
        requiredClaims: ['exp'],
        currentDate: new Date(now()),
      }));
    } catch (err) {
      if (err instanceof errors.JWTExpired) return no('EXPIRED');
      if (err instanceof errors.JWTClaimValidationFailed) {
        if (err.claim === 'iss') return no('WRONG_ISSUER');
        if (err.claim === 'aud') return no('WRONG_AUDIENCE');
        if (err.claim === 'nbf') return no('NOT_YET_VALID');
        if (err.claim === 'typ') return no('WRONG_TYP');
        if (err.claim === 'exp') return no('EXPIRED');
        return no('MALFORMED');
      }
      if (err instanceof errors.JOSEAlgNotAllowed) return no('BAD_ALG');
      if (err instanceof errors.JWSSignatureVerificationFailed) return no('BAD_SIGNATURE');
      if (err instanceof errors.JWKSNoMatchingKey) return no('UNKNOWN_KID');
      return no('MALFORMED');
    }
    return { ok: true, payload };
  };

  const subOf = (payload: JWTPayload): string | null =>
    typeof payload.sub === 'string' && payload.sub !== '' && payload.sub.length <= SUB_MAX ? payload.sub : null;

  const verify = async (token: string): Promise<OidcResult> => {
    const claimed = claimedOf(token, config.idClaim);
    const no = (reason: OidcRefusal) => ({ ok: false as const, reason, claimed, issuer: config.issuer });
    const c = await check(token, config.audience);
    if (!c.ok) return no(c.reason);
    const { payload } = c;
    const identity = payload[config.idClaim];
    if (typeof identity !== 'string' || identity === '') return no('NO_IDENTITY');
    // The mesh's id grammar, which has no `+` or `:`: an identity can't name
    // an alias or a remote address.
    if (!LOCAL_ID_RE.test(identity)) return no('BAD_IDENTITY');
    const sub = subOf(payload);
    if (sub === null) return no('NO_SUB');
    // W-1514 M9: an agent's own token only. A delegated (token-exchange) token
    // names an actor (RFC 8693 `act`), and an agent's client_credentials token
    // has its client id equal to its identity; anything else (a person's
    // exchanged token, another service's token) is not an agent login.
    if (payload.act !== undefined) return no('ACTOR_TOKEN');
    if (payload.client_id !== identity) return no('CLIENT_MISMATCH');
    return { ok: true, identity, sub, exp: payload.exp!, issuer: config.issuer, autoCreate };
  };

  const adminAudience = config.adminAudience ?? null;
  const verifyAdmin = async (token: string): Promise<OidcAdminResult> => {
    const claimed = claimedOf(token, 'sub');
    const no = (reason: OidcRefusal) => ({ ok: false as const, reason, claimed, issuer: config.issuer });
    if (adminAudience === null) return no('ADMIN_OFF');
    const c = await check(token, adminAudience);
    if (!c.ok) return no(c.reason);
    const sub = subOf(c.payload);
    if (sub === null) return no('NO_SUB');
    // W-2847: as in `verify`, never one swapped for somebody else's (`act`).
    // `sub` is then that somebody, not who holds the token, and an issuer may
    // not have asked whether they may have its scopes.
    if (c.payload.act !== undefined) return no('ACTOR_TOKEN');
    return { ok: true, sub, scopes: scopesOf(c.payload), exp: c.payload.exp!, issuer: config.issuer };
  };

  return {
    issuers: [config.issuer],
    takesAdmin: adminAudience !== null,
    ready: () => keys !== null,
    verify,
    verifyAdmin,
    stop: () => { stopped = true; if (retryTimer !== null) clearTimeout(retryTimer); },
  };
}
