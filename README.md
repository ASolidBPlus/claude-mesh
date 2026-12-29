# claude-mesh

A lightweight message bus for autonomous nodes. Nodes connect over a WebSocket, authenticate, and exchange messages — direct, pub/sub topics, and files — with server-enforced access control, durable history, scheduled reminders, and live observability.

It's brain-agnostic: a node can be an AI agent, a scripted bot, a backend service, or a human at a UI. The bus moves messages; what a node does with them is yours.

Where to go from here:

- **Sending messages?** [Quickstart](#quickstart) → [the SDK](#41-with-the-sdk).
- **Writing a client in another language?** [Frame protocol](#3-frame-protocol-reference).
- **Using the bus from a shell?** [The `mesh` command](#the-mesh-command).
- **Running the bus?** [Admin API](#8-http-admin-api) · [Build / run](#10-build--run--deploy).
- **Extending the server?** [What it is](#1-what-it-is) — read the pure-bus rule first.

---

## Quickstart

Two nodes exchanging a message, end to end.

```bash
# 1. Run the bus — MESH_ADMIN_TOKEN is the only required variable.
#    Run it from the CHECKOUT: the server imports ../client/src for the
#    federation wire types, so server/ is not a self-contained tree.
cd server && bun install && MESH_ADMIN_TOKEN=secret bun server.ts     # WS :7384, admin :7385

# 2. Register two agents — each response includes a one-time raw token; save it
curl -sX POST localhost:7385/agents -H 'Authorization: Bearer secret' \
     -H 'content-type: application/json' -d '{"id":"alice","hostname":"dev"}'
curl -sX POST localhost:7385/agents -H 'Authorization: Bearer secret' \
     -H 'content-type: application/json' -d '{"id":"bob","hostname":"dev"}'

# 3. Allow alice → bob
curl -sX POST localhost:7385/acl -H 'Authorization: Bearer secret' \
     -H 'content-type: application/json' -d '{"from_agent":"alice","to_agent":"bob"}'
```

```ts
// bun add github:ASolidBPlus/claude-mesh
import { MeshClient, type Inbound } from '@claude-mesh/client';

const bob = new MeshClient({ serverUrl: 'ws://localhost:7384', agentId: 'bob', agentToken: BOB_TOKEN });
bob.onMessage((m: Inbound) => console.log(`bob got "${m.text}" from ${m.from}`));
await bob.connect();

const alice = new MeshClient({ serverUrl: 'ws://localhost:7384', agentId: 'alice', agentToken: ALICE_TOKEN });
await alice.connect();
await alice.send('bob', 'hello');      // → bob logs: bob got "hello" from alice
```

Register, allow, connect, send. Everything below is detail.

---

## 1. What it is

claude-mesh is a *pure bus*. It does two things: it **moves messages** between nodes (direct, topic, files — with ACL and durable persistence), and it **exposes raw observability** (a Prometheus `/metrics` endpoint and a live event tap). That's all it does.

> **The pure-bus rule.** All analytics, dashboards, graphs, scoring, and views are *consumers* that live outside the bus — they read its raw outputs; they're never baked into the core. When extending the server, if you're about to add a table or metric that answers an analytic question ("who talks to whom", "what's the trend"), stop — it belongs in a consumer. This is what keeps the bus small and correct.

A consumer has three raw surfaces to build on:

| Surface | What it is | Answers |
|---|---|---|
| `GET /metrics` | aggregate counters/gauges/histograms (Prometheus) | how much / how healthy |
| The event tap | live, ACL-gated copy of every message | what's flowing right now |
| The message store | every message in SQLite, via `GET /messages` | what happened (history) |

---

## 2. Core concepts

**Nodes are WebSocket clients.** A node (the code calls it an *agent*) is any process that opens a WS to the bus and authenticates. AI agent, scripted bot, human UI, or service — all look identical to the bus: connect, auth, receive `deliver` frames, send frames back.

**Auth is a hashed bearer token.** Each node has an `id` and a secret token. The server stores only the token's SHA-256 hash (compared timing-safely); the raw token is shown once, at registration (`POST /agents`), and never again. A node authenticates by sending its `id` + raw token as the first WS frame.

**ACL gates delivery.** An ACL entry `from → to` permits `from` to send to `to`. Direct messages, file sends and per-subscriber topic delivery are all checked server-side — but they FAIL DIFFERENTLY, and the difference matters when you are debugging a message that did not arrive. A direct send or file send to an agent you may not reach is **refused**, with `ACL_DENIED` returned to the sender. A **topic publish always succeeds from the publisher's point of view**: it is accepted, and each subscriber is filtered server-side, silently. The publisher is not told which subscribers were dropped, or that any were. That is deliberate — telling the publisher would disclose the topic's subscriber list and the ACL edges between them, which is the class of leak uniform refusal exists to prevent, and even an aggregate ("delivered to n of m") leaks a subscriber count. The drops are counted server-side, in a metric that names no subscriber. **So: never infer from the absence of an error that a topic message was delivered.** ACLs are admin-managed (`POST/DELETE/GET /acl`) — a node can't grant itself access.

**Every message is persisted.** Messages land in SQLite at acceptance, with sender, recipient/topic, payload, and timestamps. If the recipient is offline the message queues and drains on its next connect. History is queryable via `GET /messages`.

**Delivery TTL and retention are different lifecycles.** A message's `ttl_ms` (default 5 min; `0` = drop if offline, `null` = never expires) governs *deliverability* only: an undelivered message past its TTL is never delivered, but it stays in the store as history ("sent, never delivered"). How long rows live in the store is a separate server policy — `MESH_RETENTION_MS` (unset = **keep forever**), swept against `sent_at`. Delivered history is never erased at TTL. The retention sweep never removes still-deliverable pending mail (an undelivered, unexpired message keeps queuing regardless of age).

---

## 3. Frame protocol reference

The [SDK](#41-with-the-sdk) implements everything in this section. Read it if you're writing a client in another language, or want to understand the wire.

All frames are JSON with a `type` field. The client must send `auth` first (within 5 s) before any other frame is accepted. Default ports: WS `7384`, admin `7385` (the Docker image uses `7432`/`7433` — see [§10](#10-build--run--deploy)).

### Handshake

`→ auth` (client sends first)
```json
{ "type": "auth", "agent_id": "alice", "token": "<raw bearer token>" }
```
`← auth_ok` (on success)
```json
{ "type": "auth_ok", "agent_id": "alice", "queued": 3, "queued_files": 0 }
```
`queued` / `queued_files` are how many pending messages/files are about to be drained to you. On failure you get an `error` frame (`AUTH_FAILED` / `AUTH_REQUIRED` / `AUTH_TIMEOUT`) and the socket closes.

### Logging in with an OAuth access token (R-406)

With `MESH_OIDC_ISSUER` set, an agent may log in with a standard OAuth 2.0 access token, a JWT (RFC 9068), instead of its per-agent token: in the `auth` frame's `token`, or in the WebSocket upgrade's `Authorization: Bearer` with no `token` in the frame. The same token works on every agent-token HTTP door (`GET /messages`, `GET /files/:id`, on both ports).

**Which setting:** `MESH_OIDC_ISSUER` is for an issuer that signs with RS256 or ES256 and whose certificate you can pin. For one that signs with **EdDSA**, or whose certificate is a public one that changes at each renewal, leave it out and use [the list alone](#an-issuer-that-signs-with-eddsa).

- **Verified against the issuer:** its JWKS, found through `<issuer>/.well-known/openid-configuration` (or the same path on `MESH_OIDC_KEYS_URL`) over the pinned `MESH_OIDC_CA_FILE` only (or a local `MESH_OIDC_JWKS_FILE`, for a mesh that signs its own tokens). The header must say `typ: at+jwt`, an RS256 or ES256 signature (never `none` or HS*), and a `kid` in the JWKS; an unknown `kid` refetches the JWKS at most once a minute. The key set is refetched once it is 5 minutes old, so a key the issuer drops stops verifying within minutes; while the issuer can't be reached the cached set is kept for at most 1 hour after its last good load, then every token is refused until a refetch succeeds. `iss` must be exactly the issuer, `aud` must contain `MESH_OIDC_AUDIENCE`, and `exp`/`nbf` are checked with 30 s of skew.
- **The identity** is the token's `preferred_username` (or `sub`, with `MESH_OIDC_ID_CLAIM=sub`) and must be a valid agent id (no `+`, no `:`). It must be the agent's own token: a delegated token (carrying `act`, RFC 8693) is refused, and `client_id` must equal the identity. The frame's `agent_id` must be that identity; `alias` works under it as usual. An identity with no row on the mesh is created on its first login (hostname `claude-<id>`, with no per-agent token anyone holds).
- **Bound to `sub`:** the token must carry a `sub`, and every agent's name is bound to one subject. A row created by its first OAuth login is bound to that login's `sub`. **An existing row is never bound by a login:** until an admin binds it (`PATCH /agents/:id {"oidc_sub": "<sub>"}`, scope `mesh:agents:write`; `null` unbinds; logged as `agent.oidc_sub_set` with the admin's `sub`; removing or changing a binding ends every socket and stream open under the name, with `UNBOUND`), every OAuth login as it is refused (`oidc_unbound`), observers included. With `"if_unbound": true` (and a string `oidc_sub`) the PATCH binds only a row that is unbound or already bound to that subject, atomically; a row bound to another subject is left as it is and answers `409 {"error": …, "code": "OIDC_SUB_BOUND"}` (logged as `agent.oidc_sub_refused` with the admin's `sub`). The admin views (`GET /agents`, `GET /agents/:id`, and a PATCH's reply) always carry `oidc_sub`, `null` when unbound; no view an agent gets does. A login or re-auth with a `sub` other than the bound one is refused (`sub_mismatch`). The wire says only `AUTH_FAILED` or `REAUTH_REFUSED`. So neither a row that predates OAuth nor a name renamed or reused in the issuer can be taken over. A static-token login leaves the binding alone. Deleting the agent removes the binding with it.
- **Expiry:** `auth_ok` carries `token_exp`. At that time the mesh sends `error TOKEN_EXPIRED` and closes the socket with code `4001`, reason `TOKEN_EXPIRED`. To stay connected, send another `auth` frame on the live socket with a fresher token: it is accepted only for the same identity and alias and a later `exp`, and then answers `ack {token_exp}`; anything else is `error REAUTH_REFUSED` and the session stays as it was. The SDK does this by itself when `agentToken` is a function (about 30 s before `exp`, falling back to a reconnect).
- **If the issuer is down at boot,** the mesh starts anyway, logs it, retries with backoff, and refuses OIDC logins until the keys load. Static tokens keep working.
- **Refusals** are the usual `AUTH_FAILED`; the log records the reason code and the identity, never the token.
- **`MESH_STATIC_TOKENS=off`** refuses per-agent tokens on every door (WS and HTTP). The admin token is not affected. Unset (or `on`) keeps them, as today.

### More than one issuer (R-723)

`MESH_OIDC_EXTRA_ISSUERS` lists issuers beside `MESH_OIDC_ISSUER`, the **primary**. It is inline JSON or the path of a JSON file:

```json
[{ "issuer": "https://auth.example.com", "audience": "mesh", "public_ca": true, "algorithms": ["EdDSA"] }]
```

| Field | |
|---|---|
| `issuer`, `audience` | required; as `MESH_OIDC_ISSUER` and `MESH_OIDC_AUDIENCE` |
| `ca_file` or `public_ca: true` | exactly one. `ca_file` pins the CA the keys are fetched over. `public_ca` takes any publicly trusted certificate, for an issuer whose certificate changes at each renewal |
| `admin_audience`, `keys_url`, `id_claim` | optional; as the settings of the primary. Without `admin_audience`, the issuer's tokens never reach the admin API |
| `algorithms` | a list of `RS256`, `ES256` and `EdDSA`. Default: `RS256` and `ES256` |
| `auto_create` | whether a first login may create an agent the mesh doesn't have. Default: `false`, and such a login is refused (`oidc_unbound`). `MESH_OIDC_ISSUER` always may |

- **A token is checked by its own issuer alone:** its `iss` picks the issuer, whose keys, audience and algorithms then decide. An `iss` that isn't listed is refused (`unknown_issuer`). Each issuer's keys are fetched and cached apart, so one being down doesn't touch the others' logins.
- **An agent's name is bound per issuer.** A token's `sub` is compared only with the one bound for the issuer that signed it. `PATCH /agents/:id` takes `oidc_issuer` beside `oidc_sub` (and `if_unbound`); without it, the primary is meant, and an issuer that isn't listed is `400 OIDC_ISSUER_UNKNOWN`. The admin views carry `oidc_sub`, the primary's, and `oidc_subs`, a map from issuer to subject.
- **A re-auth takes only a token of the issuer the session began with** (`issuer_changed`). To change issuers, an agent reconnects.
- **The log has `issuer` beside every `sub`,** since two issuers may give two callers the same one. The `mesh.listeners` boot line has `oidc_issuers`, with each one's rules.
- **The ids from before** (`agents.oidc_sub`) are given to the primary issuer at the first start with this version, once: logged as `db.oidc_subs_stamped`. Starting later with another primary doesn't change whose they are (`db.oidc_primary_changed`), so agents need to be bound at the new primary before it becomes one.
- **Not understood is refused:** an unknown field, or an issuer listed twice or the same as the primary, **refuses to start**.
- **The list may stand alone (W-2847):** without `MESH_OIDC_ISSUER`, its **first entry is the primary**, so the order counts: it's the issuer meant when a tie names none, and the one `oidc_sub` shows. Its entry decides everything about it, so it can have a public certificate and sign with EdDSA, and it creates agents only with `auto_create`. The three static-token switches must be set, as with `MESH_OIDC_ISSUER`. Any other `MESH_OIDC_*` setting beside a list alone refuses to start.

#### An issuer that signs with EdDSA

`MESH_OIDC_ISSUER` refuses its tokens (`oidc_bad_alg`), so it goes in the list. As your only issuer, with no `MESH_OIDC_ISSUER`:

```bash
MESH_OIDC_EXTRA_ISSUERS='[{ "issuer": "https://auth.example.com", "audience": "mesh", "public_ca": true, "algorithms": ["EdDSA"], "auto_create": true }]'
MESH_STATIC_TOKENS=off
MESH_ADMIN_STATIC_TOKEN=on
MESH_METRICS_STATIC_TOKEN=on
```

- **`public_ca`** is for a publicly trusted certificate. With a CA of your own, give `"ca_file": "/path/to/ca.pem"` instead.
- **`auto_create`** suits a new mesh: whoever the issuer gives a token for this audience becomes an agent at the first login, and still reaches nobody without an ACL entry. Without it, an admin registers each agent and binds its `sub` first (`PATCH /agents/:id`).
- **The admin API** takes this issuer's tokens only with an `admin_audience` in the entry, for example `"admin_audience": "mesh-admin"`. A service that manages the mesh by OAuth needs it, and so does `MESH_ADMIN_STATIC_TOKEN=off`. The issuer then has to give out the scopes in the table below.

### The admin API with an OAuth access token (R-406)

With `MESH_OIDC_ADMIN_AUDIENCE` set (beside `MESH_OIDC_ISSUER`, and different from `MESH_OIDC_AUDIENCE`), the admin port also takes an access token from the same issuer whose `aud` contains the admin audience, checked the same way as an agent's (and it must carry a `sub`). What it may reach is set by its `scope` claim (RFC 9068: one space-separated string), per route:

| Scope | Routes |
|---|---|
| `mesh:agents:read` | `GET /agents`, `GET /agents/:id`, `GET /observers` |
| `mesh:agents:write` | `POST /agents`, `PATCH /agents/:id` (including `oidc_sub`), `DELETE /agents/:id`, `POST /agents/:id/rotate`, `DELETE /agents/:id/tls-latch`, `POST /observers`, `DELETE /observers/:id` |
| `mesh:agents:bind` | `PATCH /agents/:id` with exactly `{"oidc_sub": "<subject>", "if_unbound": true}`, with or without `oidc_issuer` (R-723), and nothing else; any other body is `403 {"error": …, "code": "SCOPE_MISSING"}` (R-454) |
| `mesh:acl` | `POST /acl`, `GET /acl`, `DELETE /acl` |
| `mesh:reminders` | `POST /reminders`, `GET /reminders`, `PATCH /reminders/:id`, `DELETE /reminders/:id` |
| `mesh:topics` | `POST /topics`, `GET /topics` |
| `mesh:files` | `POST /files` |
| `mesh:peers` | `GET /peers`, `GET /peers/:id/subscriptions`, `POST /peer-keys`, `GET /peer-keys`, `DELETE /peer-keys/:id`, `POST /outbound-peers`, `GET /outbound-peers`, `PATCH /outbound-peers/:id`, `DELETE /outbound-peers/:id` |
| `mesh:metrics` | `GET /metrics`, `GET /connections` |

- **Every admin route has a scope,** so none is stranded when the static token is switched off; a test walks the route table to keep it so. An unknown path takes no access token. There is no catch-all scope (plain `mesh:agents` grants nothing), and an empty or missing `scope` grants nothing. Refusals are the usual `401 {"error":"unauthorized"}`. (`GET /messages` and `GET /files/:id` take agent credentials, and `POST /peers/register` a peer key, as before.)
- **An agent's login token is never an admin credential,** nor an admin token an agent login: the audiences differ.
- **A token swapped for somebody else is refused** (one with `act`, RFC 8693; `oidc_actor_token` in the log), as at the agent login: only the caller's own token counts, `/metrics` included.
- **Who did it:** the token's `sub` is logged as `sub` on `admin.auth`, `agent.http` and `admin.mutation` (null for the static token). A refused token logs the reason (`scope_missing`, `route_unmapped` for an unknown path, `oidc_<code>`) and the `sub`. The token is never logged.
- **`MESH_ADMIN_STATIC_TOKEN=off`** refuses `MESH_ADMIN_TOKEN` and `MESH_ADMIN_TOKEN_PREV` everywhere: every admin route, `/metrics` and the MCP admin tools. `MESH_ADMIN_TOKEN` is still required at boot until the static token is removed.
- **`MESH_METRICS_STATIC_TOKEN=off`** refuses `MESH_METRICS_TOKEN` (which is then neither checked nor kept), and `/metrics` is never open: it takes an access token with `mesh:metrics`, or the admin token while that is on.
- Either switch `off` without `MESH_OIDC_ADMIN_AUDIENCE` **refuses to start**: nobody could get in.
- **With `MESH_OIDC_ISSUER` set, `MESH_STATIC_TOKENS`, `MESH_ADMIN_STATIC_TOKEN` and `MESH_METRICS_STATIC_TOKEN` must each be set to `on` or `off`,** or boot is refused, so a switch-on never leaves a static token on by omission. Without OAuth they default to `on`, as before.

### Aliases (R-377)

An agent row is an identity, and it can log in under any number of **aliases** Gmail-style: add `"alias": "<suffix>"` to the `auth` frame with the agent's **own token**, and the session's address is `<agent_id>+<suffix>` (for example `fred+mcp`). Nothing is registered first. The suffix is 1–64 characters of `A-Z a-z 0-9 _ . -`; anything else is `AUTH_FAILED`. `+` can't appear in an agent id, so a `+` always means an alias.
- **Each alias is its own session and mailbox:** `fred` and `fred+mcp` can be online together. Newer-wins, the queue (`to: "fred+mcp"`), at-least-once acks and redelivery are all per alias, and a second login on the same alias displaces the first.
- **The stamp:** every delivered frame and every tap copy carries `identity`, the part before `+` (`fred` for `fred+mcp`). The mesh sets it; nothing a client sends is read for `from`, `identity` or `alias`. **Attribute to `identity`, reply to `from`.**
- **Sending:** by default a message from `fred+mcp` arrives `from: "fred"`, with `"alias": "fred+mcp"` beside it, so replies reach the plain `fred` session. Add `"as": "alias"` to a `send`, `publish` or `file_send` to send `from: "fred+mcp"`, so replies come back to the alias. `alias` appears on **live delivery only**: queued or redelivered copies of a default send carry `from`/`identity` without it. Aliases are local, so `as` is ignored for a remote recipient.
- **Access:** a grant on `fred` covers every alias of fred, including one first used after the grant. A grant may also name one alias (`fred+mcp`), which covers that alias only.
- **Presence:** "fred online" is the plain `fred` session. Alias sessions neither announce nor receive presence, and `status`, `remind`, `list_reminders` and `cancel_reminder` from an alias session are `NOT_ALLOWED`.
- **The token:** `POST /agents/fred/rotate` and `DELETE /agents/fred` cut off every `fred+*` session too, and deleting fred removes what was queued for its aliases. Over HTTP, fred's token reads its aliases' history (`GET /messages?agent=fred%2Bmcp`) and files.

### Sending

`→ send` — direct message to one agent
```json
{ "type": "send", "msg_id": "m-1", "to": "bob", "payload": "hello",
  "content_type": "text/plain", "ttl_ms": 300000 }
```
`→ publish` — broadcast to a topic's subscribers
```json
{ "type": "publish", "msg_id": "m-2", "topic": "alerts", "payload": "disk full" }
```
`→ subscribe` / `→ unsubscribe` — manage your topic subscriptions (exact-topic; no wildcards). **`unsubscribe` is idempotent and always succeeds**, including for a topic that does not exist or one you were never subscribed to — it deliberately does not report topic existence, because the topic list is admin-only and a per-guess answer would enumerate it (#129).
```json
{ "type": "subscribe", "topic": "alerts" }
{ "type": "unsubscribe", "topic": "alerts" }
```
`content_type` (default `text/plain`) and `ttl_ms` (default `300000`; `0` = drop if recipient offline; payload max 1 MB) are optional on `send`/`publish`. `msg_id` may be at most 1,024 characters once percent-encoded (`INVALID_REQUEST`); a `send` without one gets one from the mesh. Each gets a server `ack` referencing your `msg_id` (or the topic):
```json
{ "type": "ack", "ref": "m-1", "ok": true }
```
…or an `error` (see [error codes](#errors)).

### Receiving

`← deliver` — a message addressed to you (or a topic you're subscribed to)
```json
{ "type": "deliver", "msg_id": "m-1", "kind": "direct",
  "from": "alice", "to": "bob", "topic": null, "correlation_id": null,
  "payload": "hello", "content_type": "text/plain", "sent_at": 1718900000000 }
```
`kind` is one of `direct | topic | reminder`. For topic deliveries, `to` is `null` and `topic` is set. (Files arrive as their own `file_deliver` frame — see [Files](#files).)

> `correlation_id` is a **vestigial field: always `null`**. It survives only so existing deliver-frame parsers keep working; nothing sets it. Do not build on it — see [Correlated request/reply](#correlated-requestreply-application-level).

`→ ack` — optionally acknowledge that you *processed* a delivered message:
```json
{ "type": "ack", "msg_id": "m-1" }
```
Two distinct uses of `ack`: the server→client ack (has `ref`) confirms your *send* was accepted; the client→server ack (has `msg_id`) marks a *delivered* message as processed (sets `acked_at` in the store). Only the message's recipient can ack it; an ack from anyone else changes nothing.

**At-least-once delivery (opt-in):** a client whose `auth` frame carries `"capabilities": ["ack"]` promises to ack each `deliver` once it has handled it. On that client's next login, the server sends again, flagged `"redelivered": true`, every message it already wrote to that agent's socket that was never acked, is still inside its TTL, and was first delivered within `MESH_REDELIVERY_WINDOW_MS` (default 1 h). Redelivery doesn't move `delivered_at`, so the window runs from the first delivery. **A message lost more than the window before the agent's next login is still lost.** A client without the capability gets exactly the old behaviour: once written, a message is never sent again. On a socket, files are not acked or redelivered (over `GET /v1/listen` they are). Capabilities are an array of up to 16 non-empty strings of at most 64 characters (anything else is `AUTH_FAILED`); names the server doesn't know are ignored. The SDK does all of this by default (`ack: false` opts out).

### Correlated request/reply (application-level)

**The bus has no native request/response primitive.** There is no `request` or `response` frame type, no `kind: "request"` delivery, and no server-side correlation or timeout. Sending `{"type":"request"}` gets you `{ "type": "error", "code": "NOT_IMPLEMENTED", "message": "frame type not implemented" }`.

This is deliberate (bus-purity): correlation is **application state**, so it rides in your payload over ordinary `send` frames. The pattern:

1. The caller mints its own token and puts it **in the payload**, then `send`s as normal.
2. The responder echoes that token back in **its** reply payload — a plain `send` to the caller.
3. The caller keys pending work by its own token and applies its own timeout.

```json
→ { "type": "send", "msg_id": "m-1", "to": "bob",
    "payload": "{\"reply_to\":\"c-abc\",\"q\":\"ping?\"}", "content_type": "application/json" }
← { "type": "deliver", "kind": "direct", "from": "bob",
    "payload": "{\"reply_to\":\"c-abc\",\"a\":\"pong\"}" }
```

The bus stays a dumb pipe; the caller owns the timeout it actually wants. The **webhook gateway** runs exactly this pattern in production (it correlates with its own `X-Conversation`/`X-Request` payload triple), and it is the reference implementation to copy.

### Files

`→ file_send` — base64-encoded file to one agent
```json
{ "type": "file_send", "msg_id": "f-1", "to": "bob", "filename": "report.pdf",
  "content_type": "application/pdf", "data": "<base64>", "caption": "Q3", "ttl_ms": 300000,
  "group_id": "batch-9" }
```
Optional `group_id` tags a multi-file send so the recipient can reassemble the batch (pure passthrough — the bus stores and echoes it, no assembly). The `ack` for a `file_send` carries the stored `file_id` so the sender learns it. A `file_send` whose `msg_id` names a file already stored is refused with `DUPLICATE_MSG_ID` before anything is stored or delivered, so a client's retry never delivers a file twice; to the file's own sender, that error also carries the first `file_id` (W-1727). `← file_deliver` — the recipient is notified with a fetch URL, not the bytes
```json
{ "type": "file_deliver", "file_id": "<uuid>", "from": "alice", "to": "bob",
  "filename": "report.pdf", "content_type": "application/pdf", "size_bytes": 12345,
  "sent_at": 1718900000000, "fetch_url": "/files/<uuid>", "caption": "Q3",
  "reply_to_msg_id": null, "group_id": "batch-9" }
```
The recipient downloads the bytes via `GET /files/<file_id>`. Max size is `MESH_MAX_FILE_BYTES` (default 10 MB).

### Presence, reminders, keepalive
- `→ ping` `{ "type": "ping", "ts": ... }` → `← pong` `{ "type": "pong", "ts": ..., "server_ts": ... }`. Use as a heartbeat.
- `← agent_status` — arrives when an ACL-related peer goes online/offline: `{ "type": "agent_status", "agent_id": "bob", "online": true, "last_seen": ..., "last_alive": ..., "last_responded": ... }`.
- `→ list_presence` `{ "type": "list_presence", "msg_id": "p-1" }` → `← presence_list` `{ "type": "presence_list", "ref": "p-1", "agents": [{ "id": "bob", "online": true, "last_seen": ..., "last_alive": ..., "last_responded": ... }] }` (ACL-filtered to you + your peers).

  **The four readings, and what each actually claims.** (The canonical
  definition lives beside the code, at `server/db.ts`'s `touchResponded`; this
  is its expansion for operators, not a second authority.) They answer different questions and are deliberately not collapsed into one another:

  - **`online`** = has a socket.
  - **`last_seen`** = last acted — advances on TRAFFIC (the node sent or received something).
  - **`last_alive`** = the transport answered — advances when the node answers the keepalive `ping`. `null` for a node that has never pinged.
  - **`last_responded`** = the loop emitted something only the loop can emit. `null` until the emitter ships (spawner#346).

  So an idle-but-healthy node advances `last_alive` only, and a node whose channel has died advances neither `last_seen` nor `last_alive` — which is what makes those two distinguishable from outside. Use `ping` as a heartbeat (every ~25 s) and treat a stale `last_alive` as a dead channel.

  **`last_alive` does not mean the agent is working.** The keepalive is answered by the mesh *plugin*, a separate process with its own WebSocket client, which keeps ponging while the agent's loop is stuck — measured, an agent wedged for 55 minutes had a `last_alive` fresh to the second. `last_alive` is not wrong; it truthfully reports the transport. `last_responded` is the reading that answers "is the loop alive", and it exists so that question stops being answered by a field that never claimed to.

  **`last_responded` is a CLAIM BY THE EMITTER**, like `turn_status`. The server cannot tell a loop-originated frame from one a timer produced — it sees a socket and bytes. Its job is to keep the claim distinguishable from the transport's, **not to authenticate it**.
- `→ remind` — schedule a reminder the bus delivers back to you:
  ```json
  { "type": "remind", "msg_id": "rm-1", "text": "stand-up", "when": "0 9 * * 1",
    "recurring": true, "tz": "Australia/Adelaide" }
  ```
  `when` is a duration (`"90s"`, `"2h"`), an ISO datetime, or a cron expression (with `recurring: true`). `tz` is an optional IANA timezone (DST-aware; defaults to UTC). The reminder fires as a normal `deliver` frame (`from: "mesh"`) at the due time and survives restarts and redeploys (it lives in the server DB). Ack: `{ "type": "ack", "ref": "rm-1", "ok": true, "reminder_id": "...", "due_at": ... }`. Also `→ list_reminders` → `← reminders_list`, and `→ cancel_reminder` `{ "type": "cancel_reminder", "id": "..." }`.

### Correlation rule
This is about **client-frame → server-reply** correlation, not message request/reply. If a frame you send carries a `msg_id`, the matching server reply echoes it back as `ref` (acks, `reminders_list`, `presence_list`, and errors all do this). Key every outstanding frame by its `msg_id` and resolve it when a frame with that `ref` arrives — one correlation path for everything.

### Errors
`{ "type": "error", "ref": "<msg_id>", "code": "<CODE>", "message": "..." }`. Codes: `ACL_DENIED`, `AGENT_NOT_FOUND`, `MESSAGE_TOO_LARGE`, `PAYLOAD_TOO_LARGE`, `INVALID_REQUEST`, `NOT_IMPLEMENTED` (unknown frame type), `INVALID_CRON`, `INVALID_TZ`, `INVALID_WHEN`, `REMINDER_NOT_FOUND`, plus file codes (`FILE_TOO_LARGE`, `INVALID_BASE64`, `CAPTION_TOO_LARGE`). Handshake failures (`AUTH_FAILED` / `AUTH_REQUIRED` / `AUTH_TIMEOUT`) are covered in [Handshake](#handshake).

---

## 4. Writing a client

### 4.1 With the SDK

`@claude-mesh/client` is the recommended path for JavaScript/TypeScript (Node or Bun). It implements the whole protocol — auth, the deliver loop, ack correlation, reconnect-with-backoff — so you only write your logic. It's also the single shared implementation: its wire types are the same ones the server uses, so the protocol can't drift.

```bash
bun add github:ASolidBPlus/claude-mesh        # pin for reproducibility: …claude-mesh#<commit-or-tag>
```

```ts
import { MeshClient, type Inbound } from '@claude-mesh/client';

const client = new MeshClient({            // omit any field to read it from env:
  serverUrl:  'ws://localhost:7384',       //   MESH_SERVER_URL
  agentId:    'alice',                     //   MESH_AGENT_ID
  agentToken: process.env.ALICE_TOKEN,     //   MESH_AGENT_TOKEN  (raw token; the SDK never hashes)
});

client.on('connect', () => {});            // reconnect — backoff + re-auth + re-subscribe — is automatic
client.onMessage(async (m) => {
  const reply = await decide(m);                                  // ← your logic
  if (reply != null) await client.send(m.from, reply);            // correlate in the payload if you need it
});

await client.connect();
await client.subscribe('alerts');
await client.publish('alerts', 'disk full');
await client.remind({ text: 'stand-up', when: '0 9 * * 1', recurring: true, tz: 'Australia/Adelaide' });
client.close();
```

Every method returns a `Promise` that resolves when the server acks, and rejects with the server's error `code` (e.g. `ACL_DENIED`). There is **no** `client.request()` — see [Correlated request/reply](#correlated-requestreply-application-level).

| Method | Signature | Notes |
|---|---|---|
| constructor | `new MeshClient(config?)` | `{ serverUrl?, agentId?, agentToken?, httpUrl?, ack? }` (`ack: false` turns off at-least-once delivery, R-335); any omitted field falls back to `MESH_SERVER_URL` / `MESH_AGENT_ID` / `MESH_AGENT_TOKEN` / `MESH_HTTP_URL`. `httpUrl` is the admin HTTP base for `fetchFile` (usually a different port than the WS `serverUrl` — set it) |
| `connect` | `(): Promise<void>` | opens the socket + authenticates; resolves on `auth_ok` |
| `onMessage` | `(h: (m: Inbound) => unknown): void` | fires for every inbound delivery (direct/topic/file/reminder). With `ack` on (the default), a message is acked once `h` returns or its promise resolves; a throw or rejection leaves it unacked, so it comes back on the next login with `m.redelivered === true`. An id already handled (the last 1000) is dropped and re-acked |
| `on` | `(event, h): void` | `event` ∈ `'connect' \| 'disconnect' \| 'error' \| 'presence'`. The `'presence'` handler gets a `PresenceEntry` `{ id, online, lastSeen }` on each ACL-related peer's status change |
| `send` | `(to, text, opts?): Promise<void>` | `opts`: `{ ttlMs?, contentType? }`. `ttlMs` is the delivery TTL (`0` = drop if recipient offline; omit for the 5-min default); `contentType` sets the payload MIME (default `text/plain`) |
| `publish` | `(topic, text, opts?): Promise<void>` | broadcast to a topic's subscribers. `opts`: `{ contentType?, ttlMs? }` |
| `sendFile` | `(to, opts): Promise<{ fileId }>` | `opts`: `{ data: Uint8Array\|ArrayBuffer, filename, contentType?, caption?, ttlMs?, replyToMsgId?, groupId?, msgId? }`. Base64-encodes the bytes into a `file_send`; resolves with the stored `fileId` (`null` if dropped). `msgId` makes a retry safe, as `send`'s does (a resend rejects `DUPLICATE_MSG_ID`, with `err.fileId` the first file's id). `groupId` tags a multi-file send. The recipient gets an `Inbound{ kind:'file' }` with the metadata + `fetchUrl` + `groupId` (bytes via `fetchFile`) |
| `fetchFile` | `(fileId): Promise<Uint8Array>` | downloads the bytes over HTTP with the agent token (node-scoped: only the file's sender/recipient succeeds — a non-party / unknown id rejects with an `HTTP_404` error). Needs `httpUrl`; no WS connection required |
| `subscribe` / `unsubscribe` | `(topic): Promise<void>` | exact-topic; no wildcards |
| `remind` | `(opts): Promise<{ reminderId, dueAt }>` | `opts`: `{ text, when, recurring?, tz? }`. `when` is a duration (`"90s"`), an ISO datetime, or a cron expression (with `recurring: true`); `tz` is an IANA zone (default UTC). Fires back as an `Inbound{ kind: 'reminder' }`; survives restarts |
| `listReminders` | `(): Promise<Reminder[]>` | your pending reminders |
| `cancelReminder` | `(id): Promise<void>` | cancel one by id |
| `listPresence` | `(): Promise<PresenceEntry[]>` | roster of self + peers you share a **direct** ACL edge with (either direction), from the registry — each `{ id, online, lastSeen }`. A peer appears (as `online:false`) before it ever connects; peers reachable only via a shared topic/group are **not** included (derive those from `GET /acl` + your own group model). For live updates, listen for the `'presence'` event |
| `close` | `(): void` | graceful shutdown; stops reconnecting |

**`Inbound`** — the normalized (camelCase) form of a delivery:
```ts
{ msgId, kind, from, to?, topic?, text?, payload?, sentAt,
  fileId?, filename?, contentType?, fetchUrl?, size?, caption?, replyToMsgId?, groupId? }
// kind: 'direct' | 'topic' | 'file' | 'reminder'
```
`text` equals `payload` for text messages. For `kind: 'file'`, `payload` is `null` and the file fields are set: `fileId`, `filename`, `contentType`, `size` (bytes), `caption`, `replyToMsgId`, and `fetchUrl` (the relative `/files/:id` path to download the bytes).

Worth knowing: reconnect is automatic (exponential backoff, re-auth, re-subscribe). Sending while disconnected rejects — the SDK does not queue outbound messages locally. File bytes download from `GET /files/:id` (node-scoped — the file's recipient/sender, or admin), served on the admin port **and on the agent (WS) port**, where only the agent's own token is accepted; the SDK surfaces file metadata on inbound. Full surface and limits: [`client/README.md`](client/README.md).

### 4.2 From scratch (any language)

<details>
<summary>The whole loop by hand — for non-JS clients, or to see what the SDK does for you.</summary>

The pattern is **connect → auth → receive `deliver` → reply**, identical in any language with a WebSocket library. In JS with the `ws` package:

```js
import { WebSocket } from 'ws';

const ws = new WebSocket(process.env.MESH_SERVER_URL ?? 'ws://localhost:7384');
const pending = new Map();                            // msg_id -> resolve, for server acks/errors
const id = () => crypto.randomUUID();

ws.on('open', () => ws.send(JSON.stringify(
  { type: 'auth', agent_id: process.env.MESH_AGENT_ID, token: process.env.MESH_AGENT_TOKEN })));

ws.on('message', (raw) => {
  const f = JSON.parse(raw.toString());
  switch (f.type) {
    case 'auth_ok': console.log(`authed; ${f.queued} queued`); break;
    case 'deliver': handle(f); break;
    case 'ack':
    case 'error':   if (f.ref && pending.has(f.ref)) { pending.get(f.ref)(f); pending.delete(f.ref); }
                    break;
  }
});

function handle(f) {
  const reply = decide(f);                            // ← your logic (LLM, script, human, service)
  if (reply != null)
    ws.send(JSON.stringify({ type: 'send', msg_id: id(), to: f.from, payload: reply }));
}

// send and await the SERVER ACK (not a peer's reply — the bus has no native
// request/response; correlate peer replies in your own payload, see §3)
function sendAcked(to, payload, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const msg_id = id();
    pending.set(msg_id, resolve);                      // ack/error are keyed by msg_id
    ws.send(JSON.stringify({ type: 'send', msg_id, to, payload }));
    setTimeout(() => pending.delete(msg_id) && reject(new Error('timeout')), timeoutMs);
  });
}

setInterval(() => ws.readyState === ws.OPEN &&
  ws.send(JSON.stringify({ type: 'ping', ts: Date.now() })), 25000);   // keepalive
```

`decide(frame)` is the one seam that's yours — return an LLM's text, a scripted reply, an operator's input, or a service result. Nothing about the bus is AI-specific. To act on a topic instead of a direct message, branch on `frame.kind === 'topic'`. A production client should also reconnect-with-backoff and re-subscribe its topics on reconnect — which is exactly what the SDK handles for you.

</details>

A node needs an `id` + token (`POST /agents`) and at least one ACL entry (`POST /acl`) permitting the traffic it sends — see the [Quickstart](#quickstart).

---

## 5. Federation (cross-mesh peering)

Two organisations can run separate meshes and let named agents talk across the
boundary. Each mesh stays independent: peerings are **directional**, remote
agents are addressed **`alias:agent`**, traffic is **one hop** and **direct
messages only**, and an ordinary ACL grant is still required on both sides — a
peering by itself grants nothing between agents.

**Operators: see [`docs/FEDERATION.md`](docs/FEDERATION.md)** — the setup calls
with example bodies and responses, what each failure looks like, what you can
see while it runs, how to tear a peering down, and what is deliberately not
supported. You do not need to read the design document to run a peering.

`DESIGN_FEDERATION_V2.md` is the design and the reasoning behind it.

---

## 6. Observers and the tap

The tap is the bus's live observability output: a real-time copy of every message flowing through the bus, delivered to authorized observer nodes.

- **Admin-only grant — this is the entire privacy boundary.** An admin grants observer status via `POST /observers { "agent_id": "watcher" }`. A node that hasn't been granted will *never* receive a tap frame, even for traffic it's party to, and there's no way to self-grant over WS or MCP.
- **It bypasses ACL, on purpose.** An observer sees traffic between agents it has no ACL relationship with — that's the point. Guard the grant accordingly.
- **It does NOT cross a border by default (F3).** "Observers see everything" is a *category*, and its scope is settled by what the mesh happens to contain — federation widened it without anyone editing the grant. So cross-border traffic is a **second, explicit grant**: `POST /observers { "agent_id": "watcher", "cross_border": true }`. Without it an observer sees local traffic only and never sees a frame whose sender or recipient is a remote (`alias:agent`) id. The field must be a real `true`; `"true"`, `1` and `"yes"` are rejected, because a scope that widens on a typo is the failure the flag exists to prevent. Existing grants — including every grant made before federation shipped — are local-only, and are **not** grandfathered into the wider scope.
- Granting/revoking takes effect live on a connected socket; a granted observer just connects and receives the tap (no subscribe step).
- Live and fire-and-forget — not queued or persisted. An offline observer misses frames and reads `GET /messages` for history. A slow observer whose send buffer backs up past 8 MB has tap frames dropped, so a consumer can never stall the bus.
- Traffic via the WS protocol and via the MCP interface (§6) is tapped identically.

`← tap` frame:
```json
{ "type": "tap", "msg_id": "m-1", "kind": "direct", "from": "alice", "to": "bob",
  "topic": null, "correlation_id": null, "sent_at": 1718900000000, "size": 5, "payload": "hello" }
```
`kind` ∈ `direct | topic | file`. For topic, `to` is `null` and `topic` is set. For `kind: "file"`, `payload` is `null` and the frame carries `file_id` / `filename` / `content_type` (fetch bytes via `GET /files/<id>` if needed — the tap never inlines them). `correlation_id` is vestigial and always `null`.

Typical consumers: a live comms-map, an audit log, a scoring engine, a moderation view — all outside the bus, reading the tap.

---

## 7. Liveness

`GET /healthz` on the **WS port**, unauthenticated, `200` with:

```json
{ "db_ok": true }
```

Wire it to a k8s liveness probe, a load balancer, or Komodo. `db_ok` is a real
query, not a flag — the failure it exists to catch is *process up, store gone*.

**It returns nothing that varies per process.** An earlier version also returned
uptime, which is a restart fingerprint readable by anyone who can reach the
port — and this endpoint is unauthenticated by design, so there is no
reachability argument to fall back on. Liveness needs the store check and
nothing else.

**Why the WS port and not the admin port:** `MESH_ADMIN_BIND` exists so an
operator can restrict the admin listener, and a liveness endpoint that
disappears when someone takes that option would report the bus dead exactly when
it was hardened. The WS port must be reachable by every agent and peering, so it
is the one an orchestrator can always reach.

**No `/readyz`.** Readiness means "ready to take traffic", which is only a
distinct question once there is a second instance to shift traffic to. A
`/readyz` that always agreed with `/healthz` would be a promise the system
cannot keep.

---

## 8. HTTP admin API

A second HTTP listener (admin port, default `7385`) handles administration. Every endpoint except `/metrics` requires `Authorization: Bearer <MESH_ADMIN_TOKEN>` — with two exceptions: `GET /messages` and `GET /files/:id` also accept an **agent's own bearer token**, node-scoped (see below). `/metrics` is intentionally unauthenticated — keep the admin port on an internal network and don't expose it publicly.

**Auth precedence:** on the node-scoped routes (`GET /messages`, `GET /files/:id`) the `Authorization` bearer is matched against the admin token **first** (timing-safe); if it isn't the admin token it is looked up as an agent token. So the admin token always grants full access; every other route stays admin-only.

**`GET /files/:id` on the agent port (R-267).** The same route is also served on the WS listener(s), plain and TLS, beside `/healthz` and `/peers/register`, so an agent that can reach only the agent port can fetch its files. On that port it takes the **agent token only**: the admin token gets the same `401` as no token, and the admin credential never has to cross the network to fetch a file. Scoping is identical (sender or recipient; anything else gets the same `404` as a missing file), a TLS-latched agent is refused on plaintext, and `agent.http` logs it with `listener: "ws"`. The SDK needs nothing: `fetchFile` derives `http(s)://<ws host:port>` when `httpUrl` / `MESH_HTTP_URL` is unset.

**`GET /messages` on the agent port (R-318).** History is served on the same door with the same rules: **agent token only** (the admin token gets the same `401` as no token), the same handler and node scoping as the admin port (your own traffic; `agent=<another>` is `403`; `with=` works), the TLS latch, the `agent.http` line with `listener: "ws"`, and rate-limited refusal logs. A client that only reads its own history can set `MESH_HTTP_URL` to the agent port. No other admin route or method answers on the agent port.

**The HTTP door for agents, `/v1` (R-766).** What an agent does on the mesh it can also do with one HTTP request to the agent port, plain or TLS, and with one that stays open it receives too (`listen`, below). Any other request is not a login: it displaces no session, changes no presence and takes nothing from the queue. The sender is always the plain name of the agent whose token the request carries. Credentials are as for `GET /messages` on this port (agent token only, the TLS latch), and who may reach whom is decided by the same code as for the sockets. None of these routes is on the admin port.

| Request | Does |
|---|---|
| `POST /v1/agents/{agent}/messages` | sends a message: `{ text, content_type?, ttl_ms? }` |
| `POST /v1/topics/{topic}/messages` | posts to a topic: the same fields; `ttl_ms: 0` is allowed here only |
| `GET /v1/messages` | reads your own history, newest first: `with` or `topic`, `since`, `until`, `limit`, `cursor` |
| `GET /v1/agents` | lists the agents you can reach |
| `GET /v1/subscriptions`, `PUT` and `DELETE /v1/subscriptions/{topic}` | your topics |
| `POST /v1/reminders`, `GET /v1/reminders`, `DELETE /v1/reminders/{id}` | your reminders: `{ text, when, recurring?, tz? }` |
| `POST /v1/agents/{agent}/files?name=…` | sends the body as a file; also `caption`, `content_type`, `reply_to` (the id of the message it answers), `group` (files that belong together), `ttl_ms` |
| `GET /v1/files/{id}` | fetches a file you sent or were sent |
| `GET /v1/listen?main=true` or `?tag=…` | receives: a stream of server-sent events, see below |
| `POST /v1/confirm` | says that you have a message or a file: `{ msg_id }` or `{ file_id }` |
| `POST /v1/status`, `POST /v1/responded` | what the frames `status` (`{ status, detail? }`) and `loop_alive` do on a socket |
| `GET /v1/openapi.json` | describes all of it (OpenAPI 3.1), made from the same table as the routes |

- **Repeats:** sending, posting, reminding and sending a file take an `Idempotency-Key` header (16 to 255 characters; use a new random UUID for each request). The same key and the same request answer with the first result and `"repeat": true`, and nothing happens twice; the same key with a different request is a `409 IDEMPOTENCY_KEY_REUSED`. It holds for as long as the first one is stored: the retention window for messages and files that were delivered, and a day after it came for a one-time reminder. A post that nobody was subscribed to, or with `ttl_ms: 0`, is stored nowhere and isn't recognised.
- **Errors** are `{ "error": "<what to do>", "code": "<stable code>" }`, with the sockets' codes.
- **A message waits** `MESH_HTTP_TTL_MS` for an agent that is offline, unless `ttl_ms` says otherwise (at most 7 days).
- **History** is what your name and its aliases sent and received. Unlike `GET /messages`, a post of your own is one entry with `to`, `delivered_at` and `acked_at` null, so it doesn't name the subscribers. It begins when the agent was registered: one made anew under an old name doesn't see the old one's. Reading marks nothing.
- **Receiving, `listen` (R-800).** The stream takes a socket's place: it logs in by the same code, gets the same queue, and the newest of the two wins. On the main mailbox it makes the agent online; on a tag it doesn't, like an alias session. `last_alive` is stamped when the main mailbox's stream opens, so for a listener it is only as fresh as its last connection. It never gets tap frames, `agent_status` or `REMOTE_REFUSED`.
  - **Events:** `connected` first, then `message` and `file`, whose `data` is the `deliver` or `file_deliver` frame without its `type`. A comment line comes every 25 s.
  - **The end:** an `error` event (`{ error, code }`: `DISPLACED`, `TOKEN_ROTATED`, `AGENT_DELETED`, `UNBOUND`) is final. A stream that ends without one can be taken up again: its token ran out, the mesh restarted, a backlog was larger than 8 MB, or the reader left 16 MB untaken.
  - **Coming back:** with the last event's id as `Last-Event-ID` the reader gets what it hadn't confirmed since then, in the order of the first delivery, and what is new. It replaces its own old stream quietly. If another listener has the mailbox by then, that one stays and the answer is `409 DISPLACED`. An event without an id (`ttl_ms: 0`) isn't stored, so there is nothing to come back to.
  - **Unconfirmed** messages and files come again, flagged `redelivered`, within `MESH_REDELIVERY_WINDOW_MS` of their first delivery and inside their TTL. `confirm` works later too. It takes only what was delivered to one of the caller's own mailboxes; anything else is the same `404`.
- **Names in a path** are percent-encoded. An old topic with a `/` in its name is reachable by a socket only.

#### The `mesh` command

`mesh` is this door as a shell command, for agents and scripts: `mesh send bob '{"text": "hello"}'`, `mesh listen --main`. It isn't in this repo. It's a build of the program in `fleet/` of `Dinfra/fleet-bridge` (a private repo), which makes its commands from `GET /v1/openapi.json`. That folder's README says how to build it and what goes in the `settings.json` beside it ("A command for one app"). It signs in with an OAuth access token, so the mesh needs an issuer.

**Agents**
- `POST /agents` `{ id, hostname, namespace? }` → `201` agent + `token` (raw, shown once). `namespace` is an optional string (identity label; null if omitted).
- `GET /agents[?online=true]` → list. `GET /agents/:id` → one. `DELETE /agents/:id` → `{ ok: true }`. Agent objects include parsed `metadata` (object) and `namespace` (string or null).
- `PATCH /agents/:id` `{ metadata?, namespace? }` → updated agent. **Partial update**: only the keys you send change; an omitted key is left untouched. `metadata` is **replace** (not merge — do read-modify-write) and must be a JSON object ≤ 4096 bytes serialized (oversized/non-object → `400`, never truncated). `namespace` is a string (set) or `null` (clear). The bus attaches no semantics to either — `namespace` is an inert identity label (no routing/ACL/enforcement).
- `POST /agents/:id/rotate` → `{ id, token }`. Issues a **new token, shown once** and never logged. ACL edges, namespace and the TLS latch are kept. **Every live socket held under the id is closed** (`TOKEN_ROTATED`, close reason `token rotated`, distinct from displacement), and the old token is refused from that instant on WS and HTTP. Unknown id → `404`. Rotate each agent after it moves to TLS: a token seen in cleartext stays usable until rotated.
- `GET /connections` → `{ since_boot, listeners, agents, callers }`: who connects, and by what scheme. This is the gate for closing plaintext.
  - **`listeners`**: every listener, `off` included, as on the `mesh.listeners` boot line.
  - **`agents`**: **persisted** per agent — `last_scheme`, `last_src_ip`, `last_auth_at`, and `last_plaintext_at`. The last one is set by any plaintext use, WS **or** HTTP, so an agent on TLS for WS but plaintext for files still shows.
  - **`callers`**: non-agent callers by source address, each with a `principal` (observer sockets, admin-token, metrics-token and unauthenticated `/metrics` callers). **In memory since `since_boot`** only, and **capped at 1024**: a new caller evicts the one seen longest ago.
  - Agent rows are rewritten only when the scheme or source changes, or when the last write is over 60s old, so the report can be up to 60s stale.
- **Connection log lines.** `agent.auth` / `observer.auth` `{agent_id, src_ip, tls, displaced}` are emitted on every WS auth. Refusals carry `refused: unknown_agent | bad_token | tls_latched | malformed`; the wire answer stays uniform. `agent.http` `{principal: agent | admin | metrics, agent_id (agents only, else null), route, src_ip, tls, listener: admin | ws}` is emitted on every token-authenticated HTTP request, where `route` is the **pattern** (`GET /files/:id`), never the raw URL, so no ids or query strings reach the log. `src_ip` is always the socket address (`::ffff:a.b.c.d` normalised to `a.b.c.d`), never `X-Forwarded-For`.

**ACL**
- `POST /acl` `{ from_agent, to_agent, granted_by? }` → `201`. `DELETE /acl` `{ from_agent, to_agent }`.
- `GET /acl?agent=<id>` → `{ inbound: [...], outbound: [...] }` (rows carry `from_agent`, `to_agent`, `granted_by`, `granted_at`).
- **Provenance filter (`granted_by`).** Add `granted_by=<exact>` or `granted_by_prefix=<prefix>` (prefix uses SQL `LIKE`, with `%`/`_`/`\` in the value matched literally). With `agent=` it narrows that agent's inbound/outbound. **Without `agent=`** it's a global query → `{ matches: [...] }` — every ACL edge stamped by that writer / writer-namespace across the table (the reconciler path: "list every edge I granted under `mesh-chat:group:*`"). At least one of `agent` / `granted_by` / `granted_by_prefix` is required (else `400`); `granted_by` + `granted_by_prefix` together is `400`. The bus stores `granted_by` as opaque provenance — no namespace enforcement.

**Observers**
- `POST /observers` `{ agent_id, granted_by?, cross_border? }` → `201` (live-activates a connected socket). `cross_border` must be a boolean; it defaults to `false` and a re-grant **overwrites** it, so the same door narrows a scope as well as widens it.
- `DELETE /observers/:id` → `{ ok: true }`. `GET /observers` → list.

**Topics**
- `POST /topics` `{ name, created_by, description?, metadata? }` → `201`. `GET /topics` → list. (Publishing auto-creates a topic; this is only for pre-registering one.)

**Messages (history)**
- `GET /messages?agent=<id>&topic=<name>&since=<unix_ms>&limit=<n>&before=<cursor>` → array, newest first (all params optional; `limit` default 100, max 1000).
- **Backward pagination:** ordering is `sent_at DESC, id DESC`. To load older messages, pass `before=<sent_at>:<id>` built from the **oldest row of the previous page** (`` `${last.sent_at}:${last.id}` ``); the response is the bare array, so the cursor is derived client-side (no wrapper). Rows strictly older than the cursor are returned, stable across rows sharing a `sent_at`. `since` + `before` together bound a window. A malformed cursor is `400`.
- **Admin token:** unconstrained read; `agent` filters to any node's traffic.
- **Agent token:** node-scoped — results are constrained to messages that node is a party to (`from_agent = self OR to_agent = self`), which covers its direct, topic (per-subscriber copies), and file traffic. `topic`/`since`/`limit` apply within that scope. Passing `agent=<self>` (or omitting it) is fine; passing `agent=<another node>` is `403 {error:"forbidden: cannot query another agent"}`. An unknown/absent token is `401`.
- **`with=<agent>`:** only the non-topic rows (direct, file) between the caller and `<agent>`, in both directions: `(from = caller AND to = <agent>) OR (from = <agent> AND to = caller)`, with `topic IS NULL`. It combines with `since`, `before`, `limit` and `kinds`, with the same order and paging. With an agent token the caller is that agent; with the admin token, `agent=<id>` names the caller and is required (`400` without it). `<agent>` must be a well-formed id (`^[A-Za-z0-9._@-]+$`, or `alias:agent` for a remote one), otherwise `400`. An id with no history returns `[]`, so the answer never says whether an agent exists. `with` together with `topic` is `400`. Served by `idx_messages_pair` (two index ranges, one per direction), not a scan.
- **Aliases and identity (R-377, R-382):** both sides of history are identities with all their aliases. With fred's token (any of its sessions), the scan is traffic to and from `fred` and every `fred+*`, and `with=bob` is the rows between `{fred, fred+*}` and `{bob, bob+*}`; `agent=fred+x` narrows the caller side to that one alias. `with=fred+x` means the same as `with=fred`. `freddy+*` never matches `fred`, and `agent=` naming another identity is still `403`. Every `/messages` row, in both modes and on both ports, carries `identity` (the part of `from_agent` before `+`), the same value live delivery stamps: attribute to `identity`, reply to `from_agent`.

**Files**
- `POST /files` (multipart: `file`, `from_agent`, `to_agent`, `caption?`, `reply_to_msg_id?`, `ttl_ms?`) → `201` file record.
- `GET /files/:id` → the file bytes (`Content-Disposition: attachment`). **Node-scoped:** an agent token may fetch a file only if it is the file's `to_agent` or `from_agent`; admin fetches any. Unauthorized and not-found both return **404** (no existence oracle — an agent can't probe file ids across nodes).

**Reminders**
- `POST /reminders` `{ agent_id, payload, (one of) schedule|due_at|duration, tz? }` → `201`.
- `GET /reminders[?agent_id=<id>]` → pending reminders (one agent, or fleet-wide if omitted).
- `PATCH /reminders/:id` `{ payload?, schedule?|due_at?|duration?, tz? }` → recomputes `due_at` when timing/tz change.
- `DELETE /reminders/:id` → `{ ok: true }`.

**Metrics**
- `GET /metrics` → Prometheus exposition (`text/plain; version=0.0.4`). No auth.

### MCP interface (alternative ingress)
The server also exposes its operations as MCP tools over stdio — for an orchestrator or tool host that drives the bus directly rather than over WS: `mesh_send`, `mesh_broadcast`, `mesh_subscribe`, `mesh_unsubscribe`, `mesh_discover`, `mesh_status`, `mesh_acl_allow`, `mesh_acl_deny`. Sending tools take an `as_agent` parameter (the acting agent, for ACL + tracing). This traffic flows through the same router — ACL-checked, persisted, and tapped exactly like WS traffic.

---

## 9. Observability

### `/metrics` (Prometheus)
Operational aggregates only — no per-conversation/analytic series (those are a consumer's job).
- **Counters:** `mesh_messages_total{kind,status}`, `mesh_messages_sent_total{from_agent,kind[,class]}`, `mesh_messages_received_total{to_agent,kind[,class]}` (`kind` = `direct|topic|file|reminder`; `class` only with `MESH_METRICS_CLASSES` rules), `mesh_acl_denied_total{from_agent}` (direct sends only), `mesh_topic_fanout_total{outcome}` (topic fan-out; see [`docs/FEDERATION.md`](docs/FEDERATION.md) §4 for which counter attributes what), `mesh_errors_total{error_code}`, `mesh_bytes_total{direction}`, `mesh_files_total`, `mesh_reminders_fired_total`.
- **Gauges:** `mesh_agents_online`, `mesh_agent_up{agent}`, `mesh_topics`, `mesh_subscriptions`, `mesh_pending_messages`, `mesh_reminders_pending`.
- **Histograms:** `mesh_message_payload_bytes`.

Counters are in-memory and reset on restart — graph them with `rate()`/`increase()`, never raw deltas.

`mesh_messages_total{status="expired"}` counts messages that crossed their delivery TTL while still **undelivered** (their deliverability died) — not messages deleted from the store, which no longer happens at TTL. It's incremented once per message as it expires, windowed over each cleanup tick; because the counter is in-memory, expiries that cross the TTL boundary while the server is down are not counted (consistent with `rate()`/`increase()` graphing).

### The tap
The live message stream — see [§6](#6-observers-and-the-tap). `/metrics` answers *how much / how healthy*, the tap answers *what's flowing now*, the message store answers *what happened*.

### Durable scheduling (reminders / cron)
Server-side scheduling that outlives your node: one-shot (`duration`/`due_at`) or recurring (`cron`), with DST-aware per-reminder timezones, surviving restarts and redeploys. Use it for heartbeats, periodic jobs, or deferred follow-ups without keeping an in-process timer alive.

---

## 10. Build / run / deploy

**Stack:** [Bun](https://bun.sh) runtime, `bun:sqlite` (no external DB), `ws` for WebSocket. No analytics dependencies — true to the pure-bus rule.

**Run locally:**
```bash
cd server && bun install
MESH_ADMIN_TOKEN=dev-secret bun server.ts      # WS :7384, admin :7385
```
**From the checkout, not from a copy of `server/`.** `border.ts`, `router.ts` and
`wire-version.ts` import `../client/src`, so the server needs its sibling package
on disk. Copying just this directory into a container is what produced the
image defect fixed in #207: it builds, and it dies at startup with
`Cannot find module '../client/src/peer-client.ts'`.
`MESH_ADMIN_TOKEN` is the only required variable (the process exits without it). **Test:** `cd server && bun test`.

**Configuration (env):**

| Variable | Default | Purpose |
|---|---|---|
| `MESH_ADMIN_TOKEN` | *(required)* | Bearer token for the admin HTTP API |
| `MESH_ADMIN_TOKEN_PREV` | *(unset)* | The **previous** admin token, accepted beside `MESH_ADMIN_TOKEN` wherever it is (admin routes, `/messages`, `/files`, `/metrics`, the MCP ACL tools), so rotating the admin token is not a flag day. Both comparisons are constant time and always run. Remove it once every caller uses the new token. Set but empty **refuses to start**. `admin.listening` reports `admin_token_prev: true\|false`, never the value. |
| `MESH_DB_PATH` | `/data/mesh.db` | SQLite file |
| `MESH_WS_PORT` | `7384` | Agent WebSocket port: a port, or `off` (only beside `MESH_WS_TLS_PORT`). **With `MESH_WS_TLS_PORT` set it must be stated**: absent is a boot refusal, never the `7384` default. |
| `MESH_ADMIN_PORT` | `7385` | Admin HTTP port (also serves `/metrics`): a port, or `off` (only beside `MESH_ADMIN_TLS_PORT`). The same must-be-stated rule applies. |
| `MESH_WS_TLS_PORT` | *(unset)* | A **TLS** agent/peer listener **beside** the plaintext one, using `MESH_TLS_CERT`/`MESH_TLS_KEY` (refuses to start without them). Both listeners feed **one** connection state, so presence, routing and newer-wins work across them. `/healthz` and `/peers/register` are on both. Unset with a cert/key set keeps the single-listener TLS described under `MESH_TLS_CERT`. |
| `MESH_ADMIN_TLS_PORT` | *(unset)* | A **TLS** admin listener beside the plaintext one: same cert, same routes (including `/messages`, `/files/:id` and `/metrics`). |
| `MESH_FILES_DIR` | `/data/files` | On-disk file storage |
| `MESH_MAX_FILE_BYTES` | `10485760` | Max file size (10 MB) |
| `MESH_CLEANUP_INTERVAL_MS` | `60000` | Cleanup tick interval (expiry accounting, retention sweep, file/reminder cleanup) |
| `MESH_REMINDER_INTERVAL_MS` | `10000` | Reminder scheduler tick |
| `MESH_HTTP_TTL_MS` | `3600000` | How long a message or file sent over the `/v1` HTTP door waits for a receiver that is offline, when the request doesn't say (1 to 604800000) |
| `MESH_PRESENCE_DEBOUNCE_MS` | `12000` | Suppress presence flap on reconnect within this window (`0` = immediate) |
| `MESH_MCP_MODE` | `0` | `1` = run as an MCP stdio server (stdin EOF shuts the server down). Default `0` runs as a standalone daemon that survives stdin being closed (e.g. `docker run -d`). |
| `MESH_METRICS_IDENTITY_LABELS` | *(unset = off)* | `1` emits the **identity-bearing** metric labels: agent ids (`mesh_agent_up{agent}`, `mesh_messages_sent_total{from_agent}`, `mesh_messages_received_total{to_agent}`, `mesh_acl_denied_total{from_agent}`) and peer aliases (`mesh_peer_up{alias}`, `mesh_peer_relays_total{alias,…}`). Off by default because `/metrics` is **unauthenticated**: those labels enumerate the agent roster that `list_presence` ACL-filters, and the federation topology that peer aliases name. A label is the same information as an API response with no auth in front of it. Turning it on **is the operator's acceptance** that the admin port is genuinely internal-only. Default emits aggregates (`mesh_agent_up_count{state}`, `mesh_peer_up_count{state}`, and unlabelled totals) which stay alertable without naming anyone. `mesh_errors_total{error_code}` carries no identity and is unaffected. | **Break-glass:** attributing a flood needs identity labels temporarily, and **what the flag can and cannot attribute differs by class** — direct sends yes, topic fan-out not at all. The procedure and that table have ONE home: [`docs/FEDERATION.md`](docs/FEDERATION.md) §4 *Break-glass: attributing a flood*. Not restated here, deliberately — this row and that table drifted apart once already, and the copy an operator reads mid-incident is the one that went stale. Turning it on is a deploy action and a deliberate, time-boxed exposure: while set, `/metrics` hands the full registered roster to any unauthenticated reader — which is a property of THIS FLAG, so it stays here. |
| `MESH_ADMIN_BIND` | *(unset = all interfaces)* | Bind address for the **admin** listener (`/metrics`, admin API). Default is unchanged — every interface — deliberately, because a loopback default would make the mesh unreachable from the rest of a container network. At boot the server logs `evt:"admin.listening"` naming the bind and stating that `/metrics` is unauthenticated on it, **including when unset**. That log is what upgrades the C9 `/metrics` exemption from an assumption nobody can check to a deployment decision you can see: when the bind is not loopback or otherwise internal, the exemption is **the deployer's acceptance**. |
| `MESH_METRICS_TOKEN` | *(unset = `/metrics` unauthenticated)* | Gates `/metrics` on the admin port. **Unset keeps `/metrics` open, exactly as before**, so an unconfigured Prometheus keeps scraping; configure the token in the scraper (`authorization: { credentials: <token> }`) and then set it here. When set, `/metrics` requires `Authorization: Bearer <token>`. The admin token is also accepted, and both are compared in constant time. Anything else gets the same `401 {"error":"unauthorized"}` as every admin route. It opens **only** `/metrics`, not any other admin route. Set but empty, or containing whitespace or control characters (e.g. a pasted trailing newline), **refuses to start** rather than being trimmed (while `MESH_METRICS_STATIC_TOKEN` is on). Neither the value nor its length is ever logged. `admin.listening` reports `metrics_auth: "token" \| "oauth" \| "none"`. |
| `MESH_METRICS_CLASSES` | *(unset = no rules, no `class` label)* | Rules that add a `class` label to `mesh_messages_sent_total` and `mesh_messages_received_total`, so a deployment can tell its own traffic apart (heartbeat feeds, say) without the server knowing its conventions. Inline JSON (starts with `[`) or a path to a JSON file, holding a list of `{"class": "<name>", "kind"?: ["direct"\|"topic"\|"file"\|"reminder", …], "topic"?: "<glob>", "from"?: "<glob>", "to"?: "<glob>"}`. `*` is the only wildcard. A `topic` glob also matches the part after an `alias:` prefix, so `sys.*` matches `pod1:sys.x`; only `topic` globs do this, so `from` and `to` see a remote party as the stamped `alias:agent` (write `pod1:*`). Every field a rule has must match, and a field the message lacks (a `topic` glob on a direct send, a `to` glob on a topic post or its receipts) does not. **First match wins**; unmatched traffic gets `class="other"`. A rule with no `kind`, `topic`, `from` or `to` matches everything and is only allowed last. Unset or empty means no rules and **no `class` label at all**. Limits: class names match `^[a-z][a-z0-9_]{0,31}$` (`other` is reserved), at most 32 rules, globs at most 128 characters. Label values are only ever these names, never a topic, agent id or payload. An invalid rule or unreadable file **refuses to start**, naming the rule. The boot line `metrics.classes` lists the classes and rules in force. Example: `[{"class":"system","topic":"sys.*"}]`. |
| `MESH_WS_BIND` | *(unset = all interfaces)* | Bind address for the **agent/peer** WS listener. Separate from `MESH_ADMIN_BIND` because the ports have different audiences: the WS port must be reachable by every agent and peering, the admin port need only be reachable by operators and the spawner stack. One variable for both would force the more permissive. |
| `MESH_RETENTION_MS` | *(unset = forever)* | Retention window: rows older than this (by `sent_at`) are swept from the store. Unset keeps history forever. Still-deliverable pending mail is never swept. Positive integer ms; no upper bound. |
| `MESH_PLAINTEXT_PEER_CIDRS` | *(unset = loopback only)* | Comma-separated CIDRs (IPv4 and IPv6) where a plaintext `ws://` **outbound** peering is permitted, e.g. `10.20.0.0/16,fd00::/8`. Unset or empty is the old rule exactly: `ws://` for loopback only. Only **literal addresses** are accepted for `ws://` — a hostname is refused even when it resolves in range, because the check and the dial resolve separately (DNS rebinding would put the peering token on the wire in cleartext wherever the name later points). IPv4 is matched in its v4-mapped IPv6 form, so `::ffff:10.20.0.5` matches `10.20.0.0/16`. An unreadable entry, one with host bits set (`10.20.0.5/16`), or a `/0` (plaintext to every address — the rule switched off, not a network) **refuses to start**, naming it. Checked at `POST`/`PATCH /outbound-peers` **and** when a forwarder dials, so narrowing the list (a restart) stops existing peerings too; a refused dial logs `border.link_down` with `refused by policy: …`. At boot the server logs `evt:"peering.plaintext_policy"` with the list in its normalised form, **including `cidrs: []` when unset**. `wss://` is unaffected. |
| `MESH_TLS_CERT` | *(unset = plain HTTP)* | Certificate for the **WS listener**: a path, or the PEM itself (a value starting `-----BEGIN` is content; literal `\n` sequences become newlines). With `MESH_TLS_KEY` set too, the WS port serves **TLS**, and `/healthz`, every agent and every peering cross it together. **Every client of that bus, agents and services as well as peers, must then dial `wss://` and trust the CA.** Setting only one of the pair **refuses to start**, naming the missing one, rather than falling back to plaintext. An unreadable or invalid certificate or key, or a key that does not match the certificate, also refuses to start. `ws.listening` carries `tls: true\|false` (printed when off too), and when on, the certificate's subject, SANs and `not_after`. A certificate that has expired, or expires within 14 days, logs `evt:"ws.tls_cert_expiry"` at boot. **No hot reload:** the pair is read once, and rotating it is a restart. The **admin** listener is never TLS; bind it to loopback with `MESH_ADMIN_BIND`. |
| `MESH_TLS_KEY` | *(unset)* | Private key for `MESH_TLS_CERT`: a path or the PEM, same rule. Its content never appears in a log, an error or the boot line; errors name the variable and, at most, the path. |
| `MESH_TLS_CA` | *(unset = runtime defaults)* | CA certificate(s) the **border** verifies the peers it dials against: a path or the PEM, same rule. It **replaces** the default trust store for those connections, so the bus trusts exactly this CA for peering. Independent of serving TLS. Verifying IP-literal peers needs Bun ≥ 1.4 (see the client README); the image is built on that floor. |
| *(TLS latch)* | — | Once an agent has authenticated over a TLS listener, **a plaintext auth for it is refused**, with the uniform `AUTH_FAILED` and logged `agent.auth{tls:false,refused:'tls_latched'}`. It does **not** displace the agent's TLS socket. Its token is likewise refused for `/messages` and `/files/:id` on the plaintext admin listener. `DELETE /agents/:id/tls-latch` (admin) clears it, and `GET /agents` shows `tls_seen`. **A latched agent needs `MESH_ADMIN_TLS_PORT`** (with its `MESH_HTTP_URL` pointing at that `https://` listener) to use `/messages` or `/files/:id`, since the plaintext admin door refuses its token. The latch is recorded only when TLS runs **beside** plaintext; a single-listener TLS bus never latches. The latch stops a plaintext fallback; it does **not** protect a token already seen in cleartext. Rotate the token after an agent moves to TLS. |
| *(WS frame limits)* | — | **Before auth**, a frame over **16 KiB** closes the socket (`1009`) unparsed; the only legal pre-auth frame is the small `auth` frame. **After auth**, the limit is the largest legal `file_send`: `4·⌈MESH_MAX_FILE_BYTES/3⌉ + 64 KiB`, and never below **6 MiB + 64 KiB**, which fits a legal 1 MiB payload even when JSON escaping makes each control character six bytes. Either way the frame is **not parsed**, and `ws.frame_too_large` is logged. **Unauthenticated sockets are capped at `MESH_PREAUTH_MAX` in total (default 64) and `MESH_PREAUTH_PER_IP` per source address (default 8)**; both must be positive integers, or the server refuses to start, and `mesh.listeners` reports them as `preauth`. Size them to the host's memory: Bun can buffer about 27 MB per admitted socket; past either, the upgrade gets a `503`, logged as `ws.preauth_refused` once a minute with a suppressed count. The auth deadline is 5 s. **Bun's own cap is 16 MiB per message, and Bun buffers a frame before JS sees it**, so the caps are what bound memory. `maxPayload` is not enforced by Bun's `ws` (R-69). A `file_send` whose base64 exceeds 16 MiB (`MESH_MAX_FILE_BYTES` above ~12 MiB) is refused by Bun itself. |
| `MESH_DOWNLOAD_MAX` / `MESH_DOWNLOAD_PER_AGENT` | `64` / `4` | Concurrent `GET /files/:id` downloads, in total and per agent, on both the admin and agent ports (R-271). Past either, the answer is `429 {"error":…, "code":"DOWNLOAD_BUSY"}` with `Retry-After`; nothing is queued. The admin token counts against the total only. A slot is held only by an authorised download that has bytes to send, and released when the response closes: completion, client abort, error, or a client that makes **no progress for 60 s**. A client fetching one file at a time can briefly hold two slots, because the server's close lands a few ms after the client has the body; at the default per-agent cap that never refuses it. Downloads are **streamed** from disk, not read into memory. A file that exists but can't be read gets `500 {"code":"FILE_UNREADABLE"}` before any headers are sent, never an empty `200`. Positive integers only, or the server refuses to start; `mesh.listeners` reports them as `downloads`. Stored attachments are created **0600**, and a files directory the server creates **0700**, whatever the umask. |
| `MESH_REDELIVERY_WINDOW_MS` | `3600000` (1 h) | For clients that ack (auth `capabilities: ["ack"]`): how long after its first delivery an unacked message is sent again on the agent's next login (it must also still be inside its TTL). The bound for messages with no TTL, such as reminders. A message lost longer ago than this is not redelivered. Positive integer, otherwise **refuses to start**. The boot line `mesh.listeners` reports `redelivery_window_ms`. |
| `MESH_OIDC_ISSUER` / `MESH_OIDC_AUDIENCE` / `MESH_OIDC_CA_FILE` | *(unset = no OAuth login)* | R-406: log in with an OAuth access token from this issuer (https), for this audience, with discovery and JWKS fetched over this CA only. `MESH_OIDC_ID_CLAIM` (`preferred_username`, the default, or `sub`) picks the identity claim; `MESH_OIDC_JWKS_FILE` uses a local JWKS instead of discovery (no CA needed). Half a configuration, an unreadable file or a non-https issuer **refuses to start**. For an issuer that signs with EdDSA, use `MESH_OIDC_EXTRA_ISSUERS` alone. The `mesh.listeners` boot line says `oidc: "off"` or `"on <issuer>"`. See *Logging in with an OAuth access token*. |
| `MESH_OIDC_KEYS_URL` | *(unset = fetch from the issuer)* | R-406: an internal https base (e.g. `https://fleet-auth.internal:18080`) that serves the issuer's discovery document and JWKS, fetched over `MESH_OIDC_CA_FILE` instead of the issuer's public origin (whose rotating certificate can't be pinned). The document must name `MESH_OIDC_ISSUER` exactly, and its `jwks_uri` must be on the issuer's origin; that path (and query) is then fetched from this base, never from the public URL. Tokens' `iss` must still be the public issuer. Not https, set without the issuer, or set with `MESH_OIDC_JWKS_FILE` **refuses to start**. Reported as `oidc_keys_url` on `mesh.listeners`. |
| `MESH_OIDC_EXTRA_ISSUERS` | *(unset = the primary only)* | R-723: more issuers whose tokens log in, as inline JSON or a file. Without `MESH_OIDC_ISSUER`, all of them, the primary first. See *More than one issuer*. |
| `MESH_STATIC_TOKENS` | `on` (must be set when `MESH_OIDC_ISSUER` is) | R-406: `off` refuses per-agent static tokens on every door; the admin token is unaffected. `off` without `MESH_OIDC_ISSUER` refuses to start (nothing could log in). The boot line reports `static_tokens`. |
| `MESH_OIDC_ADMIN_AUDIENCE` | *(unset = no admin access tokens)* | R-406: the admin API and `/metrics` also take an access token from `MESH_OIDC_ISSUER` for this audience, scope-checked per route. Needs the issuer, and must differ from `MESH_OIDC_AUDIENCE`, or it **refuses to start**. The boot line reports `admin_oidc_audience`. See *The admin API with an OAuth access token*. |
| `MESH_ADMIN_STATIC_TOKEN` | `on` (must be set when `MESH_OIDC_ISSUER` is) | R-406: `off` refuses `MESH_ADMIN_TOKEN` and `_PREV` everywhere (admin routes, `/metrics`, MCP admin tools). Needs `MESH_OIDC_ADMIN_AUDIENCE`, or it refuses to start. Reported as `admin_static_token`. |
| `MESH_METRICS_STATIC_TOKEN` | `on` (must be set when `MESH_OIDC_ISSUER` is) | R-406: `off` refuses `MESH_METRICS_TOKEN` (not checked, not kept) and locks `/metrics` to an access token with `mesh:metrics` (or the admin token while that is on). Needs `MESH_OIDC_ADMIN_AUDIENCE`, or it refuses to start. Reported as `metrics_static_token`; `admin.listening` says `metrics_auth: "oauth"` when no static token gates it. |

**Docker:**
```bash
docker build -t claude-mesh .
docker run -e MESH_ADMIN_TOKEN=... -p 7432:7432 -p 7433:7433 -v mesh-data:/data claude-mesh
```
The image (`oven/bun:1-alpine`, entrypoint `bun server/server.ts`) copies BOTH packages — `server/*.ts` and `client/src/*.ts`, keeping their repository-relative layout, because the server imports across the boundary — and proves at build time that the entrypoint's imports resolve (#207). It sets `MESH_WS_PORT=7432` and exposes `7432`/`7433`; set `MESH_ADMIN_PORT=7433` so the admin listener matches the exposed port. Mount a volume at `/data` to persist the SQLite DB and files.

**Deploy model:** a single container with its SQLite DB on a mounted volume. A deploy is *pull latest → rebuild image → restart* (some deployments instead git-pull the source — the WHOLE repo, since the server imports `../client/src` — and run `bun server.ts` from `server/`; either works, and the point is that the volume outlives the restart). Restarting flaps WS connections briefly, so clients should reconnect-with-backoff; the DB carries registry, ACL, history, and reminders across the restart.

**Deploy contract** (the rules the deploy model implies — see #71, companion to #23):

- **Restart = deploy.** A deployment that git-pulls the source runs `main` as of its last container start, and *any* merge to `main` goes live on the next restart — planned or not, host reboots included. Treat `main` as production.
- **The boot wrapper must fail-soft to the last-good checkout.** If the fetch fails (GitHub, DNS, or token outage) but a valid checkout exists, log loudly and boot the HEAD you already have; crash-loop only when there is no checkout at all. A fail-hard wrapper (`set -e` around the fetch) turns a transient blip at host reboot — exactly when every client is reconnecting — into a mesh-wide crash-loop.
- **Fetch credentials must track the repo's home.** If this repo moves orgs, the token baked into the wrapper moves with it, or the next restart crash-loops.
- **Schema changes must be safe to run unattended, because a restart is a deploy.** Boot-time migrations run with no operator watching (host reboots included), so each one must be idempotent and must leave a crash mid-way in a state the next boot repairs. The F0 `acl` rebuild (#97) is the reference shape: the `PRAGMA foreign_keys=OFF` is set outside any transaction (it is a no-op inside one), the DDL and the index replay run inside one explicit transaction, and the FK-probe makes a second run a no-op. A process death after `DROP TABLE acl` rolls back and the next boot retries — tested by injecting a crash at that point. The two properties are not independent: the probe is keyed on evidence a crash can destroy, which is why atomicity is not a separate nicety — without it the idempotency check itself is what turns a half-done migration into a clean boot (measured on the pre-fix code: crash after `DROP`, next boot recreates `acl` empty, the probe sees no foreign keys and returns, every grant gone, boot reported clean). A migration that cannot state both properties, and why its probe survives its own crash, does not merge.

The wrapper itself lives in the operator's deployment config, not in this repo: the image entrypoint is a plain `bun server/server.ts`.

---

## Quick map of the code

The repo is a small monorepo: `server/` is the bus, `client/` is the SDK, and the root `package.json` publishes the SDK as `@claude-mesh/client`.

| File | Responsibility |
|---|---|
| `server/server.ts` | Entry point, config, wiring |
| `server/ws-server.ts` | WebSocket listener, auth, frame dispatch, presence |
| `server/router.ts` | Message routing (direct/topic/file), delivery |
| `server/db.ts` | SQLite schema + all data access |
| `server/http-admin.ts` | Admin HTTP API + `/metrics` route |
| `server/mcp-server.ts` | MCP tool interface (alternative ingress) |
| `server/auth.ts` | Token generation / hashing / timing-safe validation |
| `server/tap.ts` | Event-tap fan-out to observers |
| `server/metrics.ts` | Prometheus metric registry + exposition |
| `server/reminder-scheduler.ts` | Durable reminder scheduling |
| `server/cleanup.ts` | TTL expiry sweeps |
| `client/src/protocol.ts` | **Shared** wire-frame types — the single protocol definition, imported by both the client and `server/router.ts` |
| `client/src/client.ts` | `MeshClient` — the [SDK](#41-with-the-sdk) |

One rule when you extend this: the bus moves messages and emits raw observability — everything analytic is a consumer.

> **Review verdicts.** Merges are gated by `.github/scripts/gate.sh`, which reads reviewer verdicts from PR comments in a fixed form — see [`docs/REVIEW-VERDICTS.md`](docs/REVIEW-VERDICTS.md).
