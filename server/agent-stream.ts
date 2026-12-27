/**
 * R-800: receiving by an open HTTPS request (`listen`, agent-door.ts) instead
 * of by a socket. The answer to that request stays open, as server-sent events.
 *
 * An AgentStream takes a socket's place in `agentIndex`. Whoever delivers
 * something calls `send` with the frame a socket would get, and this turns it
 * into an event. Login and teardown are the sockets' own (ws-server.ts), so
 * that newest-wins, presence and the queue can't differ between the two.
 */
import type { Database } from 'bun:sqlite';
import type * as http from 'http';
import { WebSocket } from 'ws';
import { deliveredAt } from './db.ts';

/** Where an agent's messages go: its socket, or its open request. */
export type AgentLink = WebSocket | AgentStream;

export const streamLimits = {
  /** A comment line this often tells the reader that the stream is alive. */
  beatMs: 25_000,
  /** A backlog stops here, and the stream ends; the reader comes back for the
   *  rest. Below maxBytes by more than one message, which JSON's escapes can
   *  make 6 MiB long. */
  backlogBytes: 8 * 1_048_576,
  /** A reader with this much untaken is cut off. */
  maxBytes: 16 * 1_048_576,
};
/** How long an ended stream may take to hand over what is still in it. */
const FLUSH_MS = 10_000;

/** What of the sockets' frames is an event here; anything else isn't sent. */
const EVENTS: Record<string, string> = { auth_ok: 'connected', deliver: 'message', file_deliver: 'file' };
/** The errors that end a stream for good. An `error` event means exactly that
 *  to the reader, so no other error becomes one. */
const FINAL = ['DISPLACED', 'TOKEN_ROTATED', 'AGENT_DELETED', 'UNBOUND'];

/** Where a reader was: which listener it is, and the last thing it got. */
export interface Resume { listener: string; id: string; last: { kind: 'message' | 'file'; id: string } | null }
/** The longest id an event can name, percent-encoded: it comes back in a header. */
export const MAX_ENCODED_ID = 1024;
const EVENT_ID_RE = new RegExp(`^([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?::([mf]):([\\w.!~*'()%-]{1,${MAX_ENCODED_ID}}))?$`);

/** A message's id as an event names it, or null when it is too long for that.
 *  A direct send with such an id is refused (router.ts): a reader that can't
 *  say how far it got would start over at the same messages again and again. */
export function encodedId(id: string): string | null {
  const out = encodeURIComponent(id.toWellFormed());
  return out.length > MAX_ENCODED_ID ? null : out;
}

/** Read an event's id back from `Last-Event-ID`; null if it isn't one of ours. */
export function readEventId(id: string): Resume | null {
  const m = EVENT_ID_RE.exec(id);
  if (m === null) return null;
  try {
    return { listener: m[1]!, id, last: m[2] === undefined ? null : { kind: m[2] === 'm' ? 'message' : 'file', id: decodeURIComponent(m[3]!) } };
  } catch { return null; }
}

/**
 * An event's id: the listener, and the message or file. The sender of a message
 * may have chosen its id, so it is encoded: a line break in it would start an
 * event of the sender's making. One that is too long (stored before such ids were
 * refused) gives no id, and the reader goes on naming the event before it.
 */
function eventId(listener: string, kind: 'm' | 'f', id: string): string | null {
  const encoded = encodedId(id);
  return encoded === null || encoded === '' ? null : `${listener}:${kind}:${encoded}`;
}

export class AgentStream {
  readyState: typeof WebSocket.OPEN | typeof WebSocket.CLOSED = WebSocket.OPEN;
  /** Stays the same when the reader comes back with `Last-Event-ID`. */
  readonly listener: string;
  private readonly beat: ReturnType<typeof setInterval>;

  /** `onEnd` runs once, in the same breath as the end: no message can be given
   *  to a stream that is over. */
  constructor(private readonly db: Database, private readonly address: string, private readonly res: http.ServerResponse,
    private readonly resume: Resume | null, private readonly onEnd: (stream: AgentStream) => void) {
    this.listener = resume?.listener ?? crypto.randomUUID();
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no' });
    res.on('close', () => this.end(0));
    res.on('error', () => this.end(0));
    this.beat = setInterval(() => this.write(':\n\n'), streamLimits.beatMs);
    this.beat.unref?.();
  }

  /** Nothing more of a backlog should go in for now. */
  get full(): boolean { return this.res.writableLength >= streamLimits.backlogBytes; }

  send(frame: string): void {
    const { type, ...data } = JSON.parse(frame) as Record<string, unknown> & { type: string };
    if (type === 'error') {
      if (FINAL.includes(data.code as string)) this.event('error', null, { error: data.message, code: data.code });
      return;
    }
    const event = Object.hasOwn(EVENTS, type) ? EVENTS[type]! : null;
    if (event !== null) this.event(event, this.idOf(type, data), data);
  }

  close(_code?: number, _reason?: string): void { this.end(FLUSH_MS); }
  /** Soon rather than now, so that the reason still gets out. */
  terminate(): void { this.end(500); }

  private idOf(type: string, data: Record<string, unknown>): string | null {
    // A reader that is cut off before the first message comes back with this,
    // so it says where the reader was, not where it is now.
    if (type === 'auth_ok') return this.resume?.id ?? this.listener;
    if (type === 'file_deliver') return eventId(this.listener, 'f', data.file_id as string);
    const id = data.msg_id as string;
    // Not stored (`ttl_ms` 0): there would be nothing to come back to.
    return deliveredAt(this.db, 'message', id, this.address) === undefined ? null : eventId(this.listener, 'm', id);
  }

  private event(event: string, id: string | null, data: unknown): void {
    this.write(`${id === null ? '' : `id: ${id}\n`}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  }

  private write(text: string): void {
    if (this.readyState !== WebSocket.OPEN) return;
    this.res.write(text);
    if (this.res.writableLength > streamLimits.maxBytes) {
      console.log(JSON.stringify({ evt: 'agent.stream_cut', agent_id: this.address, unread: this.res.writableLength, at: Date.now() }));
      this.end(0);
    }
  }

  private end(flushMs: number): void {
    if (this.readyState !== WebSocket.OPEN) return;
    this.readyState = WebSocket.CLOSED;
    clearInterval(this.beat);
    if (flushMs === 0) {
      this.res.destroy();
    } else {
      this.res.end();
      const timer = setTimeout(() => this.res.destroy(), flushMs);
      timer.unref?.();
      this.res.on('close', () => clearTimeout(timer));
    }
    this.onEnd(this);
  }
}
