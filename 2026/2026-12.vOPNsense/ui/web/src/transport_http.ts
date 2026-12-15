// Requirements: GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4200cec0-6f2a-44f0-b794-78e85aafb3b4
// Browser transport (design 20.1/21.1): `fetch` and `EventSource` against
// the loopback HTTPS listener with same-origin credentials (the HttpOnly
// session cookie), and the double-submit CSRF header `X-Vop-CSRF` on every
// mutation. The live stream reconnects by itself; after a reconnect a
// synthetic `resync` event makes the GUI reload its snapshot.
import type { HttpMethod } from '@vopnsense/shared/generated/index';
import {
  API_PREFIX,
  ApiError,
  CSRF_HEADER,
  EVENT_KINDS,
  parseStreamEvent,
  resyncEvent,
  type ConnectionStatus,
  type EventHandler,
  type StatusHandler,
  type Transport,
  type Unsubscribe,
} from '@vopnsense/shared/transport/Transport';
import type { ErrorBody } from '@vopnsense/shared/generated/index';

/** Name of the readable CSRF cookie (double submit) and meta tag fallback. */
export const CSRF_COOKIE = 'vop_csrf';
export const CSRF_META = 'vop-csrf';

/** The subset of `EventSource` used. */
export interface EventSourceLike {
  readonly readyState: number;
  onopen: ((ev: Event) => void) | null;
  onerror: ((ev: Event) => void) | null;
  addEventListener(type: string, listener: (ev: MessageEvent) => void): void;
  close(): void;
}

/** Creates an event source for a URL. */
export type EventSourceFactory = (url: string) => EventSourceLike;

/** Options. */
export interface HttpTransportOptions {
  readonly base?: string;
  readonly fetch?: typeof fetch;
  readonly eventSource?: EventSourceFactory;
  readonly document?: Document;
  /** Delay before re-creating a closed stream (ms). */
  readonly reconnectMs?: number;
  /** Called when a request answers 401 (session expired or revoked). */
  readonly onUnauthorized?: () => void;
}

const CLOSED = 2;

function isErrorBody(v: unknown): v is ErrorBody {
  return typeof v === 'object' && v !== null && typeof (v as ErrorBody).code === 'string' && typeof (v as ErrorBody).message === 'string';
}

/** Builds an ApiError from a failed response. */
export async function toApiError(res: Response): Promise<ApiError> {
  let body: ErrorBody | null = null;
  try {
    const parsed: unknown = JSON.parse(await res.text());
    if (isErrorBody(parsed)) body = { ...parsed, issues: parsed.issues ?? [], conflict: parsed.conflict ?? null };
  } catch {
    body = null;
  }
  return new ApiError(res.status, body, `HTTP ${res.status}${res.statusText ? ` ${res.statusText}` : ''}`);
}

/** fetch + EventSource transport. */
export class HttpTransport implements Transport {
  private csrf: string | null = null;
  private readonly base: string;
  private readonly fetchFn: typeof fetch;
  private readonly es: EventSourceFactory;
  private readonly doc: Document | undefined;
  private readonly reconnectMs: number;
  private readonly onUnauthorized: (() => void) | undefined;

  constructor(opts: HttpTransportOptions = {}) {
    this.base = opts.base ?? API_PREFIX;
    this.fetchFn = opts.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.es = opts.eventSource ?? ((url) => new EventSource(url) as unknown as EventSourceLike);
    this.doc = opts.document ?? (typeof document === 'undefined' ? undefined : document);
    this.reconnectMs = opts.reconnectMs ?? 3000;
    this.onUnauthorized = opts.onUnauthorized;
  }

  /** Sets the CSRF token received with the session. */
  setCsrfToken(token: string | null): void {
    this.csrf = token;
  }

  /** CSRF token: session value, else meta tag, else cookie. */
  csrfToken(): string | null {
    if (this.csrf) return this.csrf;
    const meta = this.doc?.querySelector(`meta[name="${CSRF_META}"]`)?.getAttribute('content');
    if (meta) return meta;
    const cookie = this.doc?.cookie ?? '';
    for (const part of cookie.split(';')) {
      const [k, ...rest] = part.trim().split('=');
      if (k === CSRF_COOKIE) return decodeURIComponent(rest.join('='));
    }
    return null;
  }

  private async send(method: HttpMethod, path: string, body: unknown, accept: string): Promise<Response> {
    const headers: Record<string, string> = { Accept: accept };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (method !== 'GET') {
      const token = this.csrfToken();
      if (token) headers[CSRF_HEADER] = token;
    }
    let res: Response;
    try {
      res = await this.fetchFn(`${this.base}${path}`, {
        method,
        headers,
        credentials: 'same-origin',
        cache: 'no-store',
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    } catch (e) {
      throw new ApiError(0, null, `controller unreachable: ${e instanceof Error ? e.message : String(e)}`);
    }
    if (!res.ok) {
      if (res.status === 401) this.onUnauthorized?.();
      throw await toApiError(res);
    }
    return res;
  }

  async request<T>(method: HttpMethod, path: string, body?: unknown): Promise<T> {
    const res = await this.send(method, path, body, 'application/json');
    if (res.status === 204) return undefined as T;
    const text = await res.text();
    return (text === '' ? undefined : JSON.parse(text)) as T;
  }

  async download(path: string): Promise<Blob> {
    const res = await this.send('GET', path, undefined, '*/*');
    return res.blob();
  }

  subscribe(onEvent: EventHandler, onStatus?: StatusHandler): Unsubscribe {
    let source: EventSourceLike | null = null;
    let closed = false;
    let interrupted = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const status = (s: ConnectionStatus): void => onStatus?.(s);
    const handle = (name: string, ev: MessageEvent): void => {
      const parsed = parseStreamEvent(name, String(ev.data), ev.lastEventId);
      if (parsed) onEvent(parsed.event, parsed.seq);
    };
    const connect = (): void => {
      if (closed) return;
      status(interrupted ? 'reconnecting' : 'connecting');
      const es = this.es(`${this.base}/events/stream`);
      source = es;
      es.onopen = () => {
        status('open');
        if (interrupted) onEvent(resyncEvent('reconnected'), null);
        interrupted = false;
      };
      es.onerror = () => {
        interrupted = true;
        status('reconnecting');
        if (es.readyState === CLOSED && !closed) {
          es.close();
          timer = setTimeout(connect, this.reconnectMs);
        }
      };
      for (const kind of EVENT_KINDS) es.addEventListener(kind, (ev) => handle(kind, ev));
      es.addEventListener('message', (ev) => handle('message', ev));
    };
    connect();
    return () => {
      closed = true;
      if (timer !== null) clearTimeout(timer);
      source?.close();
      status('closed');
    };
  }
}
