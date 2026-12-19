// Requirements: GUI-001, GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4294815d-9040-4769-abae-ad88c8ccc7bf
// Transport interface shared by both GUI entries (design 21.1). The browser
// entry implements it with fetch + EventSource over loopback HTTPS; the
// native entry implements it with Tauri commands relayed to the controller's
// Unix socket. Everything above this interface is identical in both GUIs.
import type { ApiErrorCode, DomainEvent, ErrorBody, EventKind, HttpMethod } from '../generated/index';

/** API prefix (contracts `API_PREFIX`). */
export const API_PREFIX = '/api/v1';
/** Double-submit CSRF header on mutations (design 20.1). */
export const CSRF_HEADER = 'X-Vop-CSRF';

/** Stops a subscription. */
export type Unsubscribe = () => void;

/** Live event stream connection status. */
export type ConnectionStatus = 'connecting' | 'open' | 'reconnecting' | 'closed';

/** Receives one domain event; `seq` is the SSE id when known. */
export type EventHandler = (event: DomainEvent, seq: number | null) => void;

/** Receives stream connection status changes. */
export type StatusHandler = (status: ConnectionStatus) => void;

/** Transport between a GUI and the controller API. */
export interface Transport {
  /** JSON request to `path` (relative to {@link API_PREFIX}). Rejects with {@link ApiError}. */
  request<T>(method: HttpMethod, path: string, body?: unknown): Promise<T>;
  /**
   * Subscribes to `/events/stream`. After a reconnect the transport delivers
   * a synthetic `resync` event so the caller reloads its snapshot.
   */
  subscribe(onEvent: EventHandler, onStatus?: StatusHandler): Unsubscribe;
  /** Authenticated binary download (exports, enrollment package). */
  download(path: string): Promise<Blob>;
}

/** Error returned by the API (with its JSON body when available). */
export class ApiError extends Error {
  readonly status: number;
  readonly body: ErrorBody | null;

  constructor(status: number, body: ErrorBody | null, fallback?: string) {
    super(body?.message ?? fallback ?? `HTTP ${status}`);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }

  /** Machine-readable code (`internal` when the body was not JSON). */
  get code(): ApiErrorCode {
    return this.body?.code ?? (this.status === 0 ? 'service_unavailable' : 'internal');
  }
}

/**
 * The controller does not accept this account. Other 403 answers (for
 * example an approval that does not match the plan) refuse one action only.
 */
export function isUnauthorized(e: unknown): boolean {
  return e instanceof ApiError && (e.status === 401 || (e.status === 403 && (e.body === null || e.body.code === 'forbidden')));
}

/** Every SSE event name in stream order of the contracts (`EventKind`). */
export const EVENT_KINDS: readonly EventKind[] = Object.freeze([
  'state',
  'capability',
  'alarm',
  'operation',
  'security_event',
  'proxy_tx',
  'metric',
  'cache_object',
  'client',
  'config',
  'attention',
  'resync',
] as const);

/** True when `name` is a known event kind. */
export function isEventKind(name: string): name is EventKind {
  return (EVENT_KINDS as readonly string[]).includes(name);
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Normalise optional error details before either GUI displays them. */
export function asErrorBody(v: unknown): ErrorBody | null {
  if (!isRecord(v) || typeof v['code'] !== 'string' || typeof v['message'] !== 'string') return null;
  const body = v as unknown as ErrorBody;
  const issues = Array.isArray(body.issues)
    ? body.issues.filter((i) => typeof i?.path === 'string' && typeof i.message === 'string')
    : [];
  return { ...body, issues, conflict: body.conflict ?? null };
}

/**
 * Parses one SSE message. `data` is a JSON `DomainEvent`
 * (`{"type": ..., "data": ...}`) or a `SequencedEvent`; a bare payload is
 * accepted when the SSE event name gives its kind. Returns `null` for
 * malformed or unknown events, which are ignored.
 */
export function parseStreamEvent(
  name: string,
  data: string,
  lastEventId?: string | null,
): { event: DomainEvent; seq: number | null } | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(data);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  let seq: number | null = null;
  if (lastEventId !== undefined && lastEventId !== null && lastEventId !== '' && Number.isFinite(Number(lastEventId))) {
    seq = Number(lastEventId);
  }
  let ev: Record<string, unknown> = parsed;
  if (isRecord(parsed['event']) && typeof parsed['seq'] === 'number') {
    seq = parsed['seq'];
    ev = parsed['event'];
  }
  if (typeof ev['type'] === 'string') {
    if (!isEventKind(ev['type']) || !isRecord(ev['data'])) return null;
    return { event: ev as unknown as DomainEvent, seq };
  }
  if (name !== 'message' && isEventKind(name)) {
    return { event: { type: name, data: ev } as unknown as DomainEvent, seq };
  }
  return null;
}

/** Synthetic resync event delivered after a reconnect. */
export function resyncEvent(reason: string): DomainEvent {
  return { type: 'resync', data: { reason, skipped: null } };
}
