// Requirements: GUI-001, GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421c2e93-67a8-464a-86f1-866b50c225b9
// Native transport (design 21.1): every API call is a Tauri `invoke('api')`
// that the Rust shell (`uds_bridge.rs`) forwards to the controller's Unix
// socket; live events arrive as the Tauri event `vop-event`, relayed by the
// shell from `/api/v1/events/stream`. Authentication is the peer credential
// of the socket (D08), so there is no cookie and no CSRF token. The native
// GUI opens no network listener and makes no network request.
import { invoke as tauriInvoke } from '@tauri-apps/api/core';
import { emit as tauriEmit, listen as tauriListen } from '@tauri-apps/api/event';
import type { ErrorBody, HttpMethod } from '@vopnsense/shared/generated/index';
import {
  API_PREFIX,
  ApiError,
  parseStreamEvent,
  type ConnectionStatus,
  type EventHandler,
  type StatusHandler,
  type Transport,
  type Unsubscribe,
} from '@vopnsense/shared/transport/Transport';

/** The single custom command of the shell (capabilities/default.json). */
export const API_COMMAND = 'api';
/** Tauri event carrying relayed stream messages and stream status. */
export const EVENT_CHANNEL = 'vop-event';
/** Tauri event asking the shell to repeat the current stream status. */
export const SUBSCRIBE_EVENT = 'vop-subscribe';

/** `invoke` as used here (matches `@tauri-apps/api/core`). */
export type InvokeFn = <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
/** `listen` as used here (matches `@tauri-apps/api/event`). */
export type ListenFn = <T>(event: string, handler: (event: { payload: T }) => void) => Promise<() => void>;
/** `emit` as used here (matches `@tauri-apps/api/event`). */
export type EmitFn = (event: string, payload?: unknown) => Promise<void>;

/** Request sent to the `api` command (Rust `ApiRequest`). */
export interface BridgeRequest {
  readonly method: HttpMethod;
  readonly path: string;
  readonly body: unknown;
  readonly binary: boolean;
}

/** JSON reply of the `api` command (Rust `ApiReply`). */
export interface BridgeReply {
  readonly status: number;
  readonly body: unknown;
}

/** Rejection value of the `api` command (Rust `BridgeFailure`). */
export interface BridgeFailure {
  readonly status: number;
  readonly body: unknown;
  readonly message: string;
}

/** Payload of {@link EVENT_CHANNEL} (Rust `RelayPayload`). */
export type RelayPayload =
  | { readonly type: 'message'; readonly event: string; readonly data: string; readonly id: string | null }
  | { readonly type: 'status'; readonly status: ConnectionStatus };

/** Dependencies (injectable for tests). */
export interface TauriTransportOptions {
  readonly invoke?: InvokeFn;
  readonly listen?: ListenFn;
  readonly emit?: EmitFn;
  /** Called when the controller answers 401/403 (not a `vopnsense-admin` member). */
  readonly onUnauthorized?: (status: number) => void;
}

const CONNECTION_STATUSES: readonly ConnectionStatus[] = ['connecting', 'open', 'reconnecting', 'closed'];

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Narrows a JSON value to the API error body. */
export function asErrorBody(v: unknown): ErrorBody | null {
  if (!isRecord(v) || typeof v['code'] !== 'string' || typeof v['message'] !== 'string') return null;
  const b = v as unknown as ErrorBody;
  return { ...b, issues: b.issues ?? [], conflict: b.conflict ?? null };
}

/** Converts a rejection of `invoke('api')` into an {@link ApiError}. */
export function failureToApiError(e: unknown): ApiError {
  if (e instanceof ApiError) return e;
  if (isRecord(e) && typeof e['status'] === 'number') {
    const message = typeof e['message'] === 'string' ? e['message'] : undefined;
    return new ApiError(e['status'], asErrorBody(e['body']), message);
  }
  const text = e instanceof Error ? e.message : String(e);
  return new ApiError(0, null, `native bridge failed: ${text}`);
}

/** Parses one relay payload; `null` when malformed. */
export function parseRelayPayload(p: unknown): RelayPayload | null {
  if (!isRecord(p)) return null;
  if (p['type'] === 'message' && typeof p['event'] === 'string' && typeof p['data'] === 'string') {
    const id = typeof p['id'] === 'string' ? p['id'] : null;
    return { type: 'message', event: p['event'], data: p['data'], id };
  }
  if (p['type'] === 'status' && typeof p['status'] === 'string' && (CONNECTION_STATUSES as readonly string[]).includes(p['status'])) {
    return { type: 'status', status: p['status'] as ConnectionStatus };
  }
  return null;
}

/** Tauri `invoke`/`listen` transport. */
export class TauriTransport implements Transport {
  private readonly invokeFn: InvokeFn;
  private readonly listenFn: ListenFn;
  private readonly emitFn: EmitFn;
  private readonly onUnauthorized: ((status: number) => void) | undefined;

  constructor(opts: TauriTransportOptions = {}) {
    this.invokeFn = opts.invoke ?? tauriInvoke;
    this.listenFn = opts.listen ?? tauriListen;
    this.emitFn = opts.emit ?? tauriEmit;
    this.onUnauthorized = opts.onUnauthorized;
  }

  private fail(err: ApiError): ApiError {
    if (err.status === 401 || err.status === 403) this.onUnauthorized?.(err.status);
    return err;
  }

  private async call<T>(method: HttpMethod, path: string, body: unknown, binary: boolean): Promise<T> {
    const request: BridgeRequest = { method, path: `${API_PREFIX}${path}`, body: body === undefined ? null : body, binary };
    try {
      return await this.invokeFn<T>(API_COMMAND, { request });
    } catch (e) {
      throw this.fail(failureToApiError(e));
    }
  }

  async request<T>(method: HttpMethod, path: string, body?: unknown): Promise<T> {
    const reply = await this.call<BridgeReply>(method, path, body, false);
    if (reply.status < 200 || reply.status > 299) {
      throw this.fail(new ApiError(reply.status, asErrorBody(reply.body), `HTTP ${reply.status}`));
    }
    return (reply.status === 204 || reply.body === null ? undefined : reply.body) as T;
  }

  async download(path: string): Promise<Blob> {
    const data = await this.call<ArrayBuffer | Uint8Array | number[]>('GET', path, undefined, true);
    const bytes = Array.isArray(data) ? new Uint8Array(data) : data;
    return new Blob([bytes as BlobPart]);
  }

  subscribe(onEvent: EventHandler, onStatus?: StatusHandler): Unsubscribe {
    let closed = false;
    let unlisten: (() => void) | null = null;
    const status = (s: ConnectionStatus): void => onStatus?.(s);
    status('connecting');
    this.listenFn<unknown>(EVENT_CHANNEL, ({ payload }) => {
      if (closed) return;
      const p = parseRelayPayload(payload);
      if (p === null) return;
      if (p.type === 'status') {
        status(p.status);
        return;
      }
      const parsed = parseStreamEvent(p.event, p.data, p.id);
      if (parsed) onEvent(parsed.event, parsed.seq);
    })
      .then((stop) => {
        if (closed) {
          stop();
          return;
        }
        unlisten = stop;
        // Ask the shell for the current status (the stream may already be open).
        return this.emitFn(SUBSCRIBE_EVENT);
      })
      .catch(() => {
        if (!closed) status('closed');
      });
    return () => {
      if (closed) return;
      closed = true;
      unlisten?.();
      status('closed');
    };
  }
}
