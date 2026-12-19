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
import type { HttpMethod } from '@vopnsense/shared/generated/index';
import {
  API_PREFIX,
  ApiError,
  asErrorBody,
  isUnauthorized,
  parseStreamEvent,
  resyncEvent,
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
  /** Called when the controller does not accept this desktop account (see {@link isUnauthorized}). */
  readonly onUnauthorized?: (status: number) => void;
}

const CONNECTION_STATUSES: readonly ConnectionStatus[] = ['connecting', 'open', 'reconnecting', 'closed'];

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export { asErrorBody };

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
    if (isUnauthorized(err)) this.onUnauthorized?.(err.status);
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
    if (!Number.isInteger(reply?.status)) throw new ApiError(0, null, 'The native bridge returned an incomplete response.');
    if (reply.status < 200 || reply.status > 299) {
      throw this.fail(new ApiError(reply.status, asErrorBody(reply.body), `HTTP ${reply.status}`));
    }
    return (reply.status === 204 || reply.body === null ? undefined : reply.body) as T;
  }

  async download(path: string): Promise<Blob> {
    const data = await this.call<ArrayBuffer | Uint8Array | number[]>('GET', path, undefined, true);
    if (!(data instanceof ArrayBuffer || data instanceof Uint8Array
      || (Array.isArray(data) && data.every(n => Number.isInteger(n) && n >= 0 && n <= 255)))) {
      throw new ApiError(0, null, 'The native bridge returned an invalid download.');
    }
    const bytes = Array.isArray(data) ? new Uint8Array(data) : data;
    return new Blob([bytes as BlobPart]);
  }

  subscribe(onEvent: EventHandler, onStatus?: StatusHandler): Unsubscribe {
    let closed = false;
    let unlisten: (() => void) | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const status = (s: ConnectionStatus): void => onStatus?.(s);
    const receive = ({ payload }: { payload: unknown }): void => {
      if (closed) return;
      const p = parseRelayPayload(payload);
      if (p === null) return;
      if (p.type === 'status') {
        status(p.status);
        return;
      }
      const parsed = parseStreamEvent(p.event, p.data, p.id);
      if (parsed) onEvent(parsed.event, parsed.seq);
    };
    // The Rust relay handles controller reconnects. Separately, retry a
    // failed webview registration without stacking event handlers.
    const connect = async (): Promise<void> => {
      try {
        if (!unlisten) {
          const stop = await this.listenFn(EVENT_CHANNEL, receive);
          if (closed) {
            stop();
            return;
          }
          unlisten = stop;
        }
        await this.emitFn(SUBSCRIBE_EVENT);
      } catch {
        if (closed) return;
        status('reconnecting');
        retry = setTimeout(() => void connect(), 3000);
        return;
      }
      if (!closed && retry !== undefined) onEvent(resyncEvent('reconnected'), null);
    };
    status('connecting');
    void connect();
    return () => {
      if (closed) return;
      closed = true;
      clearTimeout(retry);
      unlisten?.();
      status('closed');
    };
  }
}
