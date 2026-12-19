// Requirements: GUI-001, GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a4cadd-e139-4b0c-b616-7cea1fc59d13
// Native transport: requests travel through `invoke('api')` with the full
// `/api/v1` path, answers and bridge failures map to ApiError, downloads
// return the raw bytes, and the relayed `vop-event` stream delivers parsed
// domain events (including the shell's synthetic resync) and status.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@vopnsense/shared/transport/Transport';

const mocks = vi.hoisted(() => ({
  invoke: vi.fn(),
  listen: vi.fn(),
  emit: vi.fn(),
}));
vi.mock('@tauri-apps/api/core', () => ({ invoke: mocks.invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen: mocks.listen, emit: mocks.emit }));

import {
  API_COMMAND,
  asErrorBody,
  EVENT_CHANNEL,
  failureToApiError,
  parseRelayPayload,
  SUBSCRIBE_EVENT,
  TauriTransport,
} from '../transport_tauri';

type Handler = (e: { payload: unknown }) => void;

/** Captures the `listen` handler; resolves with an unlisten spy. */
function fakeListen(): { listen: typeof mocks.listen; handler: () => Handler; unlisten: ReturnType<typeof vi.fn> } {
  let h: Handler | null = null;
  const unlisten = vi.fn();
  const listen = vi.fn(async (_event: string, handler: Handler) => {
    h = handler;
    return unlisten;
  });
  return {
    listen,
    unlisten,
    handler: () => {
      if (!h) throw new Error('not listening');
      return h;
    },
  };
}

const flush = async (): Promise<void> => {
  for (let i = 0; i < 5; i++) await Promise.resolve();
};

const ERR = { code: 'conflict', message: 'busy', request_id: null, operation_id: null };

beforeEach(() => {
  mocks.invoke.mockReset();
  mocks.listen.mockReset();
  mocks.emit.mockReset();
});

describe('helpers', () => {
  it('narrows error bodies', () => {
    expect(asErrorBody(null)).toBeNull();
    expect(asErrorBody({ code: 1 })).toBeNull();
    expect(asErrorBody([])).toBeNull();
    expect(asErrorBody(ERR)).toEqual({ ...ERR, issues: [], conflict: null });
    const issue = { path: 'lan', message: 'network missing' };
    expect(asErrorBody({ ...ERR, issues: [null, issue, 'invalid'] })?.issues).toEqual([issue]);
  });

  it('maps bridge failures to ApiError', () => {
    const same = new ApiError(500, null);
    expect(failureToApiError(same)).toBe(same);
    const f = failureToApiError({ status: 0, body: null, message: 'controller unreachable: no such file' });
    expect(f.status).toBe(0);
    expect(f.code).toBe('service_unavailable');
    expect(f.message).toContain('controller unreachable');
    const g = failureToApiError({ status: 409, body: ERR });
    expect(g.code).toBe('conflict');
    expect(g.message).toBe('busy');
    expect(failureToApiError(new Error('ipc down')).message).toBe('native bridge failed: ipc down');
    expect(failureToApiError('plain').message).toBe('native bridge failed: plain');
  });

  it('parses relay payloads', () => {
    expect(parseRelayPayload({ type: 'message', event: 'state', data: '{}', id: '7' })).toEqual({ type: 'message', event: 'state', data: '{}', id: '7' });
    expect(parseRelayPayload({ type: 'message', event: 'state', data: '{}' })).toEqual({ type: 'message', event: 'state', data: '{}', id: null });
    expect(parseRelayPayload({ type: 'status', status: 'open' })).toEqual({ type: 'status', status: 'open' });
    expect(parseRelayPayload({ type: 'status', status: 'weird' })).toBeNull();
    expect(parseRelayPayload({ type: 'message', event: 1 })).toBeNull();
    expect(parseRelayPayload('x')).toBeNull();
  });
});

describe('requests', () => {
  it('uses the real Tauri invoke by default and sends the full API path', async () => {
    mocks.invoke.mockResolvedValue({ status: 200, body: { ok: true } });
    const t = new TauriTransport();
    await expect(t.request('GET', '/state')).resolves.toEqual({ ok: true });
    expect(mocks.invoke).toHaveBeenCalledWith(API_COMMAND, { request: { method: 'GET', path: '/api/v1/state', body: null, binary: false } });
    await t.request('POST', '/alarms/a1/ack', { note: 'x' });
    expect(mocks.invoke).toHaveBeenLastCalledWith('api', { request: { method: 'POST', path: '/api/v1/alarms/a1/ack', body: { note: 'x' }, binary: false } });
  });

  it('returns undefined for 204 and null bodies', async () => {
    const invoke = vi.fn().mockResolvedValueOnce({ status: 204, body: null }).mockResolvedValueOnce({ status: 202, body: null });
    const t = new TauriTransport({ invoke });
    await expect(t.request('DELETE', '/cache/objects/k')).resolves.toBeUndefined();
    await expect(t.request('POST', '/vm/start')).resolves.toBeUndefined();
  });

  it('rejects a truncated bridge response without trying the action twice', async () => {
    const invoke = vi.fn().mockResolvedValue({ body: null });
    const transport = new TauriTransport({ invoke });
    await expect(transport.request('POST', '/network/deactivate-restore')).rejects.toMatchObject({ status: 0, code: 'service_unavailable' });
    expect(invoke).toHaveBeenCalledTimes(1);
  });

  it('throws ApiError for HTTP errors and reports 401/403', async () => {
    const onUnauthorized = vi.fn();
    const invoke = vi
      .fn()
      .mockResolvedValueOnce({ status: 409, body: ERR })
      .mockResolvedValueOnce({ status: 403, body: { code: 'forbidden', message: 'not admin' } })
      .mockResolvedValueOnce({ status: 500, body: 'oops' });
    const t = new TauriTransport({ invoke, onUnauthorized });
    const e1 = await t.request('POST', '/vm/stop').catch((e: unknown) => e);
    expect(e1).toBeInstanceOf(ApiError);
    expect((e1 as ApiError).code).toBe('conflict');
    expect(onUnauthorized).not.toHaveBeenCalled();
    const e2 = (await t.request('GET', '/state').catch((e: unknown) => e)) as ApiError;
    expect(e2.status).toBe(403);
    expect(onUnauthorized).toHaveBeenCalledWith(403);
    const e3 = (await t.request('GET', '/state').catch((e: unknown) => e)) as ApiError;
    expect(e3.message).toBe('HTTP 500');
    expect(e3.body).toBeNull();
  });

  it('a refused approval (403 with another code) is an error of that action only', async () => {
    const onUnauthorized = vi.fn();
    const body = { code: 'approval_invalid', message: 'the plan changed since it was approved' };
    const invoke = vi.fn().mockResolvedValueOnce({ status: 403, body }).mockResolvedValueOnce({ status: 403, body: 'denied' });
    const t = new TauriTransport({ invoke, onUnauthorized });
    await expect(t.request('POST', '/config/drafts/10/apply')).rejects.toMatchObject({ status: 403, code: 'approval_invalid', message: body.message });
    expect(onUnauthorized).not.toHaveBeenCalled();
    // Without the controller's error body the account itself was refused.
    await expect(t.request('GET', '/state')).rejects.toMatchObject({ status: 403 });
    expect(onUnauthorized).toHaveBeenCalledWith(403);
  });

  it('maps rejected invokes (bridge failures) and reports 401', async () => {
    const onUnauthorized = vi.fn();
    const invoke = vi.fn().mockRejectedValueOnce({ status: 0, body: null, message: 'controller unreachable' }).mockRejectedValueOnce({ status: 401, body: null, message: 'HTTP 401' });
    const t = new TauriTransport({ invoke, onUnauthorized });
    expect(((await t.request('GET', '/state').catch((e: unknown) => e)) as ApiError).status).toBe(0);
    expect(((await t.request('GET', '/state').catch((e: unknown) => e)) as ApiError).status).toBe(401);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it('downloads raw bytes as a Blob', async () => {
    const buf = new Uint8Array([80, 75, 3, 4]).buffer;
    const invoke = vi.fn().mockResolvedValueOnce(buf).mockResolvedValueOnce([1, 2, 3]);
    const t = new TauriTransport({ invoke });
    const blob = await t.download('/ca/package');
    expect(invoke).toHaveBeenCalledWith('api', { request: { method: 'GET', path: '/api/v1/ca/package', body: null, binary: true } });
    expect(new Uint8Array(await blob.arrayBuffer())).toEqual(new Uint8Array([80, 75, 3, 4]));
    expect((await t.download('/x')).size).toBe(3);
  });

  it('rejects malformed bridge bytes instead of saving a damaged file', async () => {
    const invoke = vi.fn().mockResolvedValueOnce(null).mockResolvedValueOnce([256]).mockResolvedValueOnce(new Uint8Array([7]));
    const t = new TauriTransport({ invoke });
    await expect(t.download('/x')).rejects.toThrow('invalid download');
    await expect(t.download('/x')).rejects.toThrow('invalid download');
    expect((await t.download('/x')).size).toBe(1);
  });

  it('download failures are ApiErrors', async () => {
    const invoke = vi.fn().mockRejectedValue({ status: 404, body: { code: 'not_found', message: 'gone' }, message: 'HTTP 404' });
    const t = new TauriTransport({ invoke });
    const e = (await t.download('/telemetry/exports/x').catch((err: unknown) => err)) as ApiError;
    expect(e.status).toBe(404);
    expect(e.code).toBe('not_found');
  });
});

describe('event relay', () => {
  afterEach(() => vi.useRealTimers());

  it('listens on vop-event, asks for the status and delivers parsed events', async () => {
    const l = fakeListen();
    mocks.listen.mockImplementation(l.listen);
    mocks.emit.mockResolvedValue(undefined);
    const t = new TauriTransport();
    const events: unknown[] = [];
    const statuses: string[] = [];
    const stop = t.subscribe(
      (ev, seq) => events.push([ev.type, seq]),
      (s) => statuses.push(s),
    );
    await flush();
    expect(mocks.listen).toHaveBeenCalledWith(EVENT_CHANNEL, expect.any(Function));
    expect(mocks.emit).toHaveBeenCalledWith(SUBSCRIBE_EVENT);
    const h = l.handler();
    h({ payload: { type: 'status', status: 'open' } });
    h({ payload: { type: 'message', event: 'state', data: JSON.stringify({ type: 'state', data: { state: 'operational' } }), id: '41' } });
    h({ payload: { type: 'message', event: 'alarm', data: JSON.stringify({ id: 'a1' }), id: null } });
    h({ payload: { type: 'message', event: 'resync', data: JSON.stringify({ type: 'resync', data: { reason: 'reconnected', skipped: null } }), id: null } });
    h({ payload: { type: 'message', event: 'state', data: 'not json', id: null } });
    h({ payload: { bogus: true } });
    h({ payload: { type: 'status', status: 'reconnecting' } });
    expect(events).toEqual([
      ['state', 41],
      ['alarm', null],
      ['resync', null],
    ]);
    expect(statuses).toEqual(['connecting', 'open', 'reconnecting']);
    stop();
    stop();
    expect(l.unlisten).toHaveBeenCalledTimes(1);
    expect(statuses.at(-1)).toBe('closed');
    h({ payload: { type: 'status', status: 'open' } });
    expect(statuses.at(-1)).toBe('closed');
  });

  it('unlistens when stopped before listen resolves', async () => {
    const unlisten = vi.fn();
    let resolve: (f: () => void) => void = () => undefined;
    const listen = vi.fn(() => new Promise<() => void>((r) => (resolve = r)));
    const emit = vi.fn(async () => undefined);
    const t = new TauriTransport({ listen: listen as never, emit });
    const stop = t.subscribe(() => undefined);
    stop();
    resolve(unlisten);
    await flush();
    expect(unlisten).toHaveBeenCalledTimes(1);
    expect(emit).not.toHaveBeenCalled();
  });

  it('recovers from a failed registration and a lost subscribe handshake without duplicate listeners', async () => {
    vi.useFakeTimers();
    const unlisten = vi.fn();
    const listen = vi.fn().mockRejectedValueOnce(new Error('listener unavailable')).mockResolvedValue(unlisten);
    const emit = vi.fn().mockRejectedValueOnce(new Error('IPC interrupted')).mockResolvedValue(undefined);
    const events: string[] = [];
    const statuses: string[] = [];
    const stop = new TauriTransport({ listen, emit }).subscribe((e) => events.push(e.type), (s) => statuses.push(s));
    await flush();
    expect(statuses.at(-1)).toBe('reconnecting');
    await vi.advanceTimersByTimeAsync(3000);
    expect(emit).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(3000);
    expect(listen).toHaveBeenCalledTimes(2);
    expect(emit).toHaveBeenCalledTimes(2);
    expect(events).toEqual(['resync']);
    stop();
    expect(unlisten).toHaveBeenCalledTimes(1);
  });

  it('stops retrying when disposed after a listener failure', async () => {
    vi.useFakeTimers();
    const listen = vi.fn(async () => {
      throw new Error('event plugin denied');
    });
    const statuses: string[] = [];
    const t = new TauriTransport({ listen: listen as never, emit: vi.fn() });
    const stopRetrying = t.subscribe(
      () => undefined,
      (s) => statuses.push(s),
    );
    await flush();
    expect(statuses).toEqual(['connecting', 'reconnecting']);
    stopRetrying();
    await vi.advanceTimersByTimeAsync(6000);
    expect(listen).toHaveBeenCalledTimes(1);
    // After an explicit stop a late failure reports nothing more.
    const statuses2: string[] = [];
    const t2 = new TauriTransport({ listen: listen as never, emit: vi.fn() });
    const stop = t2.subscribe(
      () => undefined,
      (s) => statuses2.push(s),
    );
    stop();
    await flush();
    expect(statuses2).toEqual(['connecting', 'closed']);
  });
});
