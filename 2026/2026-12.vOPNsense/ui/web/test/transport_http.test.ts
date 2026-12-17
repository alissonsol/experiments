// Requirements: GUI-002, APP-003, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d06b02-e00e-4e5d-9685-b68934a1d8c3
// HTTP transport: same-origin credentials, JSON requests, the double-submit
// CSRF header X-Vop-CSRF on every mutation (session token, meta tag or
// cookie), error mapping and 401 handling, downloads, and the SSE stream
// with reconnect and a synthetic `resync` after an interruption.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { DomainEvent } from '@vopnsense/shared/generated/index';
import { ApiError, CSRF_HEADER } from '@vopnsense/shared/transport/Transport';
import { snapshot } from '../../shared/test/fixtures';
import { CSRF_COOKIE, CSRF_META, HttpTransport, toApiError } from '../src/transport_http';
import { eventSources } from './fakes';

interface Recorded {
  url: string;
  init: RequestInit;
}

function mockFetch(responder: (url: string, init: RequestInit) => Response | Promise<Response>): { fetch: typeof fetch; calls: Recorded[] } {
  const calls: Recorded[] = [];
  const f = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    calls.push({ url: String(input), init });
    return responder(String(input), init);
  }) as typeof fetch;
  return { fetch: f, calls };
}

const json = (v: unknown, status = 200): Response => new Response(JSON.stringify(v), { status });
const headers = (r: Recorded): Record<string, string> => r.init.headers as Record<string, string>;

afterEach(() => {
  vi.useRealTimers();
  document.head.innerHTML = '';
  document.cookie = `${CSRF_COOKIE}=; expires=Thu, 01 Jan 1970 00:00:00 GMT`;
});

describe('requests', () => {
  it('GET uses same-origin credentials, no CSRF header and parses JSON', async () => {
    const m = mockFetch(() => json({ ok: true }));
    const t = new HttpTransport({ fetch: m.fetch, document });
    t.setCsrfToken('tok');
    expect(await t.request('GET', '/state')).toEqual({ ok: true });
    const c = m.calls[0] as Recorded;
    expect(c.url).toBe('/api/v1/state');
    expect(c.init.credentials).toBe('same-origin');
    expect(c.init.cache).toBe('no-store');
    expect(headers(c)[CSRF_HEADER]).toBeUndefined();
    expect(c.init.body).toBeUndefined();
  });

  it('mutations carry the CSRF header from the session token', async () => {
    const m = mockFetch(() => json({ operation_id: 'op1' }, 202));
    const t = new HttpTransport({ fetch: m.fetch, document });
    t.setCsrfToken('session-token');
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'] as const) await t.request(method, '/x', method === 'DELETE' ? undefined : { a: 1 });
    for (const c of m.calls) expect(headers(c)[CSRF_HEADER]).toBe('session-token');
    expect(headers(m.calls[0] as Recorded)['Content-Type']).toBe('application/json');
    expect(m.calls[0]?.init.body).toBe('{"a":1}');
    expect(headers(m.calls[3] as Recorded)['Content-Type']).toBeUndefined();
  });

  it('falls back to the meta tag, then the cookie, then no header', async () => {
    const m = mockFetch(() => json({}));
    const t = new HttpTransport({ fetch: m.fetch, document });
    await t.request('POST', '/a');
    expect(headers(m.calls[0] as Recorded)[CSRF_HEADER]).toBeUndefined();
    document.cookie = `${CSRF_COOKIE}=${encodeURIComponent('cookie=tok')}`;
    expect(t.csrfToken()).toBe('cookie=tok');
    await t.request('POST', '/b');
    expect(headers(m.calls[1] as Recorded)[CSRF_HEADER]).toBe('cookie=tok');
    const meta = document.createElement('meta');
    meta.name = CSRF_META;
    meta.content = 'meta-tok';
    document.head.appendChild(meta);
    await t.request('POST', '/c');
    expect(headers(m.calls[2] as Recorded)[CSRF_HEADER]).toBe('meta-tok');
    t.setCsrfToken(null);
    expect(t.csrfToken()).toBe('meta-tok');
  });

  it('returns undefined for 204 and empty bodies', async () => {
    let n = 0;
    const m = mockFetch(() => (n++ === 0 ? new Response(null, { status: 204 }) : new Response('', { status: 200 })));
    const t = new HttpTransport({ fetch: m.fetch, document });
    expect(await t.request('POST', '/a')).toBeUndefined();
    expect(await t.request('GET', '/b')).toBeUndefined();
  });

  it('maps error bodies to ApiError and calls onUnauthorized on 401', async () => {
    const onUnauthorized = vi.fn();
    const body = { code: 'conflict', message: 'revision conflict', request_id: 'r1' };
    const m = mockFetch((url) => {
      if (url.endsWith('/conflict')) return json(body, 409);
      if (url.endsWith('/auth')) return json({ code: 'unauthenticated', message: 'no session', request_id: null, issues: [], conflict: null, operation_id: null }, 401);
      return new Response('<html>oops', { status: 502, statusText: 'Bad Gateway' });
    });
    const t = new HttpTransport({ fetch: m.fetch, document, onUnauthorized });
    const e1 = (await t.request('POST', '/conflict').catch((e: unknown) => e)) as ApiError;
    expect(e1).toBeInstanceOf(ApiError);
    expect(e1.status).toBe(409);
    expect(e1.code).toBe('conflict');
    // Missing optional arrays are normalised.
    expect(e1.body?.issues).toEqual([]);
    expect(e1.body?.conflict).toBeNull();
    const e2 = (await t.request('GET', '/auth').catch((e: unknown) => e)) as ApiError;
    expect(e2.code).toBe('unauthenticated');
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    const e3 = (await t.request('GET', '/html').catch((e: unknown) => e)) as ApiError;
    expect(e3.body).toBeNull();
    expect(e3.message).toBe('HTTP 502 Bad Gateway');
    expect(e3.code).toBe('internal');
  });

  it('reports an unreachable controller as service_unavailable', async () => {
    const t = new HttpTransport({
      fetch: (async () => {
        throw new TypeError('Failed to fetch');
      }) as typeof fetch,
      document,
    });
    const e = (await t.request('GET', '/state').catch((x: unknown) => x)) as ApiError;
    expect(e.status).toBe(0);
    expect(e.code).toBe('service_unavailable');
    expect(e.message).toContain('Failed to fetch');
    const e2 = (await new HttpTransport({ fetch: (async () => Promise.reject('plain')) as typeof fetch }).request('GET', '/x').catch((x: unknown) => x)) as ApiError;
    expect(e2.message).toContain('plain');
  });

  it('times out a stuck JSON request without replaying a mutation', async () => {
    vi.useFakeTimers();
    const m = mockFetch((_url, init) => new Promise((_resolve, reject) => {
      init.signal?.addEventListener('abort', () => reject(new Error('aborted')));
    }));
    const transport = new HttpTransport({ fetch: m.fetch });
    const result = transport.request('POST', '/network/deactivate-restore', {}).catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(await result).toMatchObject({ status: 0, message: 'The local controller did not respond within 30 seconds.' });
    expect(m.calls).toHaveLength(1);
  });

  it('reports an interrupted success body as a transport failure and clears the timeout', async () => {
    vi.useFakeTimers();
    const m = mockFetch(() => new Response('{"operations":['));
    const transport = new HttpTransport({ fetch: m.fetch });
    await expect(transport.request('GET', '/operations')).rejects.toMatchObject({ status: 0, code: 'service_unavailable' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('bounds the entire download and rejects unsolicited ranges for binary and JSON replies', async () => {
    vi.useFakeTimers();
    const m = mockFetch((url, init) => {
      if (!url.endsWith('/stalled')) return json({ ok: true }, 206);
      const response = new Response('zip');
      response.blob = () => new Promise((_resolve, reject) => {
        init.signal?.addEventListener('abort', () => reject(new Error('aborted')));
      });
      return response;
    });
    const transport = new HttpTransport({ fetch: m.fetch });
    await expect(transport.download('/partial')).rejects.toThrow('only part');
    await expect(transport.request('GET', '/partial')).rejects.toThrow('only part');
    const stalled = transport.download('/stalled').catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(300_000);
    expect(await stalled).toMatchObject({ status: 0, message: 'The local controller did not respond within 300 seconds.' });
    expect(m.calls).toHaveLength(3);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('downloads blobs with the session', async () => {
    const m = mockFetch(() => new Response('zipdata', { status: 200 }));
    const t = new HttpTransport({ fetch: m.fetch, document, base: '/api/v1' });
    const blob = await t.download('/ca/package');
    expect(await blob.text()).toBe('zipdata');
    expect(headers(m.calls[0] as Recorded)['Accept']).toBe('*/*');
  });

  it('toApiError keeps a statusText-less message short', async () => {
    const e = await toApiError(new Response('x', { status: 500 }));
    expect(e.message).toBe('HTTP 500');
  });

  it('uses the global fetch and EventSource by default', async () => {
    const g = globalThis as unknown as { fetch: typeof fetch; EventSource: unknown };
    const origFetch = g.fetch;
    const origEs = g.EventSource;
    const seen: string[] = [];
    g.fetch = (async (u: RequestInfo | URL) => {
      seen.push(String(u));
      return json({});
    }) as typeof fetch;
    const es = eventSources();
    g.EventSource = function (this: unknown, url: string) {
      return es.factory(url);
    } as unknown;
    try {
      const t = new HttpTransport();
      await t.request('GET', '/state');
      const stop = t.subscribe(() => undefined);
      stop();
      expect(seen).toEqual(['/api/v1/state']);
      expect(es.created[0]?.url).toBe('/api/v1/events/stream');
    } finally {
      g.fetch = origFetch;
      g.EventSource = origEs;
    }
  });
});

describe('event stream', () => {
  beforeEach(() => vi.useFakeTimers());

  it('survives EventSource construction failure, ignores retired streams and cancels duplicate reconnects', () => {
    const es = eventSources();
    const factory = vi.fn(es.factory).mockImplementationOnce(() => { throw new Error('temporary failure'); });
    const transport = new HttpTransport({ eventSource: factory, reconnectMs: 1000 });
    const events: string[] = [];
    const statuses: string[] = [];
    const stop = transport.subscribe((e) => events.push(e.type), (s) => statuses.push(s));
    expect(statuses.at(-1)).toBe('reconnecting');
    vi.advanceTimersByTime(1000);
    const retired = es.created[0]!;
    retired.open();
    expect(events).toEqual(['resync']);
    retired.fail(true);
    retired.fail(true);
    vi.advanceTimersByTime(1000);
    expect(es.created).toHaveLength(2);
    retired.open();
    retired.emit('state', snapshot());
    expect(events).toEqual(['resync']);
    const current = es.created[1]!;
    current.open();
    stop();
    stop();
    current.emit('state', snapshot());
    current.open();
    current.fail(true);
    vi.advanceTimersByTime(2000);
    expect(es.created).toHaveLength(2);
    expect(events).toEqual(['resync', 'resync']);
    expect(statuses.at(-1)).toBe('closed');
  });

  it('delivers named and default events with their sequence numbers', () => {
    const es = eventSources();
    const t = new HttpTransport({ eventSource: es.factory, document });
    const got: [DomainEvent, number | null][] = [];
    const statuses: string[] = [];
    t.subscribe((e, s) => got.push([e, s]), (s) => statuses.push(s));
    const src = es.created[0];
    expect(src?.url).toBe('/api/v1/events/stream');
    src?.open();
    src?.emit('state', { type: 'state', data: snapshot() }, '41');
    src?.emit('alarm', { reason: 'bare payload' }, '42');
    src?.emit('message', { seq: 43, event: { type: 'config', data: { revision: 4 } } });
    src?.emit('metric', 'not json');
    src?.emit('message', { type: 'bogus', data: 1 });
    expect(got.map(([e, s]) => [e.type, s])).toEqual([
      ['state', 41],
      ['alarm', 42],
      ['config', 43],
    ]);
    expect(statuses).toEqual(['connecting', 'open']);
  });

  it('after the browser retries a dropped stream, emits resync once reopened', () => {
    const es = eventSources();
    const t = new HttpTransport({ eventSource: es.factory, document });
    const got: string[] = [];
    const statuses: string[] = [];
    t.subscribe((e) => got.push(e.type), (s) => statuses.push(s));
    const src = es.created[0];
    src?.open();
    src?.fail(false);
    expect(statuses.at(-1)).toBe('reconnecting');
    expect(es.created).toHaveLength(1);
    src?.open();
    expect(got).toEqual(['resync']);
    src?.open();
    expect(got).toEqual(['resync']);
  });

  it('re-creates a closed stream after the delay and resyncs; unsubscribe stops everything', () => {
    const es = eventSources();
    const t = new HttpTransport({ eventSource: es.factory, document, reconnectMs: 1000 });
    const got: string[] = [];
    const statuses: string[] = [];
    const stop = t.subscribe((e) => got.push(e.type), (s) => statuses.push(s));
    es.created[0]?.open();
    es.created[0]?.fail(true);
    expect(es.created[0]?.closed).toBe(true);
    vi.advanceTimersByTime(999);
    expect(es.created).toHaveLength(1);
    vi.advanceTimersByTime(1);
    expect(es.created).toHaveLength(2);
    expect(statuses).toEqual(['connecting', 'open', 'reconnecting', 'reconnecting']);
    es.created[1]?.open();
    expect(got).toEqual(['resync']);
    es.created[1]?.fail(true);
    stop();
    vi.advanceTimersByTime(5000);
    expect(es.created).toHaveLength(2);
    expect(statuses.at(-1)).toBe('closed');
  });

  it('works without a status handler', () => {
    const es = eventSources();
    const t = new HttpTransport({ eventSource: es.factory });
    const stop = t.subscribe(() => undefined);
    es.created[0]?.open();
    stop();
    expect(es.created[0]?.closed).toBe(true);
  });
});
