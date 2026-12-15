// Requirements: GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42374d07-1fda-4943-9521-7ca84db7b8d0
// Browser fakes for the web entry tests: a scriptable EventSource and a
// `fetch` that answers from the shared fake transport's fixtures.
import type { HttpMethod } from '@vopnsense/shared/generated/index';
import { ApiError } from '@vopnsense/shared/transport/Transport';
import type { FakeTransport } from '../../shared/test/fixtures';
import type { EventSourceLike } from '../src/transport_http';

/** Scriptable EventSource. */
export class FakeEventSource implements EventSourceLike {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSED = 2;
  readyState = FakeEventSource.CONNECTING;
  onopen: ((ev: Event) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  closed = false;
  private readonly listeners = new Map<string, ((ev: MessageEvent) => void)[]>();

  constructor(readonly url: string) {}

  addEventListener(type: string, listener: (ev: MessageEvent) => void): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }

  close(): void {
    this.closed = true;
    this.readyState = FakeEventSource.CLOSED;
  }

  open(): void {
    this.readyState = FakeEventSource.OPEN;
    this.onopen?.(new Event('open'));
  }

  /** Connection error; `closed` means the browser gave up (no auto-retry). */
  fail(closed: boolean): void {
    this.readyState = closed ? FakeEventSource.CLOSED : FakeEventSource.CONNECTING;
    this.onerror?.(new Event('error'));
  }

  emit(type: string, data: unknown, lastEventId = ''): void {
    const ev = new MessageEvent(type, { data: typeof data === 'string' ? data : JSON.stringify(data), lastEventId });
    for (const l of this.listeners.get(type) ?? []) l(ev);
  }
}

/** Factory recording every created source. */
export function eventSources(): { factory: (url: string) => FakeEventSource; created: FakeEventSource[] } {
  const created: FakeEventSource[] = [];
  return {
    created,
    factory: (url) => {
      const es = new FakeEventSource(url);
      created.push(es);
      return es;
    },
  };
}

/** A recorded fetch call. */
export interface FetchCall {
  readonly url: string;
  readonly init: RequestInit;
}

/** `fetch` answering from a fake transport's fixtures. */
export function fetchFrom(fake: FakeTransport, calls: FetchCall[] = []): typeof fetch {
  return (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    calls.push({ url, init });
    const path = url.replace(/^\/api\/v1/, '');
    const method = (init.method ?? 'GET') as HttpMethod;
    try {
      const body = await fake.request(method, path, typeof init.body === 'string' ? JSON.parse(init.body) : undefined);
      return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
    } catch (e) {
      if (e instanceof ApiError) return new Response(JSON.stringify(e.body), { status: e.status });
      return new Response('boom', { status: 500 });
    }
  }) as typeof fetch;
}
