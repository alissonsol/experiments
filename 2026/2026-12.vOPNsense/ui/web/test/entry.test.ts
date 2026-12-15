// Requirements: APP-003, GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4266a738-6796-4c15-ac23-c9dc93d6189a
// Browser sign-in and entry: the one-time token is read from the URL
// fragment, removed from the address bar at once and posted on the
// operator's click (which also unlocks audio); the CSRF token of the
// session is used for mutations; without a token an existing session is
// reused; a 401 later shows the signed-out page. The entry registers the
// shared route table and tab modules.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '@vopnsense/shared/api/client';
import type { AudioEngine } from '@vopnsense/shared/audio/engine';
import { ROUTES } from '@vopnsense/shared/routes';
import { TABS } from '@vopnsense/shared/tabs/index';
import { CSRF_HEADER } from '@vopnsense/shared/transport/Transport';
import { FakeTransport, flush } from '../../shared/test/fixtures';
import { ENTRY, startWeb, type WebGlobals } from '../src/entry';
import { ADMIN_FP_META, extractOtt, signedOutPage, signIn } from '../src/login';
import { HttpTransport } from '../src/transport_http';
import { eventSources, fetchFrom, type FetchCall } from './fakes';

afterEach(() => {
  document.body.innerHTML = '';
  document.head.innerHTML = '';
});

const audio = (): AudioEngine & { unlocks: number } => {
  const a = {
    unlocks: 0,
    unlock: async () => {
      a.unlocks += 1;
      return true;
    },
    play: () => true,
  };
  return a as unknown as AudioEngine & { unlocks: number };
};

function root(): HTMLElement {
  const el = document.createElement('div');
  el.id = 'app';
  document.body.appendChild(el);
  return el;
}

function submit(el: HTMLElement): void {
  (el.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
}

describe('login', () => {
  it('extracts the one-time token from the fragment only', () => {
    expect(extractOtt('#ott=abc_DEF-123')).toBe('abc_DEF-123');
    expect(extractOtt('#/login?ott=xyz')).toBe('xyz');
    expect(extractOtt('#/monitoring/overview')).toBeNull();
    expect(extractOtt('')).toBeNull();
  });

  it('posts the token on click, clears it from the address bar and unlocks audio', async () => {
    const fake = new FakeTransport();
    const calls: FetchCall[] = [];
    const transport = new HttpTransport({ fetch: fetchFrom(fake, calls), document });
    const replaceState = vi.fn();
    const a = audio();
    const meta = document.createElement('meta');
    meta.name = ADMIN_FP_META;
    meta.content = 'AA:BB:CC';
    document.head.appendChild(meta);
    const el = root();
    const p = signIn({ api: new ApiClient(transport), transport, audio: a, root: el, location: { hash: '#ott=tok123', pathname: '/login' }, history: { replaceState }, document });
    expect(replaceState).toHaveBeenCalledWith(null, '', '/');
    expect(el.textContent).toContain('AA:BB:CC');
    const btn = el.querySelector('button') as HTMLButtonElement;
    expect(document.activeElement).toBe(btn);
    submit(el);
    expect(btn.disabled).toBe(true);
    expect(btn.getAttribute('aria-busy')).toBe('true');
    const session = await p;
    expect(session?.user).toBe('op');
    expect(a.unlocks).toBe(1);
    expect(fake.calls[0]).toMatchObject({ method: 'POST', path: '/session/login', body: { ott: 'tok123' } });
    // The token never travels in a URL.
    expect(calls.every((c) => !c.url.includes('tok123'))).toBe(true);
    // Session CSRF token is used on later mutations.
    await transport.request('POST', '/alarms/a1/ack');
    expect((calls.at(-1)?.init.headers as Record<string, string>)[CSRF_HEADER]).toBe('tok');
  });

  it('shows the signed-out page when the token is rejected', async () => {
    const fake = new FakeTransport({ 'POST /session/login': new Error('expired') });
    const transport = new HttpTransport({ fetch: fetchFrom(fake), document });
    const el = root();
    const p = signIn({ api: new ApiClient(transport), transport, audio: audio(), root: el, location: { hash: '#ott=old', pathname: '/login' }, history: { replaceState: () => undefined }, document });
    expect(el.textContent).not.toContain('Expected admin certificate');
    submit(el);
    expect(await p).toBeNull();
    expect(el.querySelector('[role="alert"]')?.textContent).toContain('The login link is invalid or expired');
    expect(el.textContent).toContain('vopnsensectl login-url');
  });

  it('reuses an existing session without a token, or shows the signed-out page', async () => {
    const fake = new FakeTransport();
    const transport = new HttpTransport({ fetch: fetchFrom(fake), document });
    const el = root();
    const deps = { api: new ApiClient(transport), transport, audio: audio(), root: el, location: { hash: '', pathname: '/' }, history: { replaceState: () => undefined }, document };
    expect((await signIn(deps))?.csrf_token).toBe('tok');
    expect(transport.csrfToken()).toBe('tok');
    fake.responses['GET /session'] = new Error('401');
    expect(await signIn(deps)).toBeNull();
    expect(el.textContent).toContain('You are not signed in.');
    signedOutPage(el, 'bye');
    expect(el.querySelector('[role="alert"]')?.textContent).toBe('bye');
  });
});

describe('web entry', () => {
  const globals = (hash: string): WebGlobals & { location: { hash: string; pathname: string } } =>
    ({ document, location: { hash, pathname: '/' }, history: { replaceState: () => undefined } }) as unknown as WebGlobals & { location: { hash: string; pathname: string } };

  it('registers the shared route table and tab modules', () => {
    expect(ENTRY.name).toBe('web');
    expect(ENTRY.routes).toBe(ROUTES);
    expect(ENTRY.tabs).toBe(TABS);
  });

  it('mounts the app for an existing session and signs out on 401', async () => {
    const fake = new FakeTransport();
    const es = eventSources();
    const el = root();
    const win = globals('');
    const app = await startWeb(win, { fetch: fetchFrom(fake), eventSource: es.factory });
    expect(app).not.toBeNull();
    expect(win.location.hash).toBe('#/monitoring/overview');
    expect(es.created).toHaveLength(1);
    await flush(40);
    expect(el.querySelectorAll('nav.tabs [role="tab"]')).toHaveLength(4);
    expect(app?.store.session.peek()?.user).toBe('op');
    fake.responses['GET /state'] = new (await import('@vopnsense/shared/transport/Transport')).ApiError(401, { code: 'unauthenticated', message: 'expired', request_id: null, issues: [], conflict: null, operation_id: null });
    await app?.store.resync(app.api).catch(() => undefined);
    expect(el.textContent).toContain('Your session has ended.');
  });

  it('keeps a deep link and uses BroadcastChannel when available', async () => {
    const fake = new FakeTransport();
    root();
    const names: string[] = [];
    class BC {
      onmessage: unknown = null;
      constructor(name: string) {
        names.push(name);
      }
      postMessage(): void {}
      close(): void {}
    }
    const win = { ...globals('#/proxy/metrics'), BroadcastChannel: BC as unknown as new (name: string) => BroadcastChannel };
    const app = await startWeb(win, { fetch: fetchFrom(fake), eventSource: eventSources().factory });
    expect(app?.current()).toEqual({ tab: 'proxy', view: 'metrics' });
    expect(names).toEqual(['vop-attention']);
    app?.dispose();
  });

  it('returns null when signed out and fails without #app', async () => {
    const fake = new FakeTransport({ 'GET /session': new Error('no session') });
    root();
    expect(await startWeb(globals(''), { fetch: fetchFrom(fake), eventSource: eventSources().factory })).toBeNull();
    document.body.innerHTML = '';
    await expect(startWeb(globals(''))).rejects.toThrow('missing #app');
  });
});
