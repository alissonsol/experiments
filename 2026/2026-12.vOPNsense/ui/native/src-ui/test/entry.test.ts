// Requirements: GUI-001, GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42574111-617a-474c-b3de-a451218ac457
// Native entry: registers exactly the browser entry's route table and tab
// modules (parity, GUI-001), mounts the shared application after the
// peer-credential session check, and shows a clear page (with retry) when
// the desktop user is not authorized or the controller is unreachable.
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AudioEngine } from '@vopnsense/shared/audio/engine';
import type { HttpMethod } from '@vopnsense/shared/generated/index';
import { ROUTES } from '@vopnsense/shared/routes';
import { TABS } from '@vopnsense/shared/tabs/index';
import { ApiError } from '@vopnsense/shared/transport/Transport';
import { FakeTransport, flush } from '../../../shared/test/fixtures';
import { ENTRY as WEB_ENTRY } from '../../../web/src/entry';
import { ENTRY, messagePage, sessionFailureMessage, startNative, type NativeGlobals } from '../entry';
import type { BridgeRequest } from '../transport_tauri';

afterEach(() => {
  document.body.innerHTML = '';
});

const audio = (): AudioEngine => ({ unlock: async () => true, play: () => true }) as unknown as AudioEngine;

function root(): HTMLElement {
  const el = document.createElement('div');
  el.id = 'app';
  document.body.appendChild(el);
  return el;
}

/** `invoke('api')` answering from the shared fake transport's fixtures. */
function invokeFrom(fake: FakeTransport, calls: BridgeRequest[] = []): <T>(cmd: string, args?: Record<string, unknown>) => Promise<T> {
  return async <T>(cmd: string, args?: Record<string, unknown>): Promise<T> => {
    expect(cmd).toBe('api');
    const req = args?.['request'] as BridgeRequest;
    calls.push(req);
    const path = req.path.replace(/^\/api\/v1/, '');
    try {
      const body = await fake.request(req.method as HttpMethod, path, req.body ?? undefined);
      return { status: 200, body: body ?? null } as T;
    } catch (e) {
      if (e instanceof ApiError) return { status: e.status, body: e.body } as T;
      throw { status: 500, body: null, message: String(e) };
    }
  };
}

const listen = async (): Promise<() => void> => () => undefined;
const emit = async (): Promise<void> => undefined;

describe('native entry', () => {
  it('registers the same route table and tab modules as the browser entry', () => {
    expect(ENTRY.name).toBe('native');
    expect(ENTRY.routes).toBe(ROUTES);
    expect(ENTRY.tabs).toBe(TABS);
    expect(ENTRY.routes).toBe(WEB_ENTRY.routes);
    expect(ENTRY.tabs).toBe(WEB_ENTRY.tabs);
    expect(Object.isFrozen(ENTRY)).toBe(true);
  });

  it('mounts the four tabs after the session check, over the bridge only', async () => {
    const fake = new FakeTransport();
    const calls: BridgeRequest[] = [];
    const el = root();
    const win: NativeGlobals = { document, location: { hash: '' } };
    const app = await startNative(win, { invoke: invokeFrom(fake, calls), listen, emit, audio: audio() });
    expect(app).not.toBeNull();
    expect(win.location.hash).toBe('#/monitoring/overview');
    await flush(40);
    expect(el.querySelectorAll('nav.tabs [role="tab"]')).toHaveLength(4);
    expect([...el.querySelectorAll('nav.tabs [role="tab"]')].map((a) => a.textContent)).toEqual(['Monitoring', 'Configuration', 'Filtering', 'Proxy']);
    expect(app?.store.session.peek()?.user).toBe('op');
    expect(calls[0]).toEqual({ method: 'GET', path: '/api/v1/session', body: null, binary: false });
    expect(calls.every((c) => c.path.startsWith('/api/v1/'))).toBe(true);
    app?.dispose();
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
    const win: NativeGlobals = { document, location: { hash: '#/filtering/rules' }, BroadcastChannel: BC as unknown as new (name: string) => BroadcastChannel };
    const app = await startNative(win, { invoke: invokeFrom(fake), listen, emit, audio: audio() });
    expect(app?.current()).toEqual({ tab: 'filtering', view: 'rules' });
    expect(names).toEqual(['vop-attention']);
    app?.dispose();
  });

  it('uses the default Web Audio engine when none is injected', async () => {
    const fake = new FakeTransport();
    root();
    const app = await startNative({ document, location: { hash: '#/proxy/metrics' } }, { invoke: invokeFrom(fake), listen, emit });
    expect(app).not.toBeNull();
    app?.dispose();
  });

  it('shows the not-authorized page when the controller rejects the peer', async () => {
    const forbidden = new ApiError(403, { code: 'forbidden', message: 'not in vopnsense-admin', request_id: null, issues: [], conflict: null, operation_id: null });
    const fake = new FakeTransport({ 'GET /session': forbidden });
    const el = root();
    expect(await startNative({ document, location: { hash: '' } }, { invoke: invokeFrom(fake), listen, emit, audio: audio() })).toBeNull();
    expect(el.querySelector('[role="alert"]')?.textContent).toContain('vopnsense-admin');
  });

  it('signs out to the not-authorized page on a later 401', async () => {
    const fake = new FakeTransport();
    const el = root();
    const app = await startNative({ document, location: { hash: '' } }, { invoke: invokeFrom(fake), listen, emit, audio: audio() });
    await flush(40);
    fake.responses['GET /state'] = new ApiError(401, { code: 'unauthenticated', message: 'gone', request_id: null, issues: [], conflict: null, operation_id: null });
    await app?.store.resync(app.api).catch(() => undefined);
    expect(el.querySelector('[role="alert"]')?.textContent).toContain('not authorized');
  });

  it('stays open when the controller refuses one approval', async () => {
    const fake = new FakeTransport({ 'POST /vm/stop': new ApiError(403, { code: 'approval_invalid', message: 'approval expired', request_id: null, issues: [], conflict: null, operation_id: null }) });
    const el = root();
    const app = await startNative({ document, location: { hash: '' } }, { invoke: invokeFrom(fake), listen, emit, audio: audio() });
    await flush(40);
    await expect(app?.api.vmAction('stop', { confirmation: null })).rejects.toThrow('approval expired');
    expect(el.textContent).not.toContain('not authorized');
    expect(sessionFailureMessage(new ApiError(403, { code: 'approval_invalid', message: 'approval expired', request_id: null, issues: [], conflict: null, operation_id: null }))).toContain('approval expired');
    expect(sessionFailureMessage(new ApiError(403, null))).toContain('not authorized');
    app?.dispose();
  });

  it('shows the unreachable page with a working retry', async () => {
    const el = root();
    let up = false;
    const fake = new FakeTransport();
    const invoke = async <T>(cmd: string, args?: Record<string, unknown>): Promise<T> => {
      if (!up) throw { status: 0, body: null, message: 'controller unreachable: connection refused' };
      return invokeFrom(fake)<T>(cmd, args);
    };
    const win: NativeGlobals = { document, location: { hash: '' } };
    expect(await startNative(win, { invoke, listen, emit, audio: audio() })).toBeNull();
    expect(el.querySelector('[role="alert"]')?.textContent).toContain('not reachable');
    up = true;
    (el.querySelector('button') as HTMLButtonElement).click();
    await flush(40);
    expect(el.querySelectorAll('nav.tabs [role="tab"]')).toHaveLength(4);
  });

  it('fails without #app', async () => {
    await expect(startNative({ document, location: { hash: '' } }, { invoke: vi.fn(), listen, emit })).rejects.toThrow('missing #app');
  });
});

describe('message helpers', () => {
  it('maps session failures to operator guidance', () => {
    expect(sessionFailureMessage(new ApiError(401, null))).toContain('vopnsense-admin');
    expect(sessionFailureMessage(new ApiError(0, null))).toContain('./run.sh');
    expect(sessionFailureMessage(new ApiError(500, null, 'boom'))).toContain('boom');
    expect(sessionFailureMessage('weird')).toContain('weird');
  });

  it('renders a page without a retry button', () => {
    const el = root();
    messagePage(el, 'hello');
    expect(el.querySelector('button')).toBeNull();
    expect(el.textContent).toContain('hello');
  });
});
