// Requirements: GUI-001, GUI-002, APP-006, CFG-002, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4266311f-ed07-40d7-9646-fd0772209c7c
// DOM stability under the one-second clock and periodic reloads (design
// 21.1, 21.3): the focused Dismiss notification button survives clock
// ticks and other items arriving (keyboard Enter stays usable); approval
// buttons keep their pending state while a decision is in flight; loaded
// content (e.g. update selection checkboxes) is not rebuilt by ticks or
// identical reloads; resource freshness changes only on transitions.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../src/api/client';
import { WebAudioEngine, type AudioContextLike } from '../src/audio/engine';
import { approvalsPanel } from '../src/components/approvals';
import { AttentionController, attentionBanner, MUTE_MS } from '../src/components/attention';
import { Notifier } from '../src/components/notify';
import { resource, sameData } from '../src/store/resource';
import { Scope } from '../src/store/scope';
import { effect } from '../src/store/signal';
import { AppStore } from '../src/store/store';
import { keyedList, loaded } from '../src/view';
import { attentionItem, DESIRED, draftView, FakeAudioContext, FakeTransport, flush, NOW } from './fixtures';
import { click, makeCtx, mountView, settle, text, type Mounted } from './harness';

let m: Mounted | null = null;
afterEach(() => {
  m?.dispose();
  m = null;
  vi.useRealTimers();
  document.body.innerHTML = '';
});

describe('attention banner stability', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
  });

  function banner(): { store: AppStore; ctrl: AttentionController; transport: FakeTransport; b: ReturnType<typeof attentionBanner> } {
    const store = new AppStore({ now: () => Date.now() });
    const ctx = new FakeAudioContext();
    ctx.state = 'running';
    const transport = new FakeTransport();
    const ctrl = new AttentionController({
      store,
      api: new ApiClient(transport),
      audio: new WebAudioEngine(() => ctx as unknown as AudioContextLike),
      notify: new Notifier(),
    });
    ctrl.start();
    const b = attentionBanner(ctrl, store);
    document.body.appendChild(b.el);
    return { store, ctrl, transport, b };
  }

  it('keeps the focused Dismiss notification button across clock ticks and new items; Enter then acknowledges', async () => {
    const { store, ctrl, transport, b } = banner();
    store.upsertAttention(attentionItem('1'));
    const btn = b.el.querySelector('button.ack[data-id="1"]') as HTMLButtonElement;
    btn.focus();
    expect(document.activeElement).toBe(btn);
    let renders = 0;
    const heading = b.el.querySelector('h2') as HTMLElement;
    const stop = effect(() => {
      store.attention.get();
      renders += 1;
    });
    for (let i = 0; i < 5; i += 1) {
      vi.advanceTimersByTime(1000);
      store.tick();
    }
    // A second item arrives and the first one's description is refreshed.
    store.upsertAttention(attentionItem('2'));
    store.upsertAttention(attentionItem('1', { severity: 'critical' }));
    expect(btn.isConnected).toBe(true);
    expect(document.activeElement).toBe(btn);
    expect(heading.isConnected).toBe(true);
    expect(heading.textContent).toBe('Attention required (2)');
    expect(btn.closest('li')?.className).toContain('severity-critical');
    btn.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flush();
    expect(transport.callsTo('POST', '/attention/1/ack')).toHaveLength(1);
    expect(store.attention.peek().map((i) => i.id)).toEqual(['2']);
    expect(btn.isConnected).toBe(false);
    expect(renders).toBeGreaterThan(1);
    stop();
    b.dispose();
    ctrl.stop();
  });

  it('shows the mute state until it expires, without depending on clock ticks', () => {
    const { store, ctrl, b } = banner();
    store.upsertAttention(attentionItem('1'));
    const muteBtn = b.el.querySelector('button.mute') as HTMLButtonElement;
    const state = b.el.querySelector('.mute-state') as HTMLElement;
    expect(muteBtn.hidden).toBe(false);
    store.prefs.set({ uid: 1, sound: 'chime', volume_pct: 80, repeat_interval_secs: 10, muted_until: Date.now() + MUTE_MS });
    expect(muteBtn.hidden).toBe(true);
    expect(state.hidden).toBe(false);
    expect(state.textContent).toContain('critical alarms still sound');
    vi.advanceTimersByTime(MUTE_MS + 1);
    expect(muteBtn.hidden).toBe(false);
    expect(state.hidden).toBe(true);
    // An already expired mute is shown as not muted.
    store.prefs.set({ uid: 1, sound: 'chime', volume_pct: 80, repeat_interval_secs: 10, muted_until: Date.now() - 1 });
    expect(muteBtn.hidden).toBe(false);
    b.dispose();
    ctrl.stop();
  });
});

describe('approval buttons keep their pending state', () => {
  it('a tick and a reload while Approve is in flight keep the same busy button', async () => {
    let release: (v: unknown) => void = () => undefined;
    const c = makeCtx({
      'POST /approvals/:id/approve': () =>
        new Promise((r) => {
          release = r;
        }),
    });
    const el = approvalsPanel(c.ctx);
    document.body.appendChild(el);
    await settle();
    const li = el.querySelector('li[data-id="ap2"]') as HTMLElement;
    const approve = [...li.querySelectorAll('button')].find((b) => b.textContent === 'Approve') as HTMLButtonElement;
    approve.click();
    expect(approve.getAttribute('aria-busy')).toBe('true');
    expect(approve.disabled).toBe(true);
    c.store.tick();
    c.store.invalidate('approvals');
    c.store.invalidate('state');
    await settle();
    expect(approve.isConnected).toBe(true);
    expect(el.querySelector('li[data-id="ap2"] button')).toBe(approve);
    expect(approve.getAttribute('aria-busy')).toBe('true');
    // A second click while pending sends nothing.
    approve.click();
    await settle();
    expect(c.transport.callsTo('POST', '/approvals/ap2/approve')).toHaveLength(1);
    release({ decision: 'approved', operation_id: null });
    await settle();
    expect(approve.getAttribute('aria-busy')).toBeNull();
    c.scope.dispose();
  });

  it('removes decided approvals and shows the empty state', async () => {
    const c = makeCtx();
    const el = approvalsPanel(c.ctx);
    document.body.appendChild(el);
    await settle();
    expect(el.querySelectorAll('li')).toHaveLength(2);
    const ap1 = el.querySelector('li[data-id="ap1"]');
    c.transport.responses['GET /approvals'] = { approvals: [] };
    c.store.invalidate('approvals');
    await settle();
    expect(ap1?.isConnected).toBe(false);
    expect(text(el)).toContain('No pending approvals.');
    c.transport.responses['GET /approvals'] = new Error('down');
    c.scope.dispose();
  });

  it('shows "—" while approvals cannot be loaded', async () => {
    const c = makeCtx({ 'GET /approvals': new Error('down') });
    const el = approvalsPanel(c.ctx);
    await settle();
    expect(el.querySelector('span.unknown')?.getAttribute('title')).toBe('down');
    c.scope.dispose();
  });
});

describe('loaded content stability', () => {
  it('update selection checkboxes survive ticks and identical reloads', async () => {
    m = await mountView('configuration', 'updates');
    const box = m.el.querySelector('input[aria-label="Select squid"]') as HTMLInputElement;
    box.focus();
    for (let i = 0; i < 3; i += 1) m.store.tick();
    m.store.invalidate('operations');
    await settle();
    expect(box.isConnected).toBe(true);
    expect(document.activeElement).toBe(box);
  });

  it('re-renders content when the data changes and the freshness line on transitions', async () => {
    let now = 1_000_000;
    const store = new AppStore({ now: () => now });
    const scope = new Scope();
    let value = { n: 1 };
    const res = resource(scope, store, async () => value, { refreshMs: 1000 });
    const c = makeCtx();
    const el = loaded({ ...c.ctx, store, scope }, res, (v) => `n=${v.n}`, '1 s');
    await flush();
    expect(el.textContent).toContain('n=1');
    const content = el.firstElementChild?.firstChild;
    expect(el.querySelector('.freshness .badge-stale')).toBeNull();
    now += 5000;
    store.tick();
    expect(el.firstElementChild?.firstChild).toBe(content);
    expect(el.querySelector('.freshness .badge-stale')).not.toBeNull();
    value = { n: 2 };
    await res.reload();
    expect(el.textContent).toContain('n=2');
    expect(el.querySelector('.freshness .badge-stale')).toBeNull();
    scope.dispose();
    c.scope.dispose();
  });
});

describe('configuration form focus', () => {
  it('keeps the wizard input and current draft when the setup status reports another draft', async () => {
    let draft = 10;
    m = await mountView('configuration', 'setup', {
      'GET /setup/status': () => ({ step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft, activation: null, setup_mode: false, os_supported: true }),
    });
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'DNS');
    const input = m.el.querySelector<HTMLInputElement>('input[data-path="dns.local_domain"]')!;
    input.focus();
    input.value = 'still.typing';
    draft = 11;
    m.store.invalidate('operations');
    await settle();
    expect(document.activeElement).toBe(input);
    expect(input.value).toBe('still.typing');
    expect(m.ctx.config.draft.peek()?.id).toBe(10);
    expect(m.transport.callsTo('GET', '/config/drafts/11')).toHaveLength(0);
  });

  it('retains unsaved text through draft refreshes and submits exactly once on change and blur', async () => {
    m = await mountView('configuration', 'network');
    const input = m.el.querySelector<HTMLInputElement>('input[data-path="dns.local_domain"]')!;
    input.focus();
    input.value = 'home.lan';
    input.setSelectionRange(2, 5);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    m.ctx.config.draft.set(draftView(11));
    m.ctx.config.draft.set(draftView(12));
    expect(document.activeElement).toBe(input);
    expect(input.value).toBe('home.lan');
    expect([input.selectionStart, input.selectionEnd]).toEqual([2, 5]);
    expect(m.transport.callsTo('PATCH', '/config/drafts')).toHaveLength(0);
    input.dispatchEvent(new Event('change', { bubbles: true }));
    input.blur();
    await settle();
    const calls = m.transport.callsTo('PATCH', '/config/drafts');
    expect(calls).toHaveLength(1);
    expect(calls[0]?.body).toEqual({ expected: 12, patch: { dns: { local_domain: 'home.lan' } } });
  });

  it('uses the newest row data when another cell was saved mid-edit', async () => {
    m = await mountView('configuration', 'network');
    const view = (id: number, code: number) => draftView(id, {
      wan: { ...DESIRED.wan, custom_dhcp_options: [{ code, value: 'before' }] },
    });
    m.ctx.config.draft.set(view(10, 5));
    const cell = m.el.querySelector<HTMLInputElement>('input[data-path="wan.custom_dhcp_options[0].value"]')!;
    cell.focus();
    cell.value = 'after';
    cell.dispatchEvent(new Event('input', { bubbles: true }));
    m.ctx.config.draft.set(view(11, 6));
    expect(document.activeElement).toBe(cell);
    cell.blur();
    await settle();
    expect(m.transport.callsTo('PATCH', '/config/drafts/11').map((c) => c.body)).toEqual([
      { expected: 11, patch: { wan: { custom_dhcp_options: [{ code: 6, value: 'after' }] } } },
    ]);
  });

  it('follows clean selects, text and number controls by data-path, and leaves focus outside the form alone', async () => {
    m = await mountView('configuration', 'network');
    for (const path of ['interfaces.wan', 'wan.mode4', 'wan.mtu', 'dns.local_domain', 'dns.upstreams']) {
      const selector = `.config-form [data-path="${path}"]`;
      const old = m.el.querySelector<HTMLInputElement>(selector)!;
      old.focus();
      if (path === 'dns.local_domain') old.setSelectionRange(1, 2);
      m.ctx.config.draft.set(draftView(10));
      const updated = m.el.querySelector<HTMLInputElement>(selector)!;
      expect(document.activeElement, path).toBe(updated);
      if (path === 'dns.local_domain') expect([updated.selectionStart, updated.selectionEnd]).toEqual([1, 2]);
    }
    const other = document.body.appendChild(document.createElement('button'));
    other.focus();
    m.ctx.config.draft.set(draftView(11));
    expect(document.activeElement).toBe(other);
    expect(m.transport.callsTo('PATCH', '/config/drafts')).toHaveLength(0);
  });
});

describe('resource signals', () => {
  it('data changes only for different values; status only on transitions', async () => {
    let now = 0;
    const store = new AppStore({ now: () => now });
    const scope = new Scope();
    let v: unknown = { a: [1, 2] };
    let fail = false;
    const r = resource(scope, store, async () => {
      if (fail) throw new Error('down');
      return v;
    }, { refreshMs: 1000 });
    await flush();
    let dataRuns = 0;
    let statusRuns = 0;
    scope.effect(() => {
      r.data.get();
      dataRuns += 1;
    });
    scope.effect(() => {
      r.status.get();
      statusRuns += 1;
    });
    expect([dataRuns, statusRuns]).toEqual([1, 1]);
    v = { a: [1, 2] };
    await r.reload();
    expect(dataRuns).toBe(1);
    now = 500;
    store.tick();
    expect(statusRuns).toBe(1);
    now = 2500;
    store.tick();
    store.tick();
    expect(r.status.peek()).toBe('stale');
    expect(r.current().status).toBe('stale');
    expect(statusRuns).toBe(2);
    v = { a: [3] };
    await r.reload();
    expect(dataRuns).toBe(2);
    expect(r.status.peek()).toBe('fresh');
    // A failed reload keeps the value but marks it stale, even right after.
    fail = true;
    await r.reload();
    expect(r.status.peek()).toBe('stale');
    expect(r.current()).toMatchObject({ value: { a: [3] }, status: 'stale', error: 'down' });
    scope.dispose();
  });

  it('sameData compares payloads structurally', () => {
    expect(sameData({ a: 1 }, { a: 1 })).toBe(true);
    expect(sameData({ a: 1 }, { a: 2 })).toBe(false);
    expect(sameData(null, { a: 1 })).toBe(false);
    expect(sameData(1, 1)).toBe(true);
    expect(sameData('x', 'y')).toBe(false);
    const cyclic: Record<string, unknown> = {};
    cyclic['self'] = cyclic;
    expect(sameData(cyclic, { self: {} })).toBe(false);
  });
});

describe('keyedList', () => {
  it('adds, removes, re-renders changed and reorders items without touching unchanged ones', () => {
    const scope = new Scope();
    const store = new AppStore();
    const items = store.attention;
    let disposed = 0;
    const el = keyedList(
      scope,
      () => items.get(),
      (i) => i.id,
      (i, s) => {
        s.add(() => {
          disposed += 1;
        });
        return document.createElement('li').appendChild(document.createTextNode(`${i.id}:${i.severity}`)).parentElement as HTMLElement;
      },
      { class: 'k' },
    );
    items.set([attentionItem('a'), attentionItem('b')]);
    const [a, b] = [...el.children];
    expect(el.textContent).toBe('a:infob:info');
    items.set([attentionItem('b'), attentionItem('a'), attentionItem('c')]);
    expect(el.textContent).toBe('b:infoa:infoc:info');
    expect(el.children[0]).toBe(b);
    expect(el.children[1]).toBe(a);
    items.set([attentionItem('b', { severity: 'critical' }), attentionItem('c')]);
    expect(el.textContent).toBe('b:criticalc:info');
    expect(el.children[0]).not.toBe(b);
    expect(disposed).toBe(2);
    scope.dispose();
    expect(disposed).toBe(4);
  });
});
