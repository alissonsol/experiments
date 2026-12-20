// Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422d5370-08fe-4d4f-ab69-b4cb778165a3
// Audible attention alerts (design 21.3): with a fake AudioContext and fake
// timers, the sound repeats every interval until acknowledged; an
// acknowledgement in one session stops the other through the shared event
// (SSE broadcast, and BroadcastChannel in one browser); mute never hides the
// banner and never silences critical items; autoplay blocking is reported.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../src/api/client';
import { browserAudioContext, WebAudioEngine, type AudioContextLike } from '../src/audio/engine';
import { encodeWav, SOUND_CHOICES, SOUNDS, soundFileName, synthesize, TONES } from '../src/audio/tones';
import {
  AttentionController,
  attentionBanner,
  describeAttention,
  isCritical,
  MUTE_MS,
  repeatMs,
  toneFor,
  type BroadcastLike,
} from '../src/components/attention';
import { Notifier } from '../src/components/notify';
import { AppStore } from '../src/store/store';
import type { AttentionItem, DomainEvent } from '../src/generated/index';
import { attentionItem, FakeAudioContext, FakeTransport, flush, NOW, snapshot } from './fixtures';

/** In-memory BroadcastChannel shared by sessions of one browser. */
class Bus {
  members: FakeChannel[] = [];
}
class FakeChannel implements BroadcastLike {
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  constructor(private readonly bus: Bus) {
    bus.members.push(this);
  }
  postMessage(message: unknown): void {
    for (const m of this.bus.members) if (m !== this) m.onmessage?.({ data: structuredClone(message) });
  }
  close(): void {
    this.bus.members = this.bus.members.filter((m) => m !== this);
  }
}

interface Session {
  store: AppStore;
  ctx: FakeAudioContext;
  ctrl: AttentionController;
  transport: FakeTransport;
}

/** A GUI session (native or browser) with its own store and audio. */
function session(server: { broadcast(e: DomainEvent): void; sessions: Session[] }, channel: BroadcastLike | null = null): Session {
  const store = new AppStore({ now: () => Date.now() });
  const ctx = new FakeAudioContext();
  ctx.state = 'running';
  const transport = new FakeTransport({
    'POST /attention/:id/ack': (c: { path: string }) => {
      const id = c.path.split('/')[2] as string;
      // The controller records the ack and broadcasts it to every session.
      server.broadcast({ type: 'attention', data: attentionItem(id, { acknowledged_at: Date.now(), acknowledged_by: { uid: 1000, user: 'op' } }) });
      return { ok: true };
    },
  });
  const audio = new WebAudioEngine(() => ctx as unknown as AudioContextLike);
  const ctrl = new AttentionController({ store, api: new ApiClient(transport), audio, channel, notify: new Notifier() });
  ctrl.start();
  const s = { store, ctx, ctrl, transport };
  server.sessions.push(s);
  return s;
}

function server(): { broadcast(e: DomainEvent): void; sessions: Session[] } {
  const srv = {
    sessions: [] as Session[],
    broadcast(e: DomainEvent) {
      for (const s of srv.sessions) s.store.apply(e);
    },
  };
  return srv;
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
});
afterEach(() => {
  vi.useRealTimers();
  document.body.innerHTML = '';
});

describe('attention sound', () => {
  it('repeats every 10 s until acknowledged', async () => {
    const srv = server();
    const a = session(srv);
    srv.broadcast({ type: 'attention', data: attentionItem('1') });
    expect(a.ctx.started).toBe(1);
    vi.advanceTimersByTime(10_000);
    expect(a.ctx.started).toBe(2);
    vi.advanceTimersByTime(30_000);
    expect(a.ctx.started).toBe(5);
    await a.ctrl.acknowledge('1');
    expect(a.ctrl.repeating).toBe(false);
    vi.advanceTimersByTime(60_000);
    expect(a.ctx.started).toBe(5);
    expect(a.transport.callsTo('POST', '/attention/1/ack')).toHaveLength(1);
  });

  it('acknowledging in one session stops the other (shared event)', async () => {
    const srv = server();
    const native = session(srv);
    const browser = session(srv);
    srv.broadcast({ type: 'attention', data: attentionItem('7', { severity: 'critical', kind: { kind: 'critical_alarm', alarm_id: 'a1' } }) });
    vi.advanceTimersByTime(10_000);
    expect(native.ctx.started).toBe(2);
    expect(browser.ctx.started).toBe(2);
    await native.ctrl.acknowledge('7');
    expect(browser.store.attention.peek()).toHaveLength(0);
    expect(browser.ctrl.repeating).toBe(false);
    vi.advanceTimersByTime(60_000);
    expect(browser.ctx.started).toBe(2);
    expect(native.ctx.started).toBe(2);
  });

  it('stops other tabs of the same browser at once over BroadcastChannel', async () => {
    const srv = server();
    const bus = new Bus();
    const tab1 = session({ broadcast: () => undefined, sessions: srv.sessions }, new FakeChannel(bus));
    const tab2 = session({ broadcast: () => undefined, sessions: srv.sessions }, new FakeChannel(bus));
    for (const s of [tab1, tab2]) s.store.apply({ type: 'attention', data: attentionItem('9') });
    await tab1.ctrl.acknowledgeAll();
    expect(tab2.store.attention.peek()).toHaveLength(0);
    expect(tab2.ctrl.repeating).toBe(false);
    tab2.ctrl.stop();
    tab2.ctrl.stop();
  });

  it('uses the preferred interval (clamped 5–60 s), sound and volume; new items sound at once', () => {
    const srv = server();
    const a = session(srv);
    a.store.prefs.set({ uid: 1, sound: 'beep', volume_pct: 30, repeat_interval_secs: 2, muted_until: null });
    srv.broadcast({ type: 'attention', data: attentionItem('1') });
    vi.advanceTimersByTime(5000);
    expect(a.ctx.started).toBe(2);
    srv.broadcast({ type: 'attention', data: attentionItem('2') });
    expect(a.ctx.started).toBe(3);
    expect(repeatMs(1000)).toBe(60_000);
    expect(repeatMs(null)).toBe(10_000);
    expect(repeatMs(Number.NaN)).toBe(10_000);
  });

  it('mute silences repetition but not critical items, and never hides the banner', () => {
    const srv = server();
    const a = session(srv);
    a.store.prefs.set({ uid: 1, sound: 'chime', volume_pct: 80, repeat_interval_secs: 10, muted_until: Date.now() + MUTE_MS });
    const banner = attentionBanner(a.ctrl, a.store);
    document.body.appendChild(banner.el);
    srv.broadcast({ type: 'attention', data: attentionItem('1') });
    vi.advanceTimersByTime(30_000);
    expect(a.ctx.started).toBe(0);
    expect(banner.el.hidden).toBe(false);
    expect(banner.el.textContent).toContain('critical alarms still sound');
    srv.broadcast({ type: 'attention', data: attentionItem('2', { severity: 'critical' }) });
    expect(a.ctx.started).toBe(1);
    banner.dispose();
  });

  it('reports blocked audio and unlocks after a click', async () => {
    const srv = server();
    const a = session(srv);
    a.ctx.state = 'suspended';
    const banner = attentionBanner(a.ctrl, a.store);
    document.body.appendChild(banner.el);
    srv.broadcast({ type: 'attention', data: attentionItem('1') });
    expect(a.ctrl.blocked.peek()).toBe(true);
    const enable = banner.el.querySelector('button.sound-blocked') as HTMLButtonElement;
    expect(enable.textContent).toBe('Sound blocked by browser — click to enable');
    enable.click();
    await flush();
    expect(a.ctrl.blocked.peek()).toBe(false);
    expect(a.ctx.started).toBe(1);
    expect((banner.el.querySelector('button.sound-blocked') as HTMLButtonElement).hidden).toBe(true);
    banner.dispose();
  });

  it('Enter on the focused Dismiss notification button acknowledges; failures restore the item', async () => {
    const srv = server();
    const a = session(srv);
    const banner = attentionBanner(a.ctrl, a.store);
    document.body.appendChild(banner.el);
    srv.broadcast({ type: 'attention', data: attentionItem('1') });
    srv.broadcast({ type: 'attention', data: attentionItem('2', { kind: { kind: 'approval_required', approval_id: 'ap1' } }) });
    expect(banner.el.getAttribute('role')).toBe('alert');
    expect(banner.el.textContent).toContain('Dismiss all notifications');
    const btn = banner.el.querySelector('button.ack') as HTMLButtonElement;
    btn.focus();
    btn.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flush();
    expect(a.store.attention.peek().map((i) => i.id)).toEqual(['2']);
    a.transport.responses['POST /attention/:id/ack'] = new Error('denied');
    (banner.el.querySelector('button.ack') as HTMLButtonElement).click();
    await flush();
    expect(a.store.attention.peek().map((i) => i.id)).toEqual(['2']);
    a.transport.responses['POST /attention/ack-all'] = new Error('denied');
    await a.ctrl.acknowledgeAll();
    expect(a.store.attention.peek()).toHaveLength(1);
    const mute = [...banner.el.querySelectorAll('button')].find((b) => b.textContent === 'Mute repetition for 1 h') as HTMLButtonElement;
    mute.click();
    await flush();
    expect(a.store.prefs.peek()?.muted_until).toBe(Date.now() + MUTE_MS);
    a.transport.responses['PUT /attention/preferences'] = new Error('x');
    await a.ctrl.muteForHour();
    a.store.attention.set([]);
    expect(banner.el.hidden).toBe(true);
    a.ctrl.soundNow();
    banner.dispose();
  });
});

describe('attention helpers', () => {
  it('chooses tones and describes items', () => {
    const ok = attentionItem('1');
    const failed: AttentionItem = attentionItem('2', { kind: { kind: 'operation_completed', operation_id: 'op1', outcome: 'failed' } });
    const crit: AttentionItem = attentionItem('3', { kind: { kind: 'critical_alarm', alarm_id: 'a1' } });
    expect(toneFor([ok])).toBe('success');
    expect(toneFor([ok, failed])).toBe('alert');
    expect(isCritical(crit)).toBe(true);
    const store = new AppStore({ now: () => NOW });
    store.setSnapshot(snapshot());
    store.upsertOperation({ operation_id: 'op1', kind: 'config.apply', state: 'failed', progress_pct: 100, step: null, message: null, ts: NOW });
    expect(describeAttention(failed, store)).toBe('Config apply: failed');
    expect(describeAttention(ok, store)).toBe('Operation op-1: succeeded');
    expect(describeAttention(crit, store)).toBe('Critical alarm: VM restart limit reached');
    expect(describeAttention(attentionItem('4', { kind: { kind: 'critical_alarm', alarm_id: 'zz' } }), store)).toBe('Critical alarm: zz');
    expect(describeAttention(attentionItem('5', { kind: { kind: 'approval_required', approval_id: 'p' } }), store)).toContain('Approval required');
  });
});

describe('audio', () => {
  it('synthesises every tone and encodes WAV', () => {
    for (const c of SOUND_CHOICES) {
      for (const t of TONES) {
        const s = synthesize(SOUNDS[c][t], 8000);
        expect(s.length).toBeGreaterThan(100);
        expect(Math.max(...s.map(Math.abs))).toBeLessThanOrEqual(0.8);
        expect(soundFileName(c, t)).toBe(`${c}-${t}.wav`);
      }
    }
    const wav = encodeWav(new Float32Array([0, 1, -2]), 8000);
    expect(String.fromCharCode(...wav.slice(0, 4))).toBe('RIFF');
    expect(wav.length).toBe(44 + 6);
    expect(new DataView(wav.buffer).getInt16(46, true)).toBe(32767);
    expect(new DataView(wav.buffer).getInt16(48, true)).toBe(-32767);
  });

  it('engine unlocks, caches buffers and reports missing audio', async () => {
    const ctx = new FakeAudioContext();
    const e = new WebAudioEngine(() => ctx as unknown as AudioContextLike);
    expect(e.play('success', 'chime', 50)).toBe(false);
    expect(e.blocked).toBe(true);
    ctx.resumeWorks = false;
    expect(await e.unlock()).toBe(false);
    ctx.resumeWorks = true;
    expect(await e.unlock()).toBe(true);
    expect(e.play('alert', 'bell', 150)).toBe(true);
    expect(e.play('alert', 'bell', -1)).toBe(true);
    expect(ctx.started).toBe(2);
    const none = new WebAudioEngine(() => null);
    expect(await none.unlock()).toBe(false);
    expect(none.play('success', 'beep', 1)).toBe(false);
    const throwing = new WebAudioEngine(() => {
      throw new Error('no audio');
    });
    expect(await throwing.unlock()).toBe(false);
    const rejecting = { ...new FakeAudioContext(), state: 'suspended', resume: () => Promise.reject(new Error('x')) };
    expect(await new WebAudioEngine(() => rejecting as unknown as AudioContextLike).unlock()).toBe(false);
    expect(browserAudioContext()).toBeNull();
    (globalThis as Record<string, unknown>)['AudioContext'] = FakeAudioContext;
    expect(browserAudioContext()).toBeInstanceOf(FakeAudioContext);
    delete (globalThis as Record<string, unknown>)['AudioContext'];
  });
});
