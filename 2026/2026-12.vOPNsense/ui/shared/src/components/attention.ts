// Requirements: GUI-001, GUI-002, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c69208-a2e7-4aa2-9ee1-565c540db614
// Audible attention alerts (design 21.3, D11). While any unacknowledged
// attention item exists, every open GUI session plays a sound immediately
// and repeats it every 10 s (configurable 5–60 s) and shows a persistent
// banner with a Dismiss notification button. Dismissal is shared: the
// controller broadcasts it on the event stream (and sessions of the same
// browser are told at once over a BroadcastChannel), so every GUI stops.
// A 1 h mute silences repetition but never hides the banner, and critical
// items always sound.
import type { ApiClient } from '../api/client';
import { h } from '../dom';
import { fmtTs, humanize } from '../format';
import type { AttentionItem, Tone } from '../generated/index';
import type { AudioEngine } from '../audio/engine';
import { effect, signal, type Cleanup, type Signal } from '../store/signal';
import type { AppStore } from '../store/store';
import type { Notifier } from './notify';

/** Default repeat interval (s). */
export const DEFAULT_REPEAT_SECS = 10;
/** Allowed repeat interval range (s). */
export const MIN_REPEAT_SECS = 5;
export const MAX_REPEAT_SECS = 60;
/** Mute duration (ms). */
export const MUTE_MS = 3_600_000;
/** BroadcastChannel name shared by sessions of one browser profile. */
export const ATTENTION_CHANNEL = 'vop-attention';

/** The subset of `BroadcastChannel` used. */
export interface BroadcastLike {
  postMessage(message: unknown): void;
  onmessage: ((ev: { data: unknown }) => void) | null;
  close(): void;
}

/** Dependencies of the controller. */
export interface AttentionDeps {
  readonly store: AppStore;
  readonly api: ApiClient;
  readonly audio: AudioEngine;
  readonly channel?: BroadcastLike | null;
  readonly notify?: Notifier;
}

/** True for items that always sound, even when muted. */
export function isCritical(i: AttentionItem): boolean {
  return i.severity === 'critical' || i.kind.kind === 'critical_alarm';
}

/** Tone for a set of items: alert for failures and critical items. */
export function toneFor(items: readonly AttentionItem[]): Tone {
  const bad = items.some(
    (i) => isCritical(i) || (i.kind.kind === 'operation_completed' && i.kind.outcome !== 'succeeded'),
  );
  return bad ? 'alert' : 'success';
}

/** Repeat interval in ms from the preference (clamped). */
export function repeatMs(secs: number | null | undefined): number {
  const s = typeof secs === 'number' && Number.isFinite(secs) ? secs : DEFAULT_REPEAT_SECS;
  return Math.min(MAX_REPEAT_SECS, Math.max(MIN_REPEAT_SECS, s)) * 1000;
}

function isAckMessage(d: unknown): d is { type: 'ack'; ids: string[] } {
  return typeof d === 'object' && d !== null && (d as { type?: unknown }).type === 'ack' && Array.isArray((d as { ids?: unknown }).ids);
}

/** Drives sound repetition and acknowledgement. */
export class AttentionController {
  /** True when the browser blocks audio (banner offers to enable). */
  readonly blocked: Signal<boolean> = signal(false);
  /** Number of sounds played (diagnostics and tests). */
  played = 0;
  private timer: ReturnType<typeof setInterval> | null = null;
  private timerMs = 0;
  private known = new Set<string>();
  private stopEffect: Cleanup | null = null;

  constructor(private readonly deps: AttentionDeps) {}

  /** Starts watching the store. */
  start(): void {
    if (this.stopEffect) return;
    if (this.deps.channel) {
      this.deps.channel.onmessage = (ev) => {
        if (isAckMessage(ev.data)) for (const id of ev.data.ids) this.deps.store.removeAttention(id);
      };
    }
    this.stopEffect = effect(() => {
      const items = this.deps.store.attention.get();
      const prefs = this.deps.store.prefs.get();
      this.evaluate(items, repeatMs(prefs?.repeat_interval_secs));
    });
  }

  /** Stops sounds and listeners. */
  stop(): void {
    this.stopEffect?.();
    this.stopEffect = null;
    this.clearTimer();
    if (this.deps.channel) this.deps.channel.onmessage = null;
  }

  /** True while a repetition timer runs. */
  get repeating(): boolean {
    return this.timer !== null;
  }

  private clearTimer(): void {
    if (this.timer !== null) clearInterval(this.timer);
    this.timer = null;
  }

  private evaluate(items: readonly AttentionItem[], interval: number): void {
    if (items.length === 0) {
      this.clearTimer();
      this.known = new Set();
      return;
    }
    const ids = new Set(items.map((i) => i.id));
    const fresh = [...ids].some((id) => !this.known.has(id));
    this.known = ids;
    if (this.timer === null || fresh || interval !== this.timerMs) {
      this.clearTimer();
      this.soundNow();
      this.timerMs = interval;
      this.timer = setInterval(() => this.soundNow(), interval);
    }
  }

  /** Muted (non-critical repetition) at the store clock. */
  muted(): boolean {
    const until = this.deps.store.prefs.peek()?.muted_until ?? null;
    return until !== null && until > this.deps.store.now();
  }

  /** Plays once if anything is pending and not muted (critical always sounds). */
  soundNow(): void {
    const items = this.deps.store.attention.peek();
    if (items.length === 0) {
      this.clearTimer();
      return;
    }
    if (this.muted() && !items.some(isCritical)) return;
    const prefs = this.deps.store.prefs.peek();
    const ok = this.deps.audio.play(toneFor(items), prefs?.sound ?? 'chime', prefs?.volume_pct ?? 80);
    if (ok) this.played += 1;
    this.blocked.set(!ok);
  }

  /** Acknowledges one item (optimistically; restored if the API refuses). */
  async acknowledge(id: string): Promise<void> {
    const item = this.deps.store.attention.peek().find((i) => i.id === id);
    this.deps.store.removeAttention(id);
    this.deps.channel?.postMessage({ type: 'ack', ids: [id] });
    try {
      await this.deps.api.ackAttention(id);
    } catch (e) {
      if (item) this.deps.store.upsertAttention(item);
      this.deps.notify?.error(e);
    }
  }

  /** Acknowledges every pending item. */
  async acknowledgeAll(): Promise<void> {
    const items = this.deps.store.attention.peek();
    this.deps.store.attention.set([]);
    this.deps.channel?.postMessage({ type: 'ack', ids: items.map((i) => i.id) });
    try {
      await this.deps.api.ackAllAttention();
    } catch (e) {
      for (const i of items) this.deps.store.upsertAttention(i);
      this.deps.notify?.error(e);
    }
  }

  /** Mutes non-critical repetition for one hour. */
  async muteForHour(): Promise<void> {
    const prefs = this.deps.store.prefs.peek();
    try {
      const next = await this.deps.api.setAttentionPrefs({
        sound: prefs?.sound ?? 'chime',
        volume_pct: prefs?.volume_pct ?? 80,
        repeat_interval_secs: prefs?.repeat_interval_secs ?? DEFAULT_REPEAT_SECS,
        muted_until: this.deps.store.now() + MUTE_MS,
      });
      this.deps.store.prefs.set(next);
    } catch (e) {
      this.deps.notify?.error(e);
    }
  }

  /** Enables audio after a click (autoplay unlock) and plays if pending. */
  async enableSound(): Promise<void> {
    const ok = await this.deps.audio.unlock();
    this.blocked.set(!ok);
    if (ok && this.deps.store.attention.peek().length > 0) this.soundNow();
  }
}

/** Description of an attention item. */
export function describeAttention(i: AttentionItem, store: AppStore): string {
  switch (i.kind.kind) {
    case 'operation_completed': {
      const op = store.operations.peek().get(i.kind.operation_id);
      const what = op ? humanize(op.kind.replace(/\./g, ' ')) : `Operation ${i.kind.operation_id}`;
      return `${what}: ${i.kind.outcome.replace('_', ' ')}`;
    }
    case 'critical_alarm': {
      const id = i.kind.alarm_id;
      const alarm = store.snapshot.peek().value?.alarms.find((a) => a.id === id);
      return `Critical alarm: ${alarm ? alarm.message : id}`;
    }
    case 'approval_required':
      return `Approval required (${i.kind.approval_id}). Decide in Pending approvals. Dismissing this notification leaves the request pending.`;
  }
}

/**
 * True while repetition is muted. Changes only at the transitions (a new
 * `muted_until`, and its expiry through a timer), never on clock ticks.
 */
function mutedSignal(store: AppStore): { muted: Signal<boolean>; dispose: Cleanup } {
  const muted = signal(false);
  const dispose = effect(() => {
    const until = store.prefs.get()?.muted_until ?? null;
    const left = until === null ? 0 : until - store.now();
    muted.set(left > 0);
    if (left <= 0) return;
    const t = setTimeout(() => muted.set(false), left);
    return () => clearTimeout(t);
  });
  return { muted, dispose };
}

/**
 * The persistent attention banner. Items are keyed by id and kept in place,
 * so the focused Dismiss notification button survives updates of other items, clock
 * ticks and preference changes (keyboard Enter stays usable, and screen
 * readers announce only real changes).
 */
export function attentionBanner(ctrl: AttentionController, store: AppStore): { el: HTMLElement; dispose: Cleanup } {
  const title = h('h2', null);
  const list = h('ul', null);
  const ackAll = h('button', { type: 'button', class: 'ack-all', hidden: true, onclick: () => void ctrl.acknowledgeAll() }, 'Dismiss all notifications');
  const muteBtn = h('button', { type: 'button', class: 'mute', onclick: () => void ctrl.muteForHour() }, 'Mute repetition for 1 h');
  const muteText = h('span', { class: 'muted mute-state', hidden: true });
  const enable = h(
    'button',
    { type: 'button', class: 'sound-blocked', hidden: true, onclick: () => void ctrl.enableSound() },
    'Sound blocked by browser — click to enable',
  );
  const el = h(
    'section',
    { class: 'attention', role: 'alert', 'aria-live': 'assertive', hidden: true },
    title,
    list,
    h('div', { class: 'attention-actions' }, ackAll, muteBtn, muteText, enable),
  );
  const rows = new Map<string, { li: HTMLElement; text: HTMLElement }>();
  const ackButton = (id: string): HTMLButtonElement => {
    const b = h('button', { type: 'button', class: 'ack', dataset: { id } }, 'Dismiss notification');
    b.addEventListener('click', () => void ctrl.acknowledge(id));
    b.addEventListener('keydown', (ev: KeyboardEvent) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        void ctrl.acknowledge(id);
      }
    });
    return b;
  };
  const stopItems = effect(() => {
    const items = store.attention.get();
    el.hidden = items.length === 0;
    const wanted = new Set(items.map((i) => i.id));
    for (const [id, r] of rows) {
      if (!wanted.has(id)) {
        r.li.remove();
        rows.delete(id);
      }
    }
    for (const i of items) {
      const desc = describeAttention(i, store);
      const r = rows.get(i.id);
      if (r) {
        r.li.className = `attention-item severity-${i.severity}`;
        if (r.text.textContent !== desc) r.text.textContent = desc;
        continue;
      }
      const text = h('span', { class: 'attention-text' }, desc);
      const li = h(
        'li',
        { class: `attention-item severity-${i.severity}`, dataset: { id: i.id } },
        text,
        h('span', { class: 'muted' }, ` · ${fmtTs(i.created_at) ?? ''}`),
        ackButton(i.id),
      );
      list.appendChild(li);
      rows.set(i.id, { li, text });
    }
    const heading = `Attention required (${items.length})`;
    if (title.textContent !== heading) title.textContent = heading;
    ackAll.hidden = items.length <= 1;
  });
  const mute = mutedSignal(store);
  const stopMute = effect(() => {
    const muted = mute.muted.get();
    const until = store.prefs.get()?.muted_until ?? null;
    muteBtn.hidden = muted;
    muteText.hidden = !muted;
    muteText.textContent = muted ? `Repetition muted until ${fmtTs(until) ?? ''} (critical alarms still sound)` : '';
  });
  const stopBlocked = effect(() => {
    enable.hidden = !ctrl.blocked.get();
  });
  const dispose: Cleanup = () => {
    stopItems();
    stopMute();
    mute.dispose();
    stopBlocked();
  };
  return { el, dispose };
}
