// Requirements: GUI-001, GUI-002, APP-006
// Audible attention alerts (design 21.3, D11). While any unacknowledged
// attention item exists, every open GUI session plays a sound immediately
// and repeats it every 10 s (configurable 5–60 s) and shows a persistent
// banner with an Acknowledge button. Acknowledgement is shared: the
// controller broadcasts it on the event stream (and sessions of the same
// browser are told at once over a BroadcastChannel), so every GUI stops.
// A 1 h mute silences repetition but never hides the banner, and critical
// items always sound.
import type { ApiClient } from '../api/client';
import { h, replace } from '../dom';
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
      return `Approval required (${i.kind.approval_id})`;
  }
}

/** The persistent attention banner. */
export function attentionBanner(ctrl: AttentionController, store: AppStore): { el: HTMLElement; dispose: Cleanup } {
  const el = h('section', { class: 'attention', role: 'alert', 'aria-live': 'assertive', hidden: true });
  const dispose = effect(() => {
    const items = store.attention.get();
    const blocked = ctrl.blocked.get();
    const prefs = store.prefs.get();
    store.clock.get();
    if (items.length === 0) {
      el.hidden = true;
      replace(el);
      return;
    }
    el.hidden = false;
    const muted = ctrl.muted();
    const ackButton = (item: AttentionItem): HTMLButtonElement => {
      const b = h('button', { type: 'button', class: 'primary ack', dataset: { id: item.id } }, 'Acknowledge');
      b.addEventListener('click', () => void ctrl.acknowledge(item.id));
      b.addEventListener('keydown', (ev: KeyboardEvent) => {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          void ctrl.acknowledge(item.id);
        }
      });
      return b;
    };
    replace(
      el,
      h('h2', null, `Attention required (${items.length})`),
      h(
        'ul',
        null,
        items.map((i) =>
          h(
            'li',
            { class: `attention-item severity-${i.severity}` },
            h('span', { class: 'attention-text' }, describeAttention(i, store)),
            h('span', { class: 'muted' }, ` · ${fmtTs(i.created_at) ?? ''}`),
            ackButton(i),
          ),
        ),
      ),
      h(
        'div',
        { class: 'attention-actions' },
        items.length > 1 ? h('button', { type: 'button', onclick: () => void ctrl.acknowledgeAll() }, 'Acknowledge all') : null,
        muted
          ? h('span', { class: 'muted' }, `Repetition muted until ${fmtTs(prefs?.muted_until ?? null) ?? ''} (critical alarms still sound)`)
          : h('button', { type: 'button', onclick: () => void ctrl.muteForHour() }, 'Mute repetition for 1 h'),
        blocked
          ? h('button', { type: 'button', class: 'sound-blocked', onclick: () => void ctrl.enableSound() }, 'Sound blocked by browser — click to enable')
          : null,
      ),
    );
  });
  return { el, dispose };
}
