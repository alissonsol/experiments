// Requirements: GUI-001, GUI-002, APP-006, MON-001, LOG-003, LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421eb558-005c-4b77-a1f7-00df0c5a5c2b
// Application store (design 21.1): the state snapshot, live entities fed by
// the SSE stream (operations, attention items, metrics, security events,
// proxy transactions) and invalidation counters that views use to reload
// their queries. A `resync` event (or a reconnect) reloads the snapshot.
import type {
  Alarm,
  AttentionItem,
  Capability,
  DomainEvent,
  MetricSample,
  OperationProgress,
  ProxyTransaction,
  SecurityEvent,
  SessionInfo,
  StateSnapshot,
  UserAttentionPrefs,
} from '../generated/index';
import type { ApiClient } from '../api/client';
import { METRIC_LABELS } from '../generated/constants';
import type { ConnectionStatus } from '../transport/Transport';
import { tracked, unavailable, type Tracked } from './freshness';
import { batch, signal, type Signal } from './signal';
import { timeDisplay, type TimeDisplay } from '../time';

/** Keys of invalidation counters (bumped by events and resyncs). */
export type Topic = 'config' | 'clients' | 'cache' | 'operations' | 'filtering' | 'proxy' | 'state' | 'approvals';

const ALL_TOPICS: readonly Topic[] = ['config', 'clients', 'cache', 'operations', 'filtering', 'proxy', 'state', 'approvals'];

/** One metric series (latest sample plus a short history for sparklines). */
export interface MetricSeries {
  readonly latest: MetricSample;
  readonly history: readonly (number | null)[];
}

/** Store options. */
export interface StoreOptions {
  /** Clock (UTC ms). */
  now?: () => number;
  /** Samples kept per metric series. */
  metricHistory?: number;
  /** Live security events / proxy transactions kept. */
  liveBuffer?: number;
  /** Completed operations kept. */
  operationsKept?: number;
}

/** Identity of a metric series: name plus sorted labels. */
export function metricKey(name: string, labels: Record<string, string> = {}): string {
  const l = Object.keys(labels)
    .sort()
    .map((k) => `${k}=${labels[k]}`)
    .join(',');
  return l ? `${name}{${l}}` : name;
}

/**
 * The labels that tell series of one metric apart: all but `host`. The
 * controller's host sampler (vop-telemetry) puts `host` on every `host.*`
 * and `nic.*` sample, with the same value on an appliance (one host), so
 * views name a series by its other labels (`{}`, `{ sensor }`,
 * `{ iface }`, `{ path }`).
 */
export function seriesLabels(labels: Record<string, string>): Record<string, string> {
  if (!(METRIC_LABELS.host in labels)) return labels;
  return Object.fromEntries(Object.entries(labels).filter(([k]) => k !== METRIC_LABELS.host));
}

/** Store key of a series: {@link metricKey} of its {@link seriesLabels}. */
export function seriesKey(name: string, labels: Record<string, string> = {}): string {
  return metricKey(name, seriesLabels(labels));
}

const TERMINAL = new Set(['succeeded', 'failed', 'rolled_back', 'cancelled']);

/** The shared GUI store. */
export class AppStore {
  readonly now: () => number;
  /** Wall clock, ticked by the app every second (drives freshness). */
  readonly clock: Signal<number>;
  /** Current state snapshot. */
  readonly snapshot: Signal<Tracked<StateSnapshot>>;
  /** Event stream connection. */
  readonly connection: Signal<ConnectionStatus>;
  /** Authenticated session. */
  readonly session: Signal<SessionInfo | null>;
  /** Operations by id (latest progress). */
  readonly operations: Signal<ReadonlyMap<string, OperationProgress>>;
  /** Unacknowledged attention items (D11). */
  readonly attention: Signal<readonly AttentionItem[]>;
  /** The operator's attention preferences. */
  readonly prefs: Signal<UserAttentionPrefs | null>;
  /** Metric series by {@link seriesKey}. */
  readonly metrics: Signal<ReadonlyMap<string, MetricSeries>>;
  /** Live security events, newest first. */
  readonly securityEvents: Signal<readonly SecurityEvent[]>;
  /** Live proxy transactions, newest first. */
  readonly proxyTx: Signal<readonly ProxyTransaction[]>;
  /** Invalidation counters per topic. */
  readonly topics: Record<Topic, Signal<number>>;
  /** Number of resyncs performed. */
  readonly resyncs: Signal<number>;
  /** Display time-zone preference (LOG-001; host by default, UTC selectable). */
  readonly time: Signal<TimeDisplay> = timeDisplay;
  /** Last SSE sequence number seen. */
  lastSeq: number | null = null;

  private readonly historyLen: number;
  private readonly liveLen: number;
  private readonly opsKept: number;

  constructor(opts: StoreOptions = {}) {
    this.now = opts.now ?? (() => Date.now());
    this.historyLen = opts.metricHistory ?? 60;
    this.liveLen = opts.liveBuffer ?? 500;
    this.opsKept = opts.operationsKept ?? 50;
    this.clock = signal(this.now());
    this.snapshot = signal<Tracked<StateSnapshot>>(unavailable());
    this.connection = signal<ConnectionStatus>('connecting');
    this.session = signal<SessionInfo | null>(null);
    this.operations = signal<ReadonlyMap<string, OperationProgress>>(new Map());
    this.attention = signal<readonly AttentionItem[]>([]);
    this.prefs = signal<UserAttentionPrefs | null>(null);
    this.metrics = signal<ReadonlyMap<string, MetricSeries>>(new Map());
    this.securityEvents = signal<readonly SecurityEvent[]>([]);
    this.proxyTx = signal<readonly ProxyTransaction[]>([]);
    this.resyncs = signal(0);
    const topics = {} as Record<Topic, Signal<number>>;
    for (const t of ALL_TOPICS) topics[t] = signal(0);
    this.topics = topics;
  }

  /** Advances the clock. */
  tick(): void {
    this.clock.set(this.now());
  }

  /** Bumps an invalidation counter. */
  invalidate(topic: Topic): void {
    this.topics[topic].update((n) => n + 1);
  }

  /** Replaces the state snapshot. */
  setSnapshot(s: StateSnapshot): void {
    const now = this.now();
    this.snapshot.set(tracked(s, now, now, Number.POSITIVE_INFINITY));
  }

  private patchSnapshot(fn: (s: StateSnapshot) => StateSnapshot): void {
    const cur = this.snapshot.peek();
    if (cur.value === null) return;
    const now = this.now();
    this.snapshot.set(tracked(fn(cur.value), now, now, Number.POSITIVE_INFINITY));
  }

  /** Inserts or replaces (or removes when acknowledged) an attention item. */
  upsertAttention(item: AttentionItem): void {
    const rest = this.attention.peek().filter((i) => i.id !== item.id);
    this.attention.set(item.acknowledged_at === null ? [...rest, item] : rest);
  }

  /** Removes an attention item (acknowledged here or elsewhere). */
  removeAttention(id: string): void {
    const cur = this.attention.peek();
    if (cur.some((i) => i.id === id)) this.attention.set(cur.filter((i) => i.id !== id));
  }

  /** Records an operation progress update. */
  upsertOperation(p: OperationProgress): void {
    const next = new Map(this.operations.peek());
    next.set(p.operation_id, p);
    const done = [...next.values()].filter((o) => TERMINAL.has(o.state)).sort((a, b) => a.ts - b.ts);
    for (let i = 0; i < done.length - this.opsKept; i += 1) next.delete((done[i] as OperationProgress).operation_id);
    this.operations.set(next);
  }

  /** Records a metric sample. */
  addMetric(m: MetricSample): void {
    const key = seriesKey(m.name, m.labels);
    const next = new Map(this.metrics.peek());
    const prev = next.get(key);
    const history = [...(prev?.history ?? []), m.value].slice(-this.historyLen);
    next.set(key, { latest: m, history });
    this.metrics.set(next);
  }

  /**
   * Latest sample of a series, if any. `labels` are the series' labels;
   * `host` may be given or left out ({@link seriesLabels}).
   */
  metric(name: string, labels: Record<string, string> = {}): MetricSeries | undefined {
    return this.metrics.get().get(seriesKey(name, labels));
  }

  /** Applies one stream event. */
  apply(event: DomainEvent, seq: number | null = null): void {
    if (seq !== null) this.lastSeq = seq;
    switch (event.type) {
      case 'state':
        this.setSnapshot(event.data);
        this.invalidate('state');
        break;
      case 'capability': {
        const cap: Capability = event.data;
        this.patchSnapshot((s) => ({
          ...s,
          capabilities: s.capabilities.some((c) => c.id === cap.id)
            ? s.capabilities.map((c) => (c.id === cap.id ? cap : c))
            : [...s.capabilities, cap],
        }));
        break;
      }
      case 'alarm': {
        const a: Alarm = event.data;
        this.patchSnapshot((s) => {
          const rest = s.alarms.filter((x) => x.id !== a.id);
          return { ...s, alarms: a.cleared_at === null ? [...rest, a] : rest };
        });
        break;
      }
      case 'operation':
        this.upsertOperation(event.data);
        if (TERMINAL.has(event.data.state)) this.invalidate('operations');
        break;
      case 'security_event':
        this.securityEvents.set([event.data, ...this.securityEvents.peek()].slice(0, this.liveLen));
        break;
      case 'proxy_tx':
        this.proxyTx.set([event.data, ...this.proxyTx.peek()].slice(0, this.liveLen));
        break;
      case 'metric':
        this.addMetric(event.data);
        break;
      case 'cache_object':
        this.invalidate('cache');
        break;
      case 'client':
        this.invalidate('clients');
        break;
      case 'config':
        this.invalidate('config');
        break;
      case 'attention':
        this.upsertAttention(event.data);
        break;
      case 'resync':
        // Handled by the app, which reloads through the API.
        break;
    }
  }

  /**
   * Reloads the snapshot, attention items, operations and preferences, then
   * invalidates every topic so that open views reload their queries.
   * Failures leave the previous (now stale) values in place.
   */
  async resync(api: ApiClient): Promise<void> {
    const [state, attention, ops, prefs] = await Promise.allSettled([
      api.state(),
      api.attention(),
      api.operations(),
      api.attentionPrefs(),
    ]);
    batch(() => {
      if (state.status === 'fulfilled') this.setSnapshot(state.value);
      if (attention.status === 'fulfilled') {
        this.attention.set(attention.value.items.filter((i) => i.acknowledged_at === null));
      }
      if (ops.status === 'fulfilled') {
        const m = new Map<string, OperationProgress>();
        for (const o of ops.value.operations) {
          m.set(o.id, {
            operation_id: o.id,
            kind: o.kind,
            state: o.state,
            progress_pct: o.progress_pct,
            step: o.steps.find((s) => s.state === 'running')?.name ?? null,
            message: o.message,
            ts: o.ended_at ?? o.started_at ?? o.requested_at,
          });
        }
        this.operations.set(m);
      }
      if (prefs.status === 'fulfilled') this.prefs.set(prefs.value);
      this.resyncs.update((n) => n + 1);
      for (const t of ALL_TOPICS) this.invalidate(t);
    });
    if (state.status === 'rejected') throw state.reason;
  }
}
