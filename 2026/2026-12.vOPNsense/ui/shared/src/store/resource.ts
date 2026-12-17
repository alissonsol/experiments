// Requirements: GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d1c2a1-c0cb-408c-913c-90a0f4eea836
// A per-view query: loads through the API without blocking navigation,
// keeps the last successful value with its collection time, refreshes
// periodically and when one of its topics is invalidated.
//
// Content and freshness are separate signals so that views re-render their
// (possibly interactive) content only when the data really changes: `data`
// changes only when a reload returns a structurally different value, and
// `status` only when the value flips between fresh, stale and unavailable.
// Neither tracks the one-second clock, so buttons, inputs and focus survive
// clock ticks and periodic reloads.
import type { ValueFreshness } from '../generated/index';
import { reclassify, tracked, unavailable, type Tracked } from './freshness';
import type { Scope } from './scope';
import { batch, signal, untracked, type ReadonlySignal } from './signal';
import type { AppStore, Topic } from './store';

/** Options of a resource. */
export interface ResourceOptions<T> {
  /** Periodic refresh interval (ms); also the freshness basis. */
  refreshMs?: number;
  /** Topics whose invalidation triggers a reload. */
  topics?: readonly Topic[];
  /** Collection time carried by the value itself (e.g. `collected_at`). */
  collectedAt?: (v: T) => number | null;
}

/** A loaded query. */
export interface Resource<T> {
  /** Raw state (status evaluated at load time; changes on every load). */
  readonly state: ReadonlySignal<Tracked<T>>;
  /** The last successful value; changes only when the data differs. */
  readonly data: ReadonlySignal<T | null>;
  /** Freshness at the store clock; changes only on a status transition. */
  readonly status: ReadonlySignal<ValueFreshness>;
  /** True while a load is in flight. */
  readonly loading: ReadonlySignal<boolean>;
  /**
   * Value with freshness evaluated at the store clock. Tracks `state` and
   * `status` (not the clock itself), so a render that calls it re-runs on
   * new loads and status transitions only.
   */
  current(): Tracked<T>;
  /** Starts a reload (never awaited by navigation). */
  reload(): Promise<void>;
}

const DEFAULT_REFRESH_MS = 30_000;

/** Structural equality of JSON-like API payloads. */
export function sameData(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
  try {
    return JSON.stringify(a) === JSON.stringify(b);
  } catch {
    return false;
  }
}

/** Creates a resource owned by `scope`. */
export function resource<T>(
  scope: Scope,
  store: AppStore,
  loader: () => Promise<T>,
  opts: ResourceOptions<T> = {},
): Resource<T> {
  const refreshMs = opts.refreshMs ?? DEFAULT_REFRESH_MS;
  const state = signal<Tracked<T>>(unavailable());
  const data = signal<T | null>(null, sameData);
  const status = signal<ValueFreshness>('unavailable');
  const loading = signal(false);
  let generation = 0;
  let invalidated = false;

  const reload = async (): Promise<void> => {
    if (scope.disposed) return;
    const gen = ++generation;
    invalidated = false;
    loading.set(true);
    try {
      const v = await loader();
      if (scope.disposed || gen !== generation) return;
      const now = store.now();
      const at = opts.collectedAt ? opts.collectedAt(v) : now;
      batch(() => {
        state.set(tracked(v, at, now, refreshMs));
        data.set(v);
      });
    } catch (e) {
      if (scope.disposed || gen !== generation) return;
      const prev = state.peek();
      const msg = e instanceof Error ? e.message : String(e);
      state.set({ ...prev, status: prev.value === null ? 'unavailable' : 'stale', error: msg });
    } finally {
      if (!scope.disposed && gen === generation) {
        if (invalidated) void reload();
        else loading.set(false);
      }
    }
  };

  // Status memo: re-evaluated on every clock tick, but only a transition
  // notifies dependants.
  scope.effect(() => {
    const t = state.get();
    const now = store.clock.get();
    status.set(t.value === null ? 'unavailable' : t.error !== undefined ? 'stale' : reclassify(t, now, refreshMs).status);
  });

  const topics = opts.topics ?? [];
  scope.effect(() => {
    for (const t of topics) store.topics[t].get();
    // A controller slower than the polling interval still needs to be
    // heard. Coalesce events during a read into one follow-up read.
    if (loading.peek()) invalidated = true;
    else untracked(() => void reload());
  });
  if (opts.refreshMs !== undefined) scope.interval(() => {
    if (!loading.peek()) void reload();
  }, refreshMs);

  return {
    state,
    data,
    status,
    loading,
    current: () => {
      const t = state.get();
      const s = status.get();
      return s === t.status ? t : { ...t, status: s };
    },
    reload,
  };
}
