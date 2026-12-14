// Requirements: GUI-002
// A per-view query: loads through the API without blocking navigation,
// keeps the last successful value with its collection time, refreshes
// periodically and when one of its topics is invalidated.
import { reclassify, tracked, unavailable, type Tracked } from './freshness';
import type { Scope } from './scope';
import { signal, untracked, type ReadonlySignal } from './signal';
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
  /** Raw state (status evaluated at load time). */
  readonly state: ReadonlySignal<Tracked<T>>;
  /** True while a load is in flight. */
  readonly loading: ReadonlySignal<boolean>;
  /** Value with freshness re-evaluated against the store clock (tracks the clock). */
  current(): Tracked<T>;
  /** Starts a reload (never awaited by navigation). */
  reload(): Promise<void>;
}

const DEFAULT_REFRESH_MS = 30_000;

/** Creates a resource owned by `scope`. */
export function resource<T>(
  scope: Scope,
  store: AppStore,
  loader: () => Promise<T>,
  opts: ResourceOptions<T> = {},
): Resource<T> {
  const refreshMs = opts.refreshMs ?? DEFAULT_REFRESH_MS;
  const state = signal<Tracked<T>>(unavailable());
  const loading = signal(false);
  let generation = 0;

  const reload = async (): Promise<void> => {
    const gen = ++generation;
    loading.set(true);
    try {
      const v = await loader();
      if (scope.disposed || gen !== generation) return;
      const now = store.now();
      const at = opts.collectedAt ? opts.collectedAt(v) : now;
      state.set(tracked(v, at, now, refreshMs));
    } catch (e) {
      if (scope.disposed || gen !== generation) return;
      const prev = state.peek();
      const msg = e instanceof Error ? e.message : String(e);
      state.set({ ...prev, status: prev.value === null ? 'unavailable' : 'stale', error: msg });
    } finally {
      if (!scope.disposed && gen === generation) loading.set(false);
    }
  };

  const topics = opts.topics ?? [];
  scope.effect(() => {
    for (const t of topics) store.topics[t].get();
    untracked(() => void reload());
  });
  if (opts.refreshMs !== undefined) scope.interval(() => void reload(), refreshMs);

  return {
    state,
    loading,
    current: () => reclassify(state.get(), store.clock.get(), refreshMs),
    reload,
  };
}
