// Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f1b2ad-5a18-4388-985d-6d992b920939
// A minimal reactive store (signals) for the shared GUI core (design 21.1):
// signals, effects with automatic dependency tracking and owned child
// effects, computed values and batching. Synchronous by design so that a
// state change is visible in the DOM before the next event-loop turn.

/** Disposes an effect or other resource. */
export type Cleanup = () => void;

interface Computation {
  deps: Set<Signal<unknown>>;
  children: Cleanup[];
  cleanup: Cleanup | void;
  disposed: boolean;
  run(): void;
}

let active: Computation | null = null;
let batchDepth = 0;
const queued = new Set<Computation>();
let runDepth = 0;
const MAX_RUN_DEPTH = 100;

/** Error raised when effects keep re-triggering each other. */
export class CycleError extends Error {
  constructor() {
    super('signal effect cycle detected');
    this.name = 'CycleError';
  }
}

/** Read-only view of a signal. */
export interface ReadonlySignal<T> {
  get(): T;
  peek(): T;
}

/** A reactive value. */
export class Signal<T> implements ReadonlySignal<T> {
  private value: T;
  private readonly subs = new Set<Computation>();
  private readonly equals: (a: T, b: T) => boolean;

  constructor(value: T, equals: (a: T, b: T) => boolean = Object.is) {
    this.value = value;
    this.equals = equals;
  }

  /** Reads the value and tracks it in the running effect. */
  get(): T {
    if (active && !active.disposed) {
      this.subs.add(active);
      active.deps.add(this as Signal<unknown>);
    }
    return this.value;
  }

  /** Reads the value without tracking. */
  peek(): T {
    return this.value;
  }

  /** Sets the value; notifies dependants when it changed. */
  set(value: T): void {
    if (this.equals(this.value, value)) return;
    this.value = value;
    const subs = [...this.subs];
    if (batchDepth > 0) {
      for (const s of subs) queued.add(s);
      return;
    }
    for (const s of subs) if (!s.disposed) s.run();
  }

  /** Updates the value from the previous one. */
  update(fn: (prev: T) => T): void {
    this.set(fn(this.value));
  }

  /** @internal */
  unsubscribe(c: Computation): void {
    this.subs.delete(c);
  }
}

/** Creates a signal. */
export function signal<T>(value: T, equals?: (a: T, b: T) => boolean): Signal<T> {
  return new Signal(value, equals);
}

function release(c: Computation): void {
  for (const d of c.deps) d.unsubscribe(c);
  c.deps.clear();
  const children = c.children.splice(0);
  for (const child of children) child();
  if (typeof c.cleanup === 'function') {
    const fn = c.cleanup;
    c.cleanup = undefined;
    fn();
  }
}

/**
 * Runs `fn` now and again whenever a signal it read changes. Effects
 * created while another effect runs are owned by it and disposed when it
 * re-runs or is disposed. `fn` may return a cleanup.
 */
export function effect(fn: () => void | Cleanup): Cleanup {
  const c: Computation = {
    deps: new Set(),
    children: [],
    cleanup: undefined,
    disposed: false,
    run() {
      if (this.disposed) return;
      if (runDepth >= MAX_RUN_DEPTH) throw new CycleError();
      release(this);
      const prev = active;
      active = this;
      runDepth += 1;
      try {
        this.cleanup = fn();
      } finally {
        runDepth -= 1;
        active = prev;
      }
    },
  };
  const dispose: Cleanup = () => {
    if (c.disposed) return;
    c.disposed = true;
    release(c);
  };
  if (active && !active.disposed) active.children.push(dispose);
  c.run();
  return dispose;
}

/** Derived signal; recomputed when its inputs change. */
export function computed<T>(fn: () => T): ReadonlySignal<T> & { dispose: Cleanup } {
  let s: Signal<T> | undefined;
  const dispose = effect(() => {
    const v = fn();
    if (s) s.set(v);
    else s = new Signal(v);
  });
  const out = s as Signal<T>;
  return { get: () => out.get(), peek: () => out.peek(), dispose };
}

/** Defers effect re-runs until `fn` returns; each effect runs once. */
export function batch(fn: () => void): void {
  batchDepth += 1;
  try {
    fn();
  } finally {
    batchDepth -= 1;
    if (batchDepth === 0) {
      const pending = [...queued];
      queued.clear();
      for (const c of pending) if (!c.disposed) c.run();
    }
  }
}

/** Runs `fn` without tracking the signals it reads. */
export function untracked<T>(fn: () => T): T {
  const prev = active;
  active = null;
  try {
    return fn();
  } finally {
    active = prev;
  }
}
