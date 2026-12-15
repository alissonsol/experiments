// Requirements: GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bb5649-5e83-4c4c-add8-8a1952df53ee
// Lifetime scope of a mounted view: owns its effects, timers and event
// listeners so that navigating away releases everything at once and never
// waits for pending operations.
import { effect, type Cleanup } from './signal';

/** Owns cleanups of a view or component. */
export class Scope {
  private cleanups: Cleanup[] = [];
  private disposedFlag = false;

  /** True once disposed. */
  get disposed(): boolean {
    return this.disposedFlag;
  }

  /** Registers a cleanup (runs immediately when already disposed). */
  add(fn: Cleanup): void {
    if (this.disposedFlag) fn();
    else this.cleanups.push(fn);
  }

  /** Creates an owned effect. */
  effect(fn: () => void | Cleanup): void {
    this.add(effect(fn));
  }

  /** Owned `setInterval`. */
  interval(fn: () => void, ms: number): void {
    const id = setInterval(fn, ms);
    this.add(() => clearInterval(id));
  }

  /** Owned `setTimeout`. */
  timeout(fn: () => void, ms: number): void {
    const id = setTimeout(fn, ms);
    this.add(() => clearTimeout(id));
  }

  /** Owned event listener. */
  listen(target: EventTarget, type: string, fn: EventListener): void {
    target.addEventListener(type, fn);
    this.add(() => target.removeEventListener(type, fn));
  }

  /** A child scope disposed with this one. */
  child(): Scope {
    const s = new Scope();
    this.add(() => s.dispose());
    return s;
  }

  /** Runs every cleanup in reverse order. */
  dispose(): void {
    if (this.disposedFlag) return;
    this.disposedFlag = true;
    const fns = this.cleanups.splice(0).reverse();
    for (const fn of fns) fn();
  }
}
