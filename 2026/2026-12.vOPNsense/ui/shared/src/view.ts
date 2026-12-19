// Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4266c973-57f8-47fa-8e53-2b1ff261e712
// View contract shared by all tabs: a view is a function of its context
// that returns its root node immediately (loads run in the background, so
// navigation never awaits an operation) and owns its effects through the
// context scope.
import type { ApiClient } from './api/client';
import type { AttentionController } from './components/attention';
import type { Notifier } from './components/notify';
import type { NetworkRestore } from './components/networkRestore';
import { h, replace, type Child } from './dom';
import type { Route, TabId } from './routes';
import { Scope } from './store/scope';
import type { AppStore } from './store/store';
import type { ConfigSession } from './tabs/configuration/session';
import type { SaveFn } from './components/exporter';
import { freshnessLine, val } from './components/value';
import type { Tracked } from './store/freshness';
import { sameData, type Resource } from './store/resource';
import { untracked } from './store/signal';

/** Everything a view needs. */
export interface ViewContext {
  readonly api: ApiClient;
  readonly store: AppStore;
  readonly scope: Scope;
  readonly notify: Notifier;
  readonly config: ConfigSession;
  readonly navigate: (r: Route) => void;
  readonly save: SaveFn;
  readonly attention?: AttentionController;
  /** Shared by the header and the Deactivate & Restore view. */
  readonly networkRestore?: NetworkRestore;
}

/** Builds a view. */
export type ViewFactory = (ctx: ViewContext) => Node;

/** A tab module: its id and one factory per sub-view of the route table. */
export interface TabModule {
  readonly tab: TabId;
  readonly views: Readonly<Record<string, ViewFactory>>;
}

/**
 * An element whose content re-renders when the signals read by `render`
 * change. Each render gets a fresh child scope (disposed before the next
 * render), so resources and timers created while rendering do not leak.
 */
export function reactive(scope: Scope, render: (s: Scope) => Child, attrs?: Record<string, unknown>): HTMLElement {
  const el = h('div', attrs ?? null);
  let child: Scope | null = null;
  scope.add(() => child?.dispose());
  scope.effect(() => {
    child?.dispose();
    const s = new Scope();
    child = s;
    replace(el, render(s));
  });
  return el;
}

/**
 * Tracks a pressed pointer. The browser sends a click only when press and
 * release hit the same control, so content that is replaced, or moves the
 * controls below it, waits for `released` (called after the click).
 */
function pointerHold(scope: Scope, released: () => void): { pressed: boolean } {
  const hold = { pressed: false };
  const release = (): void => {
    if (!hold.pressed) return;
    // The click follows the release in the same task.
    setTimeout(() => {
      hold.pressed = false;
      if (!scope.disposed) released();
    }, 0);
  };
  scope.listen(document, 'pointerdown', () => {
    hold.pressed = true;
  });
  for (const type of ['pointerup', 'pointercancel']) scope.listen(document, type, release);
  scope.listen(window, 'blur', release);
  return hold;
}

/** {@link reactive} for content above other controls: it keeps its height while the pointer is pressed. */
export function steady(scope: Scope, render: (s: Scope) => Child): HTMLElement {
  const el = h('div');
  let next: { content: Child } | null = null;
  const show = (): void => {
    if (next === null || hold.pressed) return;
    const { content } = next;
    next = null;
    replace(el, content);
  };
  const hold = pointerHold(scope, show);
  let child: Scope | null = null;
  scope.add(() => child?.dispose());
  scope.effect(() => {
    child?.dispose();
    child = new Scope();
    next = { content: render(child) };
    show();
  });
  return el;
}

type TextField = HTMLInputElement | HTMLTextAreaElement;

function textField(node: EventTarget | null | undefined): node is TextField {
  return node instanceof HTMLTextAreaElement || (node instanceof HTMLInputElement && (node.type === 'text' || node.type === 'number'));
}

type Control = TextField | HTMLSelectElement;
const CONTROLS = 'input, select, textarea, button';

function control(node: EventTarget | null): node is Control {
  return node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement || node instanceof HTMLSelectElement;
}

/** True while the browser shows the options of `node`; replacing it would close them. */
function optionsOpen(node: Element | null): boolean {
  try {
    return node instanceof HTMLSelectElement && node.matches(':open');
  } catch {
    return false; // An engine without `:open`.
  }
}

const enabled = (n: HTMLElement | undefined): HTMLElement | undefined => (n && !(n as HTMLButtonElement).disabled ? n : undefined);

/** Config form fields commit on change. A reply for the preceding field
 * can arrive while the operator is already typing in the next one. Keep
 * the live input (including the browser's edit buffer) until it commits.
 * Likewise keep the controls while the pointer is pressed or a list of
 * options is open (see {@link pointerHold}). Clean controls follow their data-path
 * (buttons without one, their label) across ordinary refreshes. */
export function reactiveForm(ctx: ViewContext, render: () => Child): HTMLElement {
  const { scope } = ctx;
  const el = h('div');
  let initial = '';
  let edited: EventTarget | null = null;
  let commit = (run: () => void): void => run();
  let pending: HTMLElement | null = null;
  const label = (n: HTMLElement): string => `${n.getAttribute('aria-label') ?? ''} ${n.textContent ?? ''}`;
  const matching = (next: HTMLElement, field: HTMLElement): HTMLElement | undefined => {
    const { path } = field.dataset;
    return [...next.querySelectorAll<HTMLElement>(field.tagName)].find((n) =>
      path !== undefined || n.dataset.path !== undefined ? n.dataset.path === path : field.tagName === 'BUTTON' && label(n) === label(field));
  };
  scope.listen(el, 'focusin', (e) => {
    if (textField(e.target)) {
      edited = e.target;
      initial = e.target.value;
      commit = ctx.config.fieldCommit();
    }
  });
  /** Where the focus goes: the same control, else the nearest one that is left. */
  const successor = (next: HTMLElement, field: HTMLElement): HTMLElement | undefined => {
    const all = [...el.querySelectorAll<HTMLElement>(CONTROLS)];
    const at = all.indexOf(field);
    for (const n of [field, ...all.slice(at + 1), ...all.slice(0, Math.max(at, 0)).reverse()]) {
      const found = enabled(matching(next, n));
      if (found) return found;
    }
    return undefined;
  };
  const show = (next: HTMLElement): void => {
    const active = document.activeElement;
    const field = active instanceof HTMLElement && active !== el && el.contains(active) ? active : null;
    if (hold.pressed || optionsOpen(field) || (textField(field) && (field.value !== initial || field.validity.badInput))) {
      pending = next;
      return;
    }
    pending = null;
    const replacement = field && successor(next, field);
    const same = field && replacement && replacement.dataset.path === field.dataset.path;
    const selection = textField(field) ? field.selectionStart : null;
    const end = textField(field) ? field.selectionEnd : null;
    el.replaceChildren(...next.childNodes);
    replacement?.focus({ preventScroll: true });
    if (same && textField(replacement) && selection !== null && end !== null && replacement.selectionStart !== null) {
      replacement.setSelectionRange(selection, end);
    }
  };
  const showPending = (): void => {
    if (pending && !scope.disposed) show(pending);
  };
  const hold = pointerHold(scope, showPending);
  const flush = (): void => {
    // Let the browser finish moving focus before replacing any controls.
    queueMicrotask(showPending);
  };
  const change = (e: Event): void => {
    const field = e.target;
    if (!control(field)) return;
    const text = textField(field);
    if (field === edited) initial = field.value;
    if (!pending) return;
    // The latest form's handlers include edits already saved to the same
    // array (VLANs, reservations, etc.). Run that handler exactly once.
    const updated = matching(pending, field);
    const run = text ? commit : (go: () => void): void => go();
    e.stopPropagation();
    if (updated && control(updated)) {
      updated.value = field.value;
      if (field instanceof HTMLInputElement) (updated as HTMLInputElement).checked = field.checked;
      run(() => updated.dispatchEvent(new Event('change', { bubbles: true })));
    } else {
      // The field disappeared (for example, another editor switched WAN
      // modes). Let the original handler submit it for conflict review.
      const next = pending;
      pending = null;
      run(() => field.dispatchEvent(new Event('change', { bubbles: true })));
      pending = next;
    }
    flush();
  };
  /** A button pressed before the refresh acts on the refreshed form. */
  const click = (e: Event): void => {
    const button = e.target instanceof Element ? e.target.closest('button') : null;
    if (!pending || !button) return;
    e.stopPropagation();
    e.preventDefault();
    hold.pressed = false;
    const updated = matching(pending, button);
    show(pending);
    updated?.click();
  };
  el.addEventListener('change', change, true);
  el.addEventListener('click', click, true);
  scope.add(() => {
    el.removeEventListener('change', change, true);
    el.removeEventListener('click', click, true);
  });
  scope.listen(el, 'focusout', (e) => {
    if (!pending) return;
    if (textField(e.target) && e.target.value !== initial) e.target.dispatchEvent(new Event('change', { bubbles: true }));
    else flush();
  });
  scope.effect(() => show(h('div', null, render())));
  return el;
}

/** A titled panel. */
export function panel(title: string, ...children: Child[]): HTMLElement {
  return h('section', { class: 'panel', 'aria-label': title }, h('h2', null, title), ...children);
}

/** A key/value table. */
export function kv(rows: readonly (readonly [string, Child])[]): HTMLTableElement {
  return h(
    'table',
    { class: 'kv' },
    h(
      'tbody',
      null,
      rows.map(([k, v]) => h('tr', null, h('th', { scope: 'row' }, k), h('td', null, v))),
    ),
  );
}

/** A row of buttons. */
export function toolbar(...children: Child[]): HTMLElement {
  return h('div', { class: 'toolbar' }, ...children);
}

/** A static table with header cells. */
export function grid(headers: readonly string[], rows: readonly (readonly Child[])[], label?: string): HTMLElement {
  if (rows.length === 0) return h('p', { class: 'muted' }, 'No entries.');
  return h(
    'table',
    { class: 'data', 'aria-label': label },
    h('thead', null, h('tr', null, headers.map((c) => h('th', { scope: 'col' }, c)))),
    h('tbody', null, rows.map((r) => h('tr', null, r.map((c) => h('td', null, c))))),
  );
}

/**
 * Renders a resource: "—" with the error as tooltip while unavailable,
 * otherwise the content plus its last successful collection time.
 *
 * The content re-renders only when the data changes (`res.data`), never on
 * clock ticks or identical periodic reloads, so inputs and action buttons
 * inside it keep their focus and pending state. The freshness line is a
 * separate element that follows status transitions.
 */
export function loaded<T>(
  ctx: ViewContext,
  res: Resource<T>,
  render: (value: T, t: Tracked<T>) => Child,
  intervalLabel?: string,
): HTMLElement {
  const content = reactive(ctx.scope, () => {
    const v = res.data.get();
    if (v === null) {
      const t = res.state.get();
      return [val(null, t.error ? `unavailable: ${t.error}` : 'unavailable'), t.error ? h('span', { class: 'error-text' }, ` ${t.error}`) : null];
    }
    return render(v, untracked(() => res.current()));
  });
  const fresh = reactive(ctx.scope, () => {
    const t = res.current();
    return t.value === null ? null : freshnessLine(t, intervalLabel);
  });
  return h('div', null, content, fresh);
}

/**
 * A list whose items are kept in place, keyed by `key`: an update adds new
 * items, removes vanished ones and re-renders only items whose data
 * changed, so focus and pending state of unchanged items survive. Each
 * item owns a scope disposed when it is removed.
 */
export function keyedList<T>(
  scope: Scope,
  items: () => readonly T[],
  key: (item: T) => string,
  render: (item: T, s: Scope) => HTMLElement,
  attrs?: Record<string, unknown>,
): HTMLElement {
  const el = h('ul', attrs ?? null);
  const nodes = new Map<string, { node: HTMLElement; item: T; scope: Scope }>();
  scope.add(() => {
    for (const n of nodes.values()) n.scope.dispose();
    nodes.clear();
  });
  scope.effect(() => {
    const list = items();
    untracked(() => {
      const wanted = new Set(list.map(key));
      for (const [k, n] of nodes) {
        if (!wanted.has(k)) {
          n.scope.dispose();
          n.node.remove();
          nodes.delete(k);
        }
      }
      let prev: Node | null = null;
      for (const item of list) {
        const k = key(item);
        let n = nodes.get(k);
        if (n && !sameData(n.item, item)) {
          n.scope.dispose();
          const s = new Scope();
          const node = render(item, s);
          n.node.replaceWith(node);
          n = { node, item, scope: s };
          nodes.set(k, n);
        } else if (!n) {
          const s = new Scope();
          n = { node: render(item, s), item, scope: s };
          nodes.set(k, n);
        }
        const expected: Node | null = prev === null ? el.firstChild : prev.nextSibling;
        // Only move a node when it is out of order (moving blurs focus).
        if (expected !== n.node) el.insertBefore(n.node, expected);
        prev = n.node;
      }
    });
  });
  return el;
}
