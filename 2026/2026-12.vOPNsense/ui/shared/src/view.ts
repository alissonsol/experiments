// Requirements: GUI-001, GUI-002
// View contract shared by all tabs: a view is a function of its context
// that returns its root node immediately (loads run in the background, so
// navigation never awaits an operation) and owns its effects through the
// context scope.
import type { ApiClient } from './api/client';
import type { AttentionController } from './components/attention';
import type { Notifier } from './components/notify';
import { h, replace, type Child } from './dom';
import type { Route, TabId } from './routes';
import { Scope } from './store/scope';
import type { AppStore } from './store/store';
import type { ConfigSession } from './tabs/configuration/session';
import type { SaveFn } from './components/exporter';
import { freshnessLine, val } from './components/value';
import type { Tracked } from './store/freshness';
import type { Resource } from './store/resource';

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
 */
export function loaded<T>(
  ctx: ViewContext,
  res: Resource<T>,
  render: (value: T, t: Tracked<T>) => Child,
  intervalLabel?: string,
): HTMLElement {
  return reactive(ctx.scope, () => {
    const t = res.current();
    if (t.value === null) return [val(null, t.error ? `unavailable: ${t.error}` : 'unavailable'), t.error ? h('span', { class: 'error-text' }, ` ${t.error}`) : null];
    return [render(t.value, t), freshnessLine(t, intervalLabel)];
  });
}
