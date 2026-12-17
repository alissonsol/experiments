// Requirements: GUI-001, GUI-002, APP-006, LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a8f868-e6e9-49f9-9b3e-0b0c2cc1c295
// Application shell shared by both entries: header status bar, attention
// banner, the four tabs with their sub-views (hash routing), live event
// subscription with resync, and the one-second freshness clock. The entry
// supplies only the Transport and the audio engine.
import { ApiClient } from './api/client';
import type { AudioEngine } from './audio/engine';
import { approvalsPanel } from './components/approvals';
import { AttentionController, attentionBanner, type BroadcastLike } from './components/attention';
import { saveBlob, type SaveFn } from './components/exporter';
import { networkRestore, restoreButton } from './components/networkRestore';
import { Notifier } from './components/notify';
import { statusBar } from './components/statusBar';
import { timeZoneToggle } from './components/timeZone';
import { h, replace } from './dom';
import { DEFAULT_ROUTE, parseRoute, routeHref, ROUTES, type Route, type RouteDef } from './routes';
import { Scope } from './store/scope';
import { untracked } from './store/signal';
import { AppStore } from './store/store';
import { TABS } from './tabs/index';
import { ConfigSession } from './tabs/configuration/session';
import { timeDisplay } from './time';
import type { Transport } from './transport/Transport';
import type { TabModule, ViewContext } from './view';

/** Options of {@link mountApp}. */
export interface AppOptions {
  readonly root: HTMLElement;
  readonly transport: Transport;
  readonly audio: AudioEngine;
  readonly channel?: BroadcastLike | null;
  readonly store?: AppStore;
  /** Location used for routing (default `window.location`). */
  readonly location?: { hash: string };
  /** Target for `hashchange` (default `window`). */
  readonly events?: EventTarget;
  readonly save?: SaveFn;
  readonly routes?: readonly RouteDef[];
  readonly tabs?: readonly TabModule[];
}

/** A mounted application. */
export interface AppHandle {
  readonly store: AppStore;
  readonly api: ApiClient;
  readonly attention: AttentionController;
  readonly notify: Notifier;
  navigate(r: Route): void;
  current(): Route;
  dispose(): void;
}

/** Mounts the GUI into `root`. */
export function mountApp(opts: AppOptions): AppHandle {
  const routes = opts.routes ?? ROUTES;
  const tabs = opts.tabs ?? TABS;
  const location = opts.location ?? window.location;
  const events = opts.events ?? window;
  const store = opts.store ?? new AppStore();
  const api = new ApiClient(opts.transport);
  const notify = new Notifier();
  const config = new ConfigSession(api, store);
  const scope = new Scope();
  const attention = new AttentionController({ store, api, audio: opts.audio, channel: opts.channel ?? null, notify });
  attention.start();
  scope.add(() => attention.stop());

  // An open event stream does not imply that the initial state and
  // operations reads succeeded. Retry those reads even without more events.
  let retry: ReturnType<typeof setTimeout> | undefined;
  let delay = 2_000;
  const resync = (): void => {
    if (scope.disposed) return;
    clearTimeout(retry);
    void store.resync(api).then(() => {
      delay = 2_000;
    }, (e: unknown) => {
      if (scope.disposed) return;
      if (delay === 2_000) notify.error(e);
      retry = setTimeout(resync, delay);
      delay = Math.min(30_000, delay * 2);
    });
  };
  const recovery = networkRestore(api, store, scope, resync);
  notify.el.appendChild(recovery.el);
  scope.add(() => clearTimeout(retry));
  const unsubscribe = opts.transport.subscribe(
    (event, seq) => {
      store.apply(event, seq);
      if (event.type === 'resync') resync();
    },
    (status) => store.connection.set(status),
  );
  scope.add(unsubscribe);
  resync();
  scope.interval(() => store.tick(), 1000);

  let current: Route = parseRoute(location.hash);
  let viewScope: Scope | null = null;
  const main = h('main', { id: 'main', class: 'view', tabindex: -1 });
  const nav = h('nav', { class: 'tabs', 'aria-label': 'Primary' });
  const subnav = h('nav', { class: 'subtabs', 'aria-label': 'Views' });

  const navigate = (r: Route): void => {
    location.hash = routeHref(r);
    render(r);
  };

  const baseCtx = (s: Scope): ViewContext => ({ api, store, scope: s, notify, config, navigate, save: opts.save ?? saveBlob, attention, networkRestore: recovery });

  const renderNav = (): void => {
    replace(
      nav,
      h(
        'ul',
        { role: 'tablist' },
        routes.map((r) =>
          h(
            'li',
            { role: 'presentation' },
            h(
              'a',
              {
                role: 'tab',
                href: routeHref({ tab: r.tab, view: r.tab === 'configuration' && store.snapshot.peek().value?.state !== 'configuration_required' ? 'network' : (r.views[0]?.id ?? '') }),
                'aria-selected': r.tab === current.tab ? 'true' : 'false',
                dataset: { tab: r.tab },
              },
              r.label,
            ),
          ),
        ),
      ),
    );
    const def = routes.find((r) => r.tab === current.tab);
    replace(
      subnav,
      h(
        'ul',
        null,
        (def?.views ?? []).map((v) =>
          h(
            'li',
            null,
            h('a', { href: routeHref({ tab: current.tab, view: v.id }), 'aria-current': v.id === current.view ? 'page' : undefined, dataset: { view: v.id } }, v.label),
          ),
        ),
      ),
    );
  };

  /** Renders a route synchronously; loads start in the background. */
  function render(r: Route): void {
    current = r;
    viewScope?.dispose();
    const s = scope.child();
    viewScope = s;
    renderNav();
    const tab = tabs.find((t) => t.tab === r.tab);
    const factory = tab?.views[r.view];
    let node: Node;
    try {
      node = factory ? factory(baseCtx(s)) : h('p', null, `Unknown view ${r.tab}/${r.view}`);
    } catch (e) {
      notify.error(e);
      node = h('p', { class: 'error-text' }, 'This view failed to render.');
    }
    replace(main, node);
  }

  const openApprovals = (): void => {
    const s = scope.child();
    const close = (): void => {
      s.dispose();
      overlay.remove();
    };
    const overlay = h(
      'div',
      { class: 'overlay', onkeydown: (e: KeyboardEvent) => e.key === 'Escape' && close() },
      h('div', { class: 'dialog wide', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Pending approvals' }, approvalsPanel(baseCtx(s)), h('button', { type: 'button', onclick: close }, 'Close')),
    );
    opts.root.appendChild(overlay);
  };

  const header = h('header', { class: 'app-header' },
    h('div', { class: 'brand' }, 'vOPNsense'),
    statusBar(baseCtx(scope), openApprovals),
    timeZoneToggle(scope),
    restoreButton(baseCtx(scope)),
  );
  const banner = attentionBanner(attention, store);
  scope.add(banner.dispose);
  replace(opts.root, header, banner.el, nav, subnav, main, notify.el);

  // Unlock audio on the first interaction (browser autoplay policy).
  const unlock = (): void => {
    void attention.enableSound();
    opts.root.removeEventListener('pointerdown', unlock);
    opts.root.removeEventListener('keydown', unlock);
  };
  opts.root.addEventListener('pointerdown', unlock);
  opts.root.addEventListener('keydown', unlock);

  const onHash = (): void => render(parseRoute(location.hash));
  scope.listen(events, 'hashchange', onHash);
  // The Configuration tab opens the setup wizard while unconfigured.
  scope.effect(() => {
    store.snapshot.get();
    renderNav();
  });
  render(location.hash ? current : DEFAULT_ROUTE);
  // A display-zone change (LOG-001) re-renders the view so every timestamp,
  // time filter and zone label follows the selection.
  let zoneSeen = timeDisplay.peek();
  scope.effect(() => {
    const d = timeDisplay.get();
    if (d === zoneSeen) return;
    zoneSeen = d;
    untracked(() => render(current));
  });

  return {
    store,
    api,
    attention,
    notify,
    navigate,
    current: () => current,
    dispose: () => {
      viewScope?.dispose();
      scope.dispose();
      opts.root.removeEventListener('pointerdown', unlock);
      opts.root.removeEventListener('keydown', unlock);
      replace(opts.root);
    },
  };
}
