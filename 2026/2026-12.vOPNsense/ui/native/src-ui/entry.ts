// Requirements: GUI-001, GUI-002, APP-003, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4296bc57-b046-41ce-b9bc-a672af205de5
// Native entry: registers the shared route table and tab modules (the same
// ones the browser entry registers, so tab parity is structural), checks the
// peer-credential session over the Unix socket bridge and mounts the shared
// application with the Tauri transport and Web Audio. No sign-in page: the
// controller authorizes the desktop user by `SO_PEERCRED` and membership in
// `vopnsense-admin` (D08).
import { mountApp, type AppHandle } from '@vopnsense/shared/app';
import { ApiClient } from '@vopnsense/shared/api/client';
import { browserAudioContext, WebAudioEngine, type AudioEngine } from '@vopnsense/shared/audio/engine';
import { ATTENTION_CHANNEL, type BroadcastLike } from '@vopnsense/shared/components/attention';
import { h, replace } from '@vopnsense/shared/dom';
import { ROUTES } from '@vopnsense/shared/routes';
import { AppStore } from '@vopnsense/shared/store/store';
import { TABS } from '@vopnsense/shared/tabs/index';
import { ApiError } from '@vopnsense/shared/transport/Transport';
import { TauriTransport, type TauriTransportOptions } from './transport_tauri';

/** What this entry registers (checked by the parity test). */
export const ENTRY = Object.freeze({ name: 'native', routes: ROUTES, tabs: TABS });

/** Globals used by the entry. */
export interface NativeGlobals {
  readonly document: Document;
  readonly location: { hash: string };
  readonly BroadcastChannel?: new (name: string) => BroadcastChannel;
}

/** Optional dependencies (tests). */
export interface NativeOptions extends Omit<TauriTransportOptions, 'onUnauthorized'> {
  readonly audio?: AudioEngine;
}

const NOT_AUTHORIZED =
  'Your desktop account is not authorized to administer vOPNsense. Ask an administrator to add it to the Ubuntu group vopnsense-admin, then sign out and in again.';
const UNREACHABLE = 'The vOPNsense controller is not reachable on its local socket. Start it with ./run.sh or check "systemctl status vopnsensed".';

/** Shows a full-page message with an optional retry button. */
export function messagePage(root: HTMLElement, message: string, retry?: () => void): void {
  replace(
    root,
    h(
      'main',
      { class: 'login' },
      h('h1', null, 'vOPNsense'),
      h('p', { role: 'alert' }, message),
      retry ? h('button', { type: 'button', onclick: retry }, 'Retry') : null,
    ),
  );
}

/** Message for a failed session check. */
export function sessionFailureMessage(e: unknown): string {
  if (e instanceof ApiError && (e.status === 401 || e.status === 403)) return NOT_AUTHORIZED;
  if (e instanceof ApiError && e.status === 0) return UNREACHABLE;
  const detail = e instanceof Error ? e.message : String(e);
  return `The controller rejected the session check: ${detail}`;
}

/** Starts the native GUI; resolves the mounted app, or `null` when not authorized/unreachable. */
export async function startNative(win: NativeGlobals, opts: NativeOptions = {}): Promise<AppHandle | null> {
  const root = win.document.getElementById('app');
  if (!root) throw new Error('missing #app element');
  let app: AppHandle | null = null;
  const transport = new TauriTransport({
    ...opts,
    onUnauthorized: () => {
      app?.dispose();
      app = null;
      messagePage(root, NOT_AUTHORIZED);
    },
  });
  const api = new ApiClient(transport);
  let session;
  try {
    session = await api.session();
  } catch (e) {
    messagePage(root, sessionFailureMessage(e), () => void startNative(win, opts));
    return null;
  }
  const store = new AppStore();
  store.session.set(session);
  const audio = opts.audio ?? new WebAudioEngine(browserAudioContext);
  const channel = win.BroadcastChannel ? (new win.BroadcastChannel(ATTENTION_CHANNEL) as unknown as BroadcastLike) : null;
  if (!win.location.hash.startsWith('#/')) win.location.hash = '#/monitoring/overview';
  app = mountApp({ root, transport, audio, channel, store, routes: ENTRY.routes, tabs: ENTRY.tabs, location: win.location });
  return app;
}
