// Requirements: GUI-001, GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42494051-4bef-4bd8-a593-2f0fb50ee7b5
// Browser entry: registers the shared route table and tab modules (the
// same ones the native entry registers), signs in, and mounts the shared
// application with the HTTP transport and Web Audio.
import { mountApp, type AppHandle } from '@vopnsense/shared/app';
import { browserAudioContext, WebAudioEngine } from '@vopnsense/shared/audio/engine';
import { ApiClient } from '@vopnsense/shared/api/client';
import { ATTENTION_CHANNEL, type BroadcastLike } from '@vopnsense/shared/components/attention';
import { ROUTES } from '@vopnsense/shared/routes';
import { AppStore } from '@vopnsense/shared/store/store';
import { TABS } from '@vopnsense/shared/tabs/index';
import { signedOutPage, signIn } from './login';
import { HttpTransport, type HttpTransportOptions } from './transport_http';

/** What this entry registers (checked by the parity test). */
export const ENTRY = Object.freeze({ name: 'web', routes: ROUTES, tabs: TABS });

/** Browser globals used by the entry. */
export interface WebGlobals {
  readonly document: Document;
  readonly location: Location;
  readonly history: History;
  readonly BroadcastChannel?: new (name: string) => BroadcastChannel;
}

/** Starts the browser GUI; resolves the mounted app, or `null` when signed out. */
export async function startWeb(win: WebGlobals, transportOpts: HttpTransportOptions = {}): Promise<AppHandle | null> {
  const root = win.document.getElementById('app');
  if (!root) throw new Error('missing #app element');
  let app: AppHandle | null = null;
  const transport = new HttpTransport({
    document: win.document,
    onUnauthorized: () => {
      app?.dispose();
      app = null;
      signedOutPage(root, 'Your session has ended.');
    },
    ...transportOpts,
  });
  const api = new ApiClient(transport);
  const audio = new WebAudioEngine(browserAudioContext);
  const session = await signIn({ api, transport, audio, root, location: win.location, history: win.history, document: win.document });
  if (!session) return null;
  const store = new AppStore();
  store.session.set(session);
  const channel = win.BroadcastChannel ? (new win.BroadcastChannel(ATTENTION_CHANNEL) as unknown as BroadcastLike) : null;
  if (!win.location.hash.startsWith('#/')) win.location.hash = '#/monitoring/overview';
  app = mountApp({ root, transport, audio, channel, store, routes: ENTRY.routes, tabs: ENTRY.tabs, location: win.location });
  return app;
}
