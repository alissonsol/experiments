// Requirements: APP-003, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4235908b-00f9-4ec8-aeda-b55ba29de681
// Browser sign-in (design 20.1): `vopnsensectl login-url` gives
// `https://127.0.0.1:47443/login#ott=<one-time token>`. The token is taken
// from the URL fragment (never sent in a URL to the server), removed from
// the address bar at once, and posted when the operator clicks "Sign in";
// that click also unlocks audio for attention alerts (D11). Without a
// token an existing session cookie is reused.
import type { ApiClient } from '@vopnsense/shared/api/client';
import type { AudioEngine } from '@vopnsense/shared/audio/engine';
import { describeError } from '@vopnsense/shared/components/notify';
import { h, replace } from '@vopnsense/shared/dom';
import type { SessionInfo } from '@vopnsense/shared/generated/index';
import type { HttpTransport } from './transport_http';

/** Meta tag in which the controller may publish the admin certificate fingerprint. */
export const ADMIN_FP_META = 'vop-admin-fp';

/** Extracts the one-time token from `#ott=…` (also `#/login?ott=…`). */
export function extractOtt(hash: string): string | null {
  const m = /[#&?]ott=([0-9A-Za-z_-]+)/.exec(hash);
  return m ? (m[1] as string) : null;
}

/** Dependencies of {@link signIn}. */
export interface SignInDeps {
  readonly api: ApiClient;
  readonly transport: HttpTransport;
  readonly audio: AudioEngine;
  readonly root: HTMLElement;
  readonly location: { hash: string; pathname: string };
  readonly history: { replaceState(data: unknown, unused: string, url?: string): void };
  readonly document: Document;
}

const HOW_TO = 'Run ./run.sh (or vopnsensectl login-url) on this host as a member of vopnsense-admin to get a new login link.';

/** Shows the signed-out page. */
export function signedOutPage(root: HTMLElement, message: string): void {
  replace(root, h('main', { class: 'login' }, h('h1', null, 'vOPNsense'), h('p', { role: 'alert' }, message), h('p', null, HOW_TO)));
}

/**
 * Establishes the session. Resolves the session, or `null` when the
 * operator is not signed in (the signed-out page is shown).
 */
export function signIn(deps: SignInDeps): Promise<SessionInfo | null> {
  const ott = extractOtt(deps.location.hash);
  if (ott === null) {
    return deps.api.session().then(
      (s) => {
        deps.transport.setCsrfToken(s.csrf_token);
        return s;
      },
      () => {
        signedOutPage(deps.root, 'You are not signed in.');
        return null;
      },
    );
  }
  // Remove the token from the address bar and history immediately.
  deps.history.replaceState(null, '', '/');
  const fp = deps.document.querySelector(`meta[name="${ADMIN_FP_META}"]`)?.getAttribute('content') ?? null;
  return new Promise((resolve) => {
    const status = h('p', { role: 'status', 'aria-live': 'polite' });
    const button = h('button', { type: 'submit', class: 'primary' }, 'Sign in');
    const form = h(
      'form',
      {
        class: 'login',
        onsubmit: (ev: Event) => {
          ev.preventDefault();
          button.disabled = true;
          button.setAttribute('aria-busy', 'true');
          status.textContent = 'Signing in…';
          void deps.audio.unlock();
          deps.api.login({ ott }).then(
            (s) => {
              deps.transport.setCsrfToken(s.csrf_token);
              resolve(s);
            },
            (e: unknown) => {
              signedOutPage(deps.root, `The login link is invalid or expired (${describeError(e)}).`);
              resolve(null);
            },
          );
        },
      },
      h('h1', null, 'vOPNsense'),
      h('p', null, 'Local administration. Verify that the browser shows the expected certificate before signing in.'),
      fp ? h('p', null, 'Expected admin certificate SHA-256: ', h('code', null, fp)) : null,
      button,
      status,
    );
    replace(deps.root, h('main', { class: 'login' }, form));
    button.focus();
  });
}
