// Requirements: CERT-002, CERT-004, PRX-003, PRX-008
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4256f67d-559f-4241-afcf-56fd449f70d9
import { h } from '../dom';
import type { CaStatus, EnrollPageStatus } from '../generated/index';
import { resource } from '../store/resource';
import { panel, reactive, type ViewContext } from '../view';

function share(ctx: ViewContext, label: string, text: string): HTMLElement {
  const value = h('code', null, text);
  const copy = h('button', {
    type: 'button', class: 'link', 'aria-label': 'Copy ' + label,
    onclick: async () => {
      try {
        await navigator.clipboard.writeText(text);
        ctx.notify.success(label + ' copied.');
      } catch {
        // Some native webviews grant selection but no clipboard access.
        const range = document.createRange();
        range.selectNodeContents(value);
        window.getSelection()?.removeAllRanges();
        window.getSelection()?.addRange(range);
        ctx.notify.info('Use the system Copy command on the selected text.');
      }
    },
  }, 'Copy');
  return h('div', { class: 'setup-value' }, h('strong', null, label), value, copy);
}

/** Never advertise a PAC address based solely on the desired configuration. */
export function setupAddresses(ctx: ViewContext, p: EnrollPageStatus): HTMLElement {
  if (!p.setup_ready) return h('p', { class: 'warnings' }, p.setup_issue ?? 'Waiting for the VM to confirm the LAN setup page…');
  // Put numeric gateway addresses first so that a phone with private DNS
  // can still download the public files. The probe needs the appliance DNS.
  const numericFirst = (url: string) => Number(url.startsWith('http://enroll.'));
  const ordered = (urls: string[]) => [...urls].sort((a, b) => numericFirst(a) - numericFirst(b));
  return h('div', null,
    ordered(p.urls).map(url => share(ctx, 'Setup URL', url)),
    p.pac_urls?.length ? h('details', null,
      h('summary', null, 'Optional proxy auto-configuration (PAC)'),
      h('p', null, 'Only for verified clients that require an explicit proxy. Use the URL for their own trusted LAN. Automatic proxying and caching work without this setting.'),
      ordered(p.pac_urls).map(url => share(ctx, 'PAC URL', url)),
      h('p', { class: 'note' }, 'The PAC file is served over HTTP. Use it only on a trusted network. Remove the setting before disabling the setup page or leaving this network.'),
    ) : null,
  );
}

/** These values come from the authenticated administrator connection. */
export function enrollmentIdentity(ctx: ViewContext, ca: CaStatus): HTMLElement {
  const active = ca.generations.find(g => g.state === 'active');
  if (!active) return h('p', { class: 'warnings' }, 'No active inspection certificate. Wait for the CA before enrolling devices.');
  const fp = active.fp_sha256.replace(/:/g, '').toLowerCase();
  const file = 'vOPNsense-CA-' + active.generation + '.crt';
  return h('div', null,
    share(ctx, 'CA SHA-256', fp),
    h('details', null,
      h('summary', null, 'Verify downloads and Ubuntu commands'),
      h('p', null, 'Before installing, compare the certificate fingerprint or package checksum with this screen over a separate trusted channel. Stop on any difference.'),
      ca.zip_sha256 ? share(ctx, 'ZIP SHA-256', ca.zip_sha256) : h('p', { class: 'warnings' }, 'ZIP verification unavailable. Do not run a downloaded installer.'),
      ca.install_script_sha256 ? share(ctx, 'Installer SHA-256', ca.install_script_sha256) : null,
      /^[0-9a-f]{64}$/.test(fp) && Number.isSafeInteger(active.generation) ? [
        h('p', null, 'On Ubuntu, download the active .crt file. In Downloads, check its fingerprint first.'),
        h('pre', null, 'openssl x509 -in ' + file + ' -noout -fingerprint -sha256'),
        h('p', null, 'Only after a match and consent, install it system-wide. The appliance will be able to decrypt eligible HTTPS traffic after verification.'),
        h('pre', null, 'openssl x509 -in ' + file + ' -outform PEM | sudo tee /usr/local/share/ca-certificates/vopnsense-' + fp.slice(0, 16) + '.crt >/dev/null\nsudo update-ca-certificates'),
      ] : null,
    ),
  );
}

export function clientSetup(ctx: ViewContext): HTMLElement {
  const status = resource(ctx.scope, ctx.store, () => ctx.api.ca(), { topics: ['clients', 'config', 'operations'], refreshMs: 15_000 });
  return panel('Set up a device', reactive(ctx.scope, () => {
    const ca = status.data.get();
    if (!ca || status.status.get() !== 'fresh') {
      return h('p', null, status.loading.get() ? 'Checking setup…' : 'Setup details unavailable. Check Configuration → CA before enrolling a device.');
    }
    const page = ca.enroll_page;
    const config = h('a', { href: '#/configuration/clients' }, 'Configuration → Clients & Enrollment');
    if (!page.enabled) return h('p', null, 'The LAN setup page is off. Enable it in ', config, ' or export the package from ', h('a', { href: '#/configuration/ca' }, 'Configuration → CA'), '.');
    return [
      setupAddresses(ctx, page),
      enrollmentIdentity(ctx, ca),
      h('p', null, 'Authorize the device below and open the setup page on that device. Compare the fingerprint before installation. Choose Arm probe, then enter the browser or desktop utility code with Verify code.'),
      h('p', { class: 'note' }, 'A browser check confirms trust in that browser only. Never continue through a certificate warning. Manage access in ', config, '.'),
    ];
  }));
}
