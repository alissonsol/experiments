// Requirements: CERT-002, CERT-004, PRX-002, PRX-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42572b12-b1e4-4e60-a650-375694d02934
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { runInNewContext } from 'node:vm';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mountView, settle, text, type Mounted } from './harness';

const page = {
  enabled: true, setup_ready: true, setup_issue: null, networks: ['LAN'], port: 8089, disable_at: null, downloads: 0,
  urls: ['http://enroll.vopnsense.internal:8089/enroll/', 'http://10.10.10.1:8089/enroll/'],
  pac_urls: ['http://10.10.10.1:8089/enroll/proxy.pac'],
};
const ca = {
  generations: [
    { generation: 5, state: 'next', fp_sha256: 'cd'.repeat(32) },
    { generation: 4, state: 'active', fp_sha256: 'ab'.repeat(32) },
  ],
  rotation: null, enroll_page: page, zip_sha256: '23'.repeat(32), install_script_sha256: 'fd'.repeat(32),
};
let m: Mounted;
afterEach(() => { m?.dispose(); vi.unstubAllGlobals(); });

describe('trusted client setup details', () => {
  it('puts the LAN gateway first and displays the active fingerprint, hash and Ubuntu file together', async () => {
    m = await mountView('proxy', 'clients', { 'GET /ca': ca });
    const panel = m.el.querySelector('.panel')!;
    expect(panel.querySelector('code')?.textContent).toBe(page.urls[1]);
    expect(panel.textContent).toContain(page.pac_urls[0]);
    expect(panel.textContent).toContain(ca.zip_sha256);
    expect(panel.textContent).toContain(ca.install_script_sha256);
    expect(panel.textContent).toContain('vOPNsense-CA-4.crt');
    expect(panel.textContent).toContain('vopnsense-abababababababab.crt');
    expect(panel.textContent).not.toContain('cd'.repeat(32));
    const writeText = vi.fn();
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    panel.querySelector<HTMLButtonElement>('[aria-label="Copy Setup URL"]')!.click();
    await settle();
    expect(writeText).toHaveBeenCalledWith(page.urls[1]);
    expect(m.transport.calls.filter(c => c.method !== 'GET')).toHaveLength(0);
  });

  it('withholds addresses on partial listener failure and hides a disabled PAC', async () => {
    m = await mountView('proxy', 'clients', {
      'GET /ca': { ...ca, enroll_page: { ...page, setup_ready: false, setup_issue: 'Check guest tools' } },
    });
    expect(text(m.el)).toContain('Check guest tools');
    expect(text(m.el)).not.toContain('8089/enroll/');
    m.transport.responses['GET /ca'] = { ...ca, enroll_page: { ...page, pac_urls: [] } };
    m.store.invalidate('config');
    await settle();
    expect(text(m.el)).toContain(page.urls[1]);
    expect(text(m.el)).not.toContain('proxy.pac');
  });
});

describe('optional proxy auto-configuration', () => {
  const raw = readFileSync(resolve(__dirname, '../../../services/opnsense/guestd/src/enroll_page/proxy.pac'), 'utf8');
  const pac = raw.replaceAll('@GATEWAY@', '10.10.10.1').replaceAll('@PROBE@', 'trust.example.org').replaceAll('@PROXY@', '10.10.10.1:3128');
  const route = runInNewContext(pac + '\nFindProxyForURL', {}) as (url: string, host: string) => string;
  it('sends public HTTP and HTTPS to the explicit port without a direct fallback', () => {
    for (const url of ['http://www.example.org/', 'https://www.example.org/']) {
      expect(route(url, 'www.example.org')).toBe('PROXY 10.10.10.1:3128');
    }
    expect(route('https://172.32.0.1/', '172.32.0.1')).toBe('PROXY 10.10.10.1:3128');
  });
  it('keeps LAN setup, probe, loopback, local destinations and non-web schemes direct', () => {
    for (const host of ['10.10.10.1', '172.31.0.1', '127.0.0.1', 'localhost', 'printer.local', 'enroll.vopnsense.internal',
      'TRUST.EXAMPLE.ORG.', '[::1]', '[fe80::1]', 'fd03::1']) {
      expect(route('https://' + host + '/', host)).toBe('DIRECT');
    }
    expect(route('ftp://ftp.example.org/', 'ftp.example.org')).toBe('DIRECT');
  });
});
