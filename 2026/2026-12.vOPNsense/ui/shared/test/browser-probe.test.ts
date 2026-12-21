// Requirements: CERT-004, PRX-007, PRX-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bd3b04-e461-4de1-a641-7f00c00a2e26
// Exercise the HTTPS probe page served by vop-icapd with a simulated
// browser and local responses. No real network or trust store is used.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { runInNewContext } from 'node:vm';
import { describe, expect, it, vi } from 'vitest';

const template = readFileSync(resolve(__dirname, '../../../services/proxy/icapd/src/probe/verify.html'), 'utf8');
const fingerprint = 'ab'.repeat(32);
const header = '0123abcd' + 'e'.repeat(56);

function page(response: (nonce: string) => Response, { secure = true, fp = fingerprint, framed = false } = {}) {
  const html = template.replaceAll('{{nonce}}', '3'.repeat(32)).replace('{{fingerprint}}', fp).replace('{{message}}', '');
  const doc = new DOMParser().parseFromString(html, 'text/html');
  const button = doc.querySelector('button')!;
  const fetch = vi.fn(async (path: string, _init: RequestInit) => response(path.split('=')[1]!));
  const self = {};
  const window = { self, top: framed ? {} : self, isSecureContext: secure, addEventListener: vi.fn() };
  runInNewContext(doc.querySelector('script')!.textContent!, {
    document: doc, window, location: { protocol: 'https:' }, crypto, fetch, AbortController, setTimeout, clearTimeout,
  });
  return {
    button, fetch,
    code: doc.querySelector('output')!,
    result: doc.getElementById('result')!,
    message: doc.getElementById('message')!,
  };
}

function valid(nonce: string, over = {}, mac = header) {
  return Response.json({ vop_probe: 1, inspected: true, nonce, ca_fp: fingerprint, client: '10.10.10.7', ...over },
    { headers: { 'X-Vop-Probe': mac } });
}

describe('browser trust probe', () => {
  it('only checks on a click, requests a fresh nonce and displays the code once', async () => {
    const p = page(valid);
    expect(p.fetch).not.toHaveBeenCalled();
    expect(p.button.hidden).toBe(false);
    p.button.click();
    p.button.click();
    await vi.waitFor(() => expect(p.code.textContent).toBe('0123-ABCD'));
    expect(p.fetch).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/^\/probe\?nonce=[0-9a-f]{32}$/),
      expect.objectContaining({ mode: 'same-origin', credentials: 'omit', cache: 'no-store', redirect: 'error' }));
    expect(p.result.hidden).toBe(false);
    expect(p.button.disabled).toBe(true);
  });

  it('does not offer a probe outside a secure top-level window or without a prepared check', () => {
    for (const p of [page(valid, { secure: false }), page(valid, { framed: true }), page(valid, { fp: '' })]) {
      expect(p.button.hidden).toBe(true);
      p.button.click();
      expect(p.fetch).not.toHaveBeenCalled();
    }
  });

  it.each([
    ['expired', () => Response.json({ error: 'expired' }, { status: 403 })],
    ['not armed', () => Response.json({ error: 'not_armed' }, { status: 403 })],
    ['unavailable', () => Response.json({ error: 'unavailable' }, { status: 503 })],
    ['unknown version', (n: string) => valid(n, { vop_probe: 2 })],
    ['bad nonce', (n: string) => valid(n, { nonce: 'x' })],
    ['direct origin', (n: string) => valid(n, { inspected: false })],
    ['other CA', (n: string) => valid(n, { ca_fp: 'cd'.repeat(32) })],
    ['bad header', (n: string) => valid(n, {}, '12345678')],
    ['failed request', () => { throw new Error('Offline'); }],
  ] as const)('withholds the code and permits retry for %s', async (_, response) => {
    const p = page(response);
    p.button.click();
    await vi.waitFor(() => expect(p.message.textContent).toBeTruthy());
    expect(p.result.hidden).toBe(true);
    expect(p.code.textContent).toBe('');
    expect(p.button.disabled).toBe(false);
    p.button.click();
    await vi.waitFor(() => expect(p.button.disabled).toBe(false));
    expect(p.fetch.mock.calls[0]?.[0]).not.toBe(p.fetch.mock.calls[1]?.[0]);
  });
});
