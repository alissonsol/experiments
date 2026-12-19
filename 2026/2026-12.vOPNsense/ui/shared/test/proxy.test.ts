// Requirements: PXY-001, PXY-002, PXY-003, PRX-008, CACHE-008, AV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a2b6f2-1dd3-4f6f-8150-4ce69a0bdab5
// Proxy tab: clients enrolled vs direct with reasons and actions; the
// verified cache inventory lists only verified residents and shows the
// uncertainty banner; quarantine; transactions with eligible-only counts;
// metrics with denominators (zero → unavailable) and the separately
// labelled direct/tunnel summary.
import { afterEach, describe, expect, it } from 'vitest';
import type { ProxyTransaction } from '../src/generated/index';
import { routeDef } from '../src/routes';
import { freshnessText, isEligible, proxyTab, resultCounts } from '../src/tabs/proxy/index';
import { newNet } from '../src/tabs/configuration/net-forms';
import { cacheObject, DESIRED, NOW, proxyTx } from './fixtures';
import { answerDialog, click, mountView, openDialog, settle, text, type Mounted } from './harness';

let m: Mounted | null = null;
afterEach(() => {
  m?.dispose();
  m = null;
});

describe('proxy tab', () => {
  it('has a view for every route', () => {
    expect(Object.keys(proxyTab.views)).toEqual(routeDef('proxy').views.map((v) => v.id));
  });

  it('clients distinguish enrolled and direct with reasons, binding conflicts and probes', async () => {
    m = await mountView('proxy', 'clients');
    const t = text(m.el);
    expect(t).toContain('Enrolled: 1 · Direct: 1 · Total: 2');
    expect(t).toContain('Enrolled (verified)');
    expect(t).toContain('Direct');
    expect(t).toMatch(/incompatible/i);
    expect(m.el.querySelector('.badge-conflict')).not.toBeNull();
    expect(m.el.querySelector('.badge-stale')?.textContent).toBe('unverified');
    const tvRow = [...m.el.querySelectorAll('tbody tr')].find((r) => r.textContent?.includes('TV')) as HTMLElement;
    expect(tvRow.querySelector('span.unknown[title="never probed"]')).not.toBeNull();
    expect(tvRow.querySelector('span.unknown[title="no binding"]')).not.toBeNull();
  });

  it('client actions: probe, verify code, disable, de-enroll and authorize', async () => {
    m = await mountView('proxy', 'clients');
    const laptop = [...m.el.querySelectorAll('tbody tr')].find((r) => r.textContent?.includes('Laptop')) as HTMLElement;
    await click(laptop, 'Arm probe');
    expect(m.transport.callsTo('POST', '/clients/c1/probe-arm')).toHaveLength(1);
    await click(laptop, 'Verify code');
    await answerDialog({ code: '123456' });
    expect(m.transport.callsTo('POST', '/clients/c1/verify-code')[0]?.body).toEqual({ code: '123456' });
    expect(text(m.ctx.notify.el)).toContain('Laptop: Enrolled (verified)');
    const laptop2 = [...m.el.querySelectorAll('tbody tr')].find((r) => r.textContent?.includes('Laptop')) as HTMLElement;
    await click(laptop2, 'Disable');
    expect(m.transport.callsTo('POST', '/clients/c1/disable')).toHaveLength(1);
    await click(laptop2, 'De-enroll');
    await answerDialog({ reason: 'sold', keep: false });
    expect(m.transport.callsTo('POST', '/clients/c1/de-enroll')[0]?.body).toEqual({ reason: 'sold', keep_as_direct: false });
    await click(laptop2, 'Verify code');
    await answerDialog({}, false);
    await click(laptop2, 'De-enroll');
    await answerDialog({}, false);
    await click(m.el, 'Authorize client');
    await answerDialog({ name: 'Phone', mac: '00:aa:bb:cc:dd:ee', network: 'lan', ip: '', duid: '', managed: true });
    expect(m.transport.calls.find((c) => c.method === 'POST' && c.path === '/clients')?.body).toEqual({
      display_name: 'Phone',
      kind: 'managed_network_member',
      mac: '00:aa:bb:cc:dd:ee',
      network: 'lan',
      dhcp4_reservation: null,
      duid: null,
      enroll: true,
    });
    await click(m.el, 'Authorize client');
    await answerDialog({}, false);
  });

  it('Authorize client asks for the reservation and the managed flag the network needs', async () => {
    const net = (name: string, managed: boolean) => ({ ...newNet(name, '192.168.1.0/24', { kind: 'none' }, 0), managed_network: managed });
    const config = { ...DESIRED, lan: { untagged: net('LAN', false), preserve_existing: false }, vlans: [{ id: 10, net: net('Guests', true) }] };
    m = await mountView('proxy', 'clients', { 'GET /config': { revision: 3, config, applied_at: NOW } });
    const sent = (): unknown[] => (m as Mounted).transport.calls.filter((c) => c.method === 'POST' && c.path === '/clients').map((c) => c.body);
    await click(m.el, 'Authorize client');
    expect(text(openDialog() as HTMLElement)).toContain('DHCPv4 reservation (required unless the network is managed)');
    await answerDialog({ name: 'Phone', mac: '00:aa:bb:cc:dd:ee', network: 'LAN', managed: true });
    expect(text(openDialog() as HTMLElement)).toContain('LAN is not a managed network. Clear');
    await answerDialog({ managed: false });
    expect(text(openDialog() as HTMLElement)).toContain('Enter the DHCPv4 reservation');
    expect(sent()).toHaveLength(0);
    await answerDialog({ ip: ' 192.168.1.7 ' });
    expect(openDialog()).toBeNull();
    expect(sent()).toEqual([expect.objectContaining({ kind: 'device', network: 'LAN', dhcp4_reservation: '192.168.1.7' })]);
    await click(m.el, 'Authorize client');
    await answerDialog({ name: 'Tablet', mac: '00:aa:bb:cc:dd:ef', network: 'Guests', managed: true });
    expect(sent()).toHaveLength(2);
  });

  it('disabled clients offer Enable', async () => {
    m = await mountView('proxy', 'clients', {}, (x) => {
      const list = structuredClone(x.transport.responses['GET /clients']) as { clients: { client: { status: string } }[] };
      (list.clients[0] as { client: { status: string } }).client.status = 'disabled';
      x.transport.responses['GET /clients'] = list;
    });
    await click(m.el, 'Enable');
    expect(m.transport.callsTo('POST', '/clients/c1/enable')).toHaveLength(1);
  });

  it('cache inventory lists only verified residents, shows uncertainty and removes selections', async () => {
    m = await mountView('proxy', 'cache');
    const t = text(m.el);
    expect(t).toContain('Residency is uncertain');
    expect(m.el.querySelectorAll('tbody tr').length).toBe(1);
    expect(t).toContain('file.iso');
    // last_hit unknown: marked, not invented.
    expect(m.el.querySelector('span.unknown[title="no hit observed"]')).not.toBeNull();
    const box = m.el.querySelector('tbody input[type="checkbox"]') as HTMLInputElement;
    box.click();
    await settle();
    await click(m.el, /^Remove selected \(1\)/);
    await answerDialog();
    expect(m.transport.callsTo('DELETE', '/cache/objects/k1')).toHaveLength(1);
  });

  it('cache inventory filters by search and state and reports removal without selection', async () => {
    m = await mountView('proxy', 'cache', {
      'GET /cache/inventory': { objects: [cacheObject], next_cursor: null, reconciled_at: NOW - 1000, uncertain: false },
    });
    expect(text(m.el)).toContain('Residency verified.');
    const search = m.el.querySelector('input[aria-label="Search cache"]') as HTMLInputElement;
    search.value = 'example';
    search.dispatchEvent(new Event('change'));
    const state = m.el.querySelector('select[aria-label="Entry state"]') as HTMLSelectElement;
    state.value = 'quarantined';
    state.dispatchEvent(new Event('change'));
    await settle();
    const last = m.transport.callsTo('GET', '/cache/inventory').at(-1)?.path ?? '';
    expect(last).toContain('q=example');
    expect(last).toContain('state=quarantined');
    await click(m.el, /^Remove selected \(0\)/);
    await answerDialog();
    expect(text(m.ctx.notify.el)).toContain('select at least one object');
  });

  it('cache inventory unavailable asserts no residency', async () => {
    m = await mountView('proxy', 'cache', { 'GET /cache/inventory': new Error('guest unreachable') });
    expect(text(m.el)).toContain('Cache inventory unavailable: guest unreachable. No object is asserted resident.');
    expect(text(m.el.querySelector('tbody') as HTMLElement)).not.toContain('file.iso');
  });

  it('quarantine lists items and reinspects', async () => {
    m = await mountView('proxy', 'quarantine');
    expect(text(m.el)).toContain('Late oversize');
    expect(m.el.querySelector('span.unknown[title="not declared"]')).not.toBeNull();
    await click(m.el, 'Reinspect');
    expect(m.transport.callsTo('POST', '/cache/quarantine/q1/reinspect')).toHaveLength(1);
  });

  it('transactions count eligible requests only and merge live ones', async () => {
    m = await mountView('proxy', 'transactions');
    expect(text(m.el)).toContain('Eligible proxied requests shown: 1.');
    m.store.apply({ type: 'proxy_tx', data: { ...proxyTx, txid: 't3', result: 'miss', ts: NOW } });
    await settle();
    expect(text(m.el)).toContain('Eligible proxied requests shown: 2.');
    expect(text(m.el)).toContain('Tunnels and direct flows are excluded');
  });

  it('transactions filter by time window; queries and exports carry it', async () => {
    m = await mountView('proxy', 'transactions');
    const [from, to] = [...m.el.querySelectorAll('input[type="datetime-local"]')] as HTMLInputElement[];
    (from as HTMLInputElement).value = '2026-12-14T11:00';
    (from as HTMLInputElement).dispatchEvent(new Event('change'));
    (to as HTMLInputElement).value = '2026-12-14T11:59';
    (to as HTMLInputElement).dispatchEvent(new Event('change'));
    await settle();
    const q = m.transport.callsTo('GET', '/proxy/transactions').at(-1)?.path ?? '';
    expect(q).toContain(`from=${Date.UTC(2026, 11, 14, 11, 0)}`);
    expect(q).toContain(`to=${Date.UTC(2026, 11, 14, 11, 59)}`);
    // A live transaction outside the window is not merged in.
    const before = text(m.el);
    m.store.apply({ type: 'proxy_tx', data: { ...proxyTx, txid: 'late', result: 'miss', ts: NOW } });
    await settle();
    expect(text(m.el)).toBe(before);
    await click(m.el, 'Export CSV');
    expect(m.transport.callsTo('POST', '/telemetry/export')[0]?.body).toEqual({
      dataset: 'proxy_transactions',
      format: 'csv',
      from: Date.UTC(2026, 11, 14, 11, 0),
      to: Date.UTC(2026, 11, 14, 11, 59),
    });
  });

  it('eligibility excludes tunnels and direct flows', () => {
    const tunnel: ProxyTransaction = { ...proxyTx, result: 'tunnel' };
    const direct: ProxyTransaction = { ...proxyTx, treatment: 'direct_route' };
    expect(isEligible(proxyTx)).toBe(true);
    expect(isEligible(tunnel)).toBe(false);
    expect(isEligible(direct)).toBe(false);
    expect(resultCounts([proxyTx, tunnel, direct]).get('hit')).toBe(1);
  });

  it('metrics show capacity, denominators, unavailable ratios and the savings estimate', async () => {
    m = await mountView('proxy', 'metrics');
    const t = text(m.el);
    expect(t).toContain('Binding constraint');
    expect(t).toContain('estimate');
    const ceiling = [...m.el.querySelectorAll('tr')].find((r) => r.textContent?.startsWith('Configured ceiling'));
    expect(ceiling?.querySelector('span.unknown')?.getAttribute('title')).toBe('no operator ceiling configured');
    const ratio = [...m.el.querySelectorAll('tr')].find((r) => r.textContent?.startsWith('Byte hit ratio'));
    expect(ratio?.querySelector('span.unknown')?.getAttribute('title')).toBe('unavailable (denominator 0)');
  });

  it('direct/tunnel summary is labelled separately', async () => {
    m = await mountView('proxy', 'direct');
    const t = text(m.el);
    expect(t).toContain('Direct-routed (not intercepted)');
    expect(t).toContain('Approved undecrypted tunnels');
    expect(t).toContain('not counted in hit/miss ratios');
  });

  it('freshness text covers every state', () => {
    expect(freshnessText({ kind: 'fresh', until: null })).toBe('fresh');
    expect(freshnessText({ kind: 'fresh', until: NOW })).toContain('fresh until');
    expect(freshnessText({ kind: 'stale' })).toBe('stale');
    expect(freshnessText({ kind: 'revalidation_required' })).toBe('revalidation required');
    expect(freshnessText({ kind: 'revalidated', at: NOW })).toContain('revalidated');
    expect(freshnessText({ kind: 'unknown' })).toBe('unknown');
  });
});
