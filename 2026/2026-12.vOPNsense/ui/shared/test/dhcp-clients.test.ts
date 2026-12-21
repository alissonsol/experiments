// Requirements: PRX-003, PRX-007, PRX-008, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d693ed-0f56-40fe-9deb-c1388b338127
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { DhcpClient, OperationAccepted } from '../src/generated/index';
import { authorizeSelection } from '../src/tabs/proxy/dhcp-authorization';
import { NOW } from './fixtures';
import { button, click, mountView, settle, text, type Mounted } from './harness';

vi.mock('../src/tabs/proxy/dhcp-authorization', { spy: true });
const authorize = vi.mocked(authorizeSelection);
const endpoint = 'GET /clients/dhcp';
const laptop: DhcpClient = {
  hostname: 'Laptop', network: 'LAN', mac: '02:11:22:33:44:55', ip: '10.10.10.100',
  expires_at: NOW + 120_000, needs_reservation: true, blocked_reason: null,
};
const tablet: DhcpClient = {
  ...laptop, hostname: null, network: 'Office', mac: '02:11:22:33:44:66', ip: '10.20.30.100', needs_reservation: false,
};
const leases = (...clients: DhcpClient[]) => ({ collected_at: NOW, clients });
let m: Mounted;
const boxes = () => [...m.el.querySelectorAll<HTMLInputElement>('table[aria-label="LAN DHCP clients"] input[type="checkbox"]')];
const submit = () => button(m.el, /^Authorize selected/);
afterEach(() => {
  m?.dispose();
  authorize.mockReset();
});

describe('LAN DHCP client discovery', () => {
  it('sends only the identity of a checked device when no reservation is needed', async () => {
    const device = { ...tablet, hostname: '<img src="guest">' };
    m = await mountView('proxy', 'clients', {
      [endpoint]: leases(laptop, device),
      'POST /clients/dhcp': { operation_id: 'op-selected' },
    });
    expect(text(m.el)).toContain(device.hostname);
    expect(m.el.querySelector('img')).toBeNull();
    boxes()[1]?.click();
    await click(m.el, 'Authorize selected');
    expect(m.transport.callsTo('POST', '/clients/dhcp').map(c => c.body)).toEqual([
      { clients: [{ network: tablet.network, mac: tablet.mac, ip: tablet.ip }] },
    ]);
    expect(m.transport.callsTo('PATCH', '/config')).toHaveLength(0);
    expect(text(m.ctx.notify.el)).toContain('op-selected');
    expect(boxes().every((box) => !box.checked)).toBe(true);
  });

  it('shows active clients, disables conflicts and submits only checked clients once', async () => {
    const conflict = { ...tablet, ip: '10.20.30.101', blocked_reason: 'Address in use' };
    const known = { ...tablet, ip: '10.20.30.102', blocked_reason: 'Already authorized' };
    const expired = { ...laptop, ip: '10.10.10.200', expires_at: NOW };
    m = await mountView('proxy', 'clients', { [endpoint]: leases(laptop, tablet, conflict, known, expired) });
    expect(text(m.el)).toContain('Reservation needed');
    expect(text(m.el)).toContain('Already authorized');
    expect(text(m.el)).toContain('Address in use');
    expect(text(m.el)).toContain('Traffic stays direct until verification');
    expect(text(m.el)).not.toContain('10.10.10.200');
    expect(boxes().map((box) => box.disabled)).toEqual([false, false, true, true]);
    expect(boxes()[0]?.getAttribute('aria-label')).toBe('Select 10.10.10.100 on LAN (02:11:22:33:44:55)');
    expect(submit().disabled).toBe(true);
    expect(authorize).not.toHaveBeenCalled();
    boxes()[0]?.click();
    boxes()[1]?.click();
    boxes()[1]?.click();
    expect(text(m.el)).toContain('1 selected');
    boxes()[1]?.click();
    expect(text(m.el)).toContain('2 selected');
    let resolve!: (result: OperationAccepted) => void;
    authorize.mockReturnValueOnce(new Promise((done) => { resolve = done; }));
    submit().click();
    submit().click();
    expect(authorize).toHaveBeenCalledExactlyOnceWith(m.ctx, [laptop, tablet]);
    expect(submit().disabled).toBe(true);
    expect(boxes().every((box) => box.disabled)).toBe(true);
    m.transport.responses[endpoint] = leases({ ...laptop, blocked_reason: 'Already authorized' });
    resolve({ operation_id: 'op-dhcp' });
    await settle();
    expect(m.transport.callsTo('GET', '/clients/dhcp')).toHaveLength(2);
    expect(m.transport.calls.filter((c) => c.path === '/clients')).toHaveLength(2);
    expect(text(m.el)).toContain('0 selected');
    expect(submit().disabled).toBe(true);
    expect(boxes()[0]?.disabled).toBe(true);
  });

  it('preserves selected identities across renewals but drops reassigned or newly blocked leases', async () => {
    m = await mountView('proxy', 'clients', { [endpoint]: leases(laptop, tablet) });
    boxes()[0]?.click();
    boxes()[1]?.click();
    const first = boxes()[0];
    m.store.clock.set(NOW + 1000);
    m.transport.responses[endpoint] = { collected_at: NOW + 1000, clients: [laptop, tablet] };
    await click(m.el, 'Refresh DHCP clients');
    expect(boxes()[0]).toBe(first);
    m.transport.responses[endpoint] = leases({ ...tablet, mac: '02:11:22:33:44:99' }, { ...laptop, expires_at: NOW + 600_000 });
    await click(m.el, 'Refresh DHCP clients');
    expect(boxes().map((box) => box.checked)).toEqual([true, false]);
    m.transport.responses[endpoint] = leases({ ...laptop, blocked_reason: 'Already authorized' });
    m.store.invalidate('clients');
    await settle();
    expect(boxes()[0]?.checked).toBe(false);
    expect(boxes()[0]?.disabled).toBe(true);
    expect(submit().disabled).toBe(true);
    expect(authorize).not.toHaveBeenCalled();
  });

  it('rechecks the wall clock after a suspended view before authorizing', async () => {
    m = await mountView('proxy', 'clients', { [endpoint]: leases(laptop) });
    boxes()[0]?.click();
    vi.spyOn(m.store, 'now').mockReturnValue(NOW + 61_000);
    await click(m.el, 'Authorize selected');
    expect(text(m.ctx.notify.el)).toContain('Refresh the DHCP list');
    expect(authorize).not.toHaveBeenCalled();
    expect(m.transport.callsTo('GET', '/clients/dhcp')).toHaveLength(2);
  });

  it('counts selections across filters and blocks batches larger than 128', async () => {
    const clients = Array.from({ length: 129 }, (_, i) => ({
      ...laptop, hostname: `group-${Math.floor(i / 16)}`, ip: `10.10.10.${i + 2}`,
      mac: `02:11:22:33:44:${i.toString(16).padStart(2, '0')}`,
    }));
    m = await mountView('proxy', 'clients', { [endpoint]: leases(...clients) });
    const filter = m.el.querySelector<HTMLInputElement>('input[aria-label="Filter LAN DHCP clients"]')!;
    for (let i = 0; i < 9; i++) {
      filter.value = `group-${i}`;
      filter.dispatchEvent(new Event('input'));
      for (const box of boxes()) box.click();
    }
    expect(text(m.el)).toContain('129 selected. Select at most 128');
    expect(submit().disabled).toBe(true);
    boxes()[0]?.click();
    expect(submit().disabled).toBe(false);
    authorize.mockResolvedValueOnce(null);
    await click(m.el, 'Authorize selected');
    expect(authorize).toHaveBeenCalledExactlyOnceWith(m.ctx, clients.slice(0, 128));
  });

  it('rejects stale or expired data and never revives a removed selection', async () => {
    m = await mountView('proxy', 'clients', { [endpoint]: leases(laptop, { ...tablet, expires_at: NOW + 1000 }) });
    boxes()[1]?.click();
    m.store.clock.set(NOW + 1000);
    expect(boxes()).toHaveLength(1);
    expect(submit().disabled).toBe(true);
    boxes()[0]?.click();
    m.store.clock.set(NOW + 61_000);
    expect(text(m.el)).toContain('stale');
    expect(boxes()[0]?.disabled).toBe(true);
    expect(submit().disabled).toBe(true);
    m.transport.responses[endpoint] = { collected_at: NOW + 61_000, clients: [laptop] };
    await click(m.el, 'Refresh DHCP clients');
    expect(boxes()[0]?.disabled).toBe(false);
    expect(boxes()[0]?.checked).toBe(false);
  });

  it('distinguishes empty and unavailable leases, with a retry and manual fallback', async () => {
    let resolve!: (value: unknown) => void;
    m = await mountView('proxy', 'clients', { [endpoint]: new Promise((done) => { resolve = done; }) });
    expect(text(m.el)).toContain('Loading DHCP clients');
    expect(button(m.el, 'Refresh DHCP clients').disabled).toBe(true);
    resolve(new Error('guest unreachable'));
    await settle();
    expect(text(m.el)).toContain('DHCP clients unavailable. guest unreachable');
    expect(button(m.el, 'Authorize client').disabled).toBe(false);
    m.transport.responses[endpoint] = leases();
    await click(m.el, 'Refresh DHCP clients');
    expect(text(m.el)).toContain('No active DHCPv4 leases');
    expect(submit().disabled).toBe(true);
  });

  it('retains choices on cancellation and reports failed submission before reloading', async () => {
    m = await mountView('proxy', 'clients', { [endpoint]: leases(laptop) });
    boxes()[0]?.click();
    authorize.mockResolvedValueOnce(null);
    await click(m.el, 'Authorize selected');
    expect(boxes()[0]?.checked).toBe(true);
    expect(submit().disabled).toBe(false);
    authorize.mockRejectedValueOnce(new Error('Lease changed'));
    m.transport.responses[endpoint] = new Error('Unable to refresh');
    await click(m.el, 'Authorize selected');
    expect(text(m.ctx.notify.el)).toContain('Lease changed');
    expect(text(m.el)).toContain('Unable to refresh');
    expect(boxes()[0]?.disabled).toBe(true);
    expect(submit().disabled).toBe(true);
  });
});
