// Requirements: NET-003, NET-004, NET-005, NET-008, NET-009, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e6a0b9-3c1d-4f78-8a52-91d4c7e0f3a2
// Network section forms: WAN, LAN/VLANs and management are edited with
// fields, lists and row tables instead of JSON; each change sends the merge
// patch from the section's current value to the new one, so a mode switch
// leaves no keys of the old mode and "off" is sent as null; issues are shown
// next to the field whose path they name.
import { afterEach, describe, expect, it } from 'vitest';
import { isIpv4, isIpv6, isMac, isNet4, isNet6, net } from '../src/tabs/configuration/addresses';
import type { HostInventory } from '../src/generated/index';
import { defaultDhcp4, diffPatch, hostIpv4Proposal, newNet, nextVlan, parseWhole, PPPOE_SECRET, wan6Of, wanModeOf } from '../src/tabs/configuration/net-forms';
import { ApiError } from '../src/transport/Transport';
import { liveDraft, unparsable } from './backend';
import { DESIRED, defaultResponses } from './fixtures';
import { button, click as press, mountView, settle as flushed, text, type Mounted } from './harness';

let m: Mounted | null = null;
afterEach(() => {
  m?.dispose();
  m = null;
  document.body.innerHTML = '';
});

/** The forms render held settings again in a task of their own (after the
 * browser moved the focus). */
async function settle(): Promise<void> {
  await flushed();
  await new Promise((done) => setTimeout(done, 0));
  await flushed();
}

async function click(root: ParentNode, label: string | RegExp): Promise<void> {
  await press(root, label);
  await settle();
}

const sel = (root: ParentNode, path: string): HTMLSelectElement => root.querySelector(`select[data-path="${path}"]`) as HTMLSelectElement;
const inp = (root: ParentNode, path: string): HTMLInputElement => root.querySelector(`[data-path="${path}"]`) as HTMLInputElement;

async function change(el: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement, value: string): Promise<void> {
  el.value = value;
  el.dispatchEvent(new Event('change'));
  await settle();
}

async function toggle(el: HTMLInputElement, on: boolean): Promise<void> {
  el.checked = on;
  el.dispatchEvent(new Event('change'));
  await settle();
}

const unconfigured = { 'GET /setup/status': { step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft: null, activation: null, setup_mode: false, os_supported: true } };

async function wizardAt(label: string, responders: Record<string, unknown>): Promise<Mounted> {
  const mounted = await mountView('configuration', 'setup', { ...unconfigured, ...responders });
  await click(mounted.el.querySelector('.wizard-steps') as HTMLElement, label);
  return mounted;
}

describe('network form helpers', () => {
  it('diffPatch sends changed keys, null for removed or cleared keys, and replaces arrays', () => {
    expect(diffPatch({ a: 1, b: { c: 2, d: 3 }, e: [1], f: null }, { a: 1, b: { c: 2 }, e: [1, 2], f: null })).toEqual({ b: { d: null }, e: [1, 2] });
    expect(diffPatch({ kind: 'dhcp4', client_id: null }, { kind: 'static4', addr: '', gw: '' })).toEqual({ kind: 'static4', addr: '', gw: '' });
    expect(diffPatch({ kind: 'pppoe', user: 'u', secret: 's', service: null }, { kind: 'none' })).toEqual({ kind: 'none', user: null, secret: null });
    expect(diffPatch({ v6: { ra: 'slaac' } }, { v6: null })).toEqual({ v6: null });
    expect(diffPatch({ a: 1 }, { a: 1 })).toBeUndefined();
    expect(diffPatch([1], [1])).toBeUndefined();
    expect(diffPatch(1, 2)).toBe(2);
    expect(diffPatch({ a: 1 }, { a: undefined })).toEqual({ a: null });
  });

  it('parseWhole, mode switches and network defaults', () => {
    expect(parseWhole('', { optional: true })).toEqual({ ok: true, value: null });
    expect(parseWhole('', {})).toEqual({ ok: false, error: 'a number is required' });
    expect(parseWhole('1.5', {})).toEqual({ ok: false, error: 'a whole number is required' });
    expect(parseWhole('5000', { min: 1, max: 4094 })).toEqual({ ok: false, error: 'between 1 and 4094' });
    expect(parseWhole('10', { max: 9 })).toEqual({ ok: false, error: 'between … and 9' });
    expect(parseWhole(' 42 ', { min: 1 })).toEqual({ ok: true, value: 42 });
    const dhcp = { kind: 'dhcp4', client_id: 'x' } as const;
    expect(wanModeOf('dhcp4', dhcp)).toBe(dhcp);
    expect(wanModeOf('pppoe', dhcp)).toEqual({ kind: 'pppoe', user: '', secret: PPPOE_SECRET, service: null });
    expect(wanModeOf('dhcp4', { kind: 'static4', addr: 'a', gw: 'g' })).toEqual({ kind: 'dhcp4', client_id: null });
    expect(wan6Of('static6', { kind: 'none' })).toEqual({ kind: 'static6', addr: '', gw: '', prefix: null });
    expect(wan6Of('none', { kind: 'dhcp6_pd', prefix_len: 56, request_na: true })).toEqual({ kind: 'none' });
    expect(defaultDhcp4('10.1.2.0/24')).toMatchObject({ enabled: true, pool_start: '10.1.2.100', pool_end: '10.1.2.199' });
    expect(defaultDhcp4('10.1.2.0/28')).toMatchObject({ pool_start: '', pool_end: '' });
    expect(defaultDhcp4(null)).toMatchObject({ pool_start: '' });
    expect(newNet('X', 'bad', { kind: 'none' }, 0)).toMatchObject({ gw4: null, v6: null });
    expect(newNet('X', '10.0.5.0/24', { kind: 'dhcp6_pd', prefix_len: 56, request_na: true }, 5).v6).toEqual({ addressing: { kind: 'track', pd_subnet_id: 5 }, ra: 'slaac', dhcp6_range: null });
    const v = nextVlan([{ id: 10, net: newNet('a', '10.0.10.0/24', { kind: 'none' }, 0) }], { kind: 'none' });
    expect(v.id).toBe(20);
    expect(v.net).toMatchObject({ name: 'VLAN20', v4: '10.0.20.0/24', gw4: '10.0.20.1', v6: null });
    expect(nextVlan([], { kind: 'none' }).net.v4).toBe('10.0.10.0/24');
    expect(nextVlan([{ id: 300, net: v.net }], { kind: 'none' }).id).toBe(10);
  });

  it('skips overlapping VLAN suggestions, including the address range for VLAN 2570', () => {
    const wan = { kind: 'none' } as const;
    const v = newNet('Existing', '10.0.20.128/25', wan, 0);
    expect(nextVlan([{ id: 40, net: v }], wan, ['10.0.8.0/21']).net.v4).toBe('10.0.30.0/24');
    const occupied = Array.from({ length: 256 }, (_, i) => ({ id: (i + 1) * 10, net: v }));
    expect(nextVlan(occupied, wan).net.v4).toBe('10.10.20.0/24');
  });
});

describe('WAN form', () => {
  it('switches the IPv4 and IPv6 modes without leftover keys and edits each mode', async () => {
    const live = liveDraft(DESIRED);
    m = await wizardAt('WAN', live.responders);
    expect(m.el.querySelector('textarea[data-path^="wan"]')).toBeNull();
    expect(sel(m.el, 'wan.mode4').value).toBe('pppoe');
    await change(inp(m.el, 'wan.mode4.user'), 'isp-user');
    await change(inp(m.el, 'wan.mode4.service'), 'svc');
    expect(live.cfg().wan.mode4).toEqual({ kind: 'pppoe', user: 'isp-user', secret: 'secret:pppoe', service: 'svc' });
    await change(sel(m.el, 'wan.mode4'), 'static4');
    // Not sent before both required fields are filled in.
    expect(live.cfg().wan.mode4.kind).toBe('pppoe');
    await change(inp(m.el, 'wan.mode4.addr'), '203.0.113.10/24');
    expect(live.cfg().wan.mode4.kind).toBe('pppoe');
    expect(inp(m.el, 'wan.mode4.addr').value).toBe('203.0.113.10/24');
    await change(inp(m.el, 'wan.mode4.gw'), '203.0.113.1');
    await change(inp(m.el, 'wan.mode4.gw'), '');
    expect(text(m.el)).toContain('a value is required');
    expect(live.cfg().wan.mode4).toEqual({ kind: 'static4', addr: '203.0.113.10/24', gw: '203.0.113.1' });
    await change(sel(m.el, 'wan.mode4'), 'dhcp4');
    await change(inp(m.el, 'wan.mode4.client_id'), 'cid');
    expect(live.cfg().wan.mode4).toEqual({ kind: 'dhcp4', client_id: 'cid' });
    // IPv6: none → prefix delegation → static → none.
    expect(sel(m.el, 'wan.v6').value).toBe('none');
    await change(sel(m.el, 'wan.v6'), 'dhcp6_pd');
    expect(live.cfg().wan.v6).toEqual({ kind: 'dhcp6_pd', prefix_len: 56, request_na: true });
    await change(inp(m.el, 'wan.v6.prefix_len'), '60');
    await toggle(inp(m.el, 'wan.v6.request_na'), false);
    await change(inp(m.el, 'wan.v6.prefix_len'), '30');
    expect(text(m.el)).toContain('between 48 and 64');
    expect(live.cfg().wan.v6).toEqual({ kind: 'dhcp6_pd', prefix_len: 60, request_na: false });
    await change(sel(m.el, 'wan.v6'), 'static6');
    await change(inp(m.el, 'wan.v6.addr'), '2001:db8::2/64');
    await change(inp(m.el, 'wan.v6.gw'), '2001:db8::1');
    await change(inp(m.el, 'wan.v6.prefix'), '2001:db8:100::/56');
    expect(live.cfg().wan.v6).toEqual({ kind: 'static6', addr: '2001:db8::2/64', gw: '2001:db8::1', prefix: '2001:db8:100::/56' });
    await change(sel(m.el, 'wan.v6'), 'none');
    expect(live.cfg().wan.v6).toEqual({ kind: 'none' });
    // Link options and DHCP option rows.
    await change(inp(m.el, 'wan.vlan'), '7');
    await change(inp(m.el, 'wan.mtu'), '1492');
    await change(inp(m.el, 'wan.mac'), '02:00:00:00:00:01');
    await change(inp(m.el, 'wan.vlan'), '');
    await click(m.el, 'Add DHCP option');
    await change(inp(m.el, 'wan.custom_dhcp_options[0].code'), '60');
    await change(inp(m.el, 'wan.custom_dhcp_options[0].value'), 'vendor');
    await change(inp(m.el, 'wan.custom_dhcp_options[0].code'), 'x');
    expect(text(m.el)).toContain('Code: a number is required');
    await change(inp(m.el, 'wan.custom_dhcp_options[0].code'), '300');
    expect(text(m.el)).toContain('Code: between 1 and 254');
    await change(inp(m.el, 'wan.custom_dhcp_options[0].value'), '');
    expect(text(m.el)).toContain('Value: a value is required');
    expect(live.cfg().wan.vlan ?? null).toBeNull();
    expect(live.cfg().wan).toMatchObject({ mtu: 1492, mac: '02:00:00:00:00:01', custom_dhcp_options: [{ code: 60, value: 'vendor' }] });
    await click(m.el, 'Remove');
    expect(live.cfg().wan.custom_dhcp_options).toEqual([]);
    // Unchanged input sends nothing.
    expect(live.refused()).toBe(0);
    const before = m.transport.callsTo('PATCH', '/config/drafts').length;
    await change(inp(m.el, 'wan.mtu'), '1492');
    expect(m.transport.callsTo('PATCH', '/config/drafts')).toHaveLength(before);
  });

  it('shows validation issues next to their field and the rest below the form', async () => {
    const live = liveDraft(DESIRED, [
      { path: 'wan.mode4', severity: 'error', message: 'PPPoE needs a password', req: 'NET-003' },
      { path: 'wan.mode4.user', severity: 'error', message: 'user required', req: 'NET-003' },
      { path: 'wan.something', severity: 'warning', message: 'odd', req: 'NET-003' },
      { path: 'dns.mode', severity: 'error', message: 'elsewhere', req: 'NET-008' },
    ]);
    m = await wizardAt('WAN', live.responders);
    await click(m.el, 'Validate');
    expect(text(m.ctx.notify.el)).toContain('shown next to the fields');
    expect(sel(m.el, 'wan.mode4').getAttribute('aria-invalid')).toBe('true');
    expect(text(sel(m.el, 'wan.mode4').parentElement as HTMLElement)).toContain('PPPoE needs a password (NET-003)');
    expect(text(inp(m.el, 'wan.mode4.user').parentElement as HTMLElement)).toContain('user required');
    const rest = m.el.querySelector('.net-form .issues') as HTMLElement;
    expect(text(rest)).toContain('wan.something: odd');
    expect(text(rest)).not.toContain('elsewhere');
  });

  it('a passing validation says so', async () => {
    m = await wizardAt('WAN', liveDraft(DESIRED).responders);
    await click(m.el, 'Validate');
    expect(text(m.ctx.notify.el)).toContain('Validation passed.');
  });
});

describe('Ubuntu LAN client', () => {
  const lan = { ...DESIRED.lan, untagged: newNet('LAN', '10.10.10.0/24', DESIRED.wan.v6, 0) };

  it('suggests a free host address outside DHCP, gateway, reservations and forwarded targets', () => {
    const net = { ...lan.untagged, v4: '192.168.4.128/29', gw4: '192.168.4.129',
      dhcp4: { ...defaultDhcp4(null), pool_start: '192.168.4.130', pool_end: '192.168.4.131' },
      reservations: [{ mac: '00:11:22:33:44:55', ip: '192.168.4.132', hostname: null, duid: null, ipv6: null }] };
    const cfg = { ...DESIRED, lan: { ...lan, untagged: net } };
    expect(hostIpv4Proposal(cfg)).toBe('192.168.4.133');
    const forward = { id: 'web', proto: 'tcp' as const, wan_port: { start: 80, end: 80 }, dst: '192.168.4.133', dst_port: 80, src_restrict: null, descr: 'web' };
    expect(hostIpv4Proposal({ ...cfg, firewall: { ...cfg.firewall, port_forwards: [forward] } })).toBe('192.168.4.134');
    net.dhcp4.pool_end = '192.168.4.134';
    expect(hostIpv4Proposal(cfg)).toBeNull();
    net.dhcp4.enabled = false;
    expect(hostIpv4Proposal(cfg)).toBeNull();
    expect(hostIpv4Proposal(DESIRED)).toBeNull();
  });

  it('opts in only on request, checks the address, summarizes the route and clears it with a null patch', async () => {
    const live = liveDraft({ ...DESIRED, lan });
    m = await wizardAt('Interfaces & roles', live.responders);
    const enabled = 'lan.host_ipv4.enabled';
    const path = 'lan.host_ipv4';
    expect(text(m.el)).toContain('Use Ubuntu as a LAN client');
    expect(text(m.el)).toContain('No Wi-Fi adapter detected');
    expect(text(m.el)).toContain('Ubuntu Settings → Wi-Fi (NetworkManager)');
    expect(inp(m.el, enabled).checked).toBe(false);
    expect(inp(m.el, path)).toBeNull();
    expect(m.transport.callsTo('PATCH', '/config/drafts')).toHaveLength(0);
    await toggle(inp(m.el, enabled), true);
    expect(inp(m.el, path).value).toBe('10.10.10.2');
    expect(text(m.el)).toContain('Ubuntu LAN IPv4 address');
    await change(inp(m.el, path), '10.10.10.256');
    expect(text(m.el)).toContain('not an IPv4 address');
    expect(live.cfg().lan.host_ipv4).toBe('10.10.10.2');
    await change(inp(m.el, path), '10.10.10.9');
    expect(live.cfg().lan.host_ipv4).toBe('10.10.10.9');
    expect(live.cfg().wan).toEqual(DESIRED.wan);
    expect(live.refused()).toBe(0);
    const wizard = m.el.querySelector('.wizard-steps') as HTMLElement;
    await click(wizard, 'Review plan & activate');
    expect(text(m.el)).toContain('Ubuntu will use 10.10.10.9 on the LAN and prefer the VM at 10.10.10.1');
    expect(text(m.el)).toContain('WAN stays isolated');
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'Interfaces & roles');
    await toggle(inp(m.el, enabled), false);
    expect(m.transport.callsTo('PATCH', '/config/drafts').at(-1)?.body).toMatchObject({ patch: { lan: { host_ipv4: null } } });
    expect(live.cfg().lan.host_ipv4).toBeUndefined();
    expect(text(m.el)).toContain('Ubuntu will stay off the LAN');
  });

  it.each([
    [false, false, 'No active Wi-Fi link detected'],
    [true, false, 'has a link but no reported default route'],
    [true, true, 'carries a default route'],
  ] as const)('reports Wi-Fi carrier %s, default route %s and warns about bypass', async (carrier, default_route, message) => {
    const inv = defaultResponses()['GET /host/inventory'] as HostInventory;
    const radio = { ...inv.nics[0]!, identity: { ...inv.nics[0]!.identity, name: 'wlan0', kind: 'wireless' }, carrier, default_route };
    m = await mountView('configuration', 'network', { 'GET /host/inventory': { ...inv, nics: [radio] } });
    expect(text(m.el)).toContain(message);
    expect(text(m.el)).toContain('Wi-Fi traffic can bypass the VM');
    expect(inp(m.el, 'lan.host_ipv4.enabled').disabled).toBe(true);
  });

  it('keeps a saved address editable if the LAN disappeared and displays controller errors', async () => {
    const live = liveDraft({ ...DESIRED, lan: { ...DESIRED.lan, host_ipv4: '10.10.10.3' } }, [
      { path: 'lan.host_ipv4', severity: 'error', message: 'Ubuntu requires an untagged LAN', req: 'NET-004' },
    ]);
    m = await mountView('configuration', 'network', live.responders);
    await click(m.el, 'Validate');
    const address = inp(m.el, 'lan.host_ipv4');
    expect(address.getAttribute('aria-invalid')).toBe('true');
    expect(text(address.closest('.field')!)).toContain('Ubuntu requires an untagged LAN');
    expect(text(m.el)).toContain('Configure the untagged LAN');
    await change(address, '');
    expect(live.cfg().lan.host_ipv4).toBeUndefined();
    expect(inp(m.el, 'lan.host_ipv4.enabled').disabled).toBe(true);
  });
});

describe('LAN and VLAN form', () => {
  it('turns the untagged network on, edits it, and turns IPv6 and DHCP off as null', async () => {
    const live = liveDraft({ ...DESIRED, wan: { ...DESIRED.wan, v6: { kind: 'dhcp6_pd', prefix_len: 56, request_na: true } } });
    m = await wizardAt('LAN/VLANs', live.responders);
    expect(m.el.querySelector('textarea[data-path="lan.untagged"]')).toBeNull();
    await toggle(inp(m.el, 'lan.untagged'), true);
    expect(live.cfg().lan.untagged).toMatchObject({
      name: 'LAN', v4: '10.10.10.0/24', gw4: '10.10.10.1',
      dhcp4: { enabled: true, pool_start: '10.10.10.100', pool_end: '10.10.10.199' },
      dns_servers: [], v6: { addressing: { kind: 'track', pd_subnet_id: 0 } },
    });
    expect(inp(m.el, 'lan.untagged.v4').placeholder).toBe('10.10.10.0/24');
    expect(inp(m.el, 'lan.untagged.gw4').placeholder).toBe('10.10.10.1');
    await change(inp(m.el, 'lan.untagged.name'), 'Home');
    await change(inp(m.el, 'lan.untagged.v4'), '192.168.50.0/24');
    await change(inp(m.el, 'lan.untagged.gw4'), '192.168.50.1');
    await change(inp(m.el, 'lan.untagged.dhcp4.pool_start'), '192.168.50.10');
    await change(inp(m.el, 'lan.untagged.dhcp4.pool_end'), '192.168.50.20');
    await change(inp(m.el, 'lan.untagged.dhcp4.lease_secs'), '3600');
    await change(inp(m.el, 'lan.untagged.dhcp4.domain'), 'home.arpa');
    await change(inp(m.el, 'lan.untagged.v6.addressing.pd_subnet_id'), '3');
    expect(live.cfg().lan.untagged).toMatchObject({ name: 'Home', v4: '192.168.50.0/24', gw4: '192.168.50.1', dhcp4: { enabled: true, pool_start: '192.168.50.10', pool_end: '192.168.50.20', lease_secs: 3600, domain: 'home.arpa' }, v6: { addressing: { kind: 'track', pd_subnet_id: 3 } } });
    // Static IPv6 with DHCPv6: the range appears for stateful RAs.
    await change(sel(m.el, 'lan.untagged.v6'), 'static');
    await change(inp(m.el, 'lan.untagged.v6.addressing.prefix'), 'fd00:1::/64');
    await change(inp(m.el, 'lan.untagged.v6.addressing.gateway'), 'fd00:1::1');
    expect(inp(m.el, 'lan.untagged.v6.dhcp6_range.start')).toBeNull();
    await change(sel(m.el, 'lan.untagged.v6.ra'), 'stateful');
    await change(inp(m.el, 'lan.untagged.v6.dhcp6_range.start'), 'fd00:1::100');
    await change(inp(m.el, 'lan.untagged.v6.dhcp6_range.end'), 'fd00:1::1ff');
    expect(live.cfg().lan.untagged?.v6).toEqual({ addressing: { kind: 'static', prefix: 'fd00:1::/64', gateway: 'fd00:1::1' }, ra: 'stateful', dhcp6_range: { start: 'fd00:1::100', end: 'fd00:1::1ff' } });
    await change(inp(m.el, 'lan.untagged.v6.dhcp6_range.start'), '');
    await change(inp(m.el, 'lan.untagged.v6.dhcp6_range.end'), '');
    expect(live.cfg().lan.untagged?.v6?.dhcp6_range).toBeUndefined();
    await change(sel(m.el, 'lan.untagged.v6'), 'track');
    expect(live.cfg().lan.untagged?.v6?.addressing).toEqual({ kind: 'track', pd_subnet_id: 0 });
    // Off is sent as null (the controller keeps it off, see config.rs).
    await change(sel(m.el, 'lan.untagged.v6'), 'off');
    expect(m.transport.callsTo('PATCH', '/config/drafts').at(-1)?.body).toMatchObject({ patch: { lan: { untagged: { v6: null } } } });
    expect(live.cfg().lan.untagged?.v6).toBeUndefined();
    await change(sel(m.el, 'lan.untagged.v6'), 'off');
    await toggle(inp(m.el, 'lan.untagged.dhcp4.enabled'), false);
    expect(live.cfg().lan.untagged?.dhcp4).toMatchObject({ enabled: false, pool_start: '192.168.50.10' });
    expect(inp(m.el, 'lan.untagged.dhcp4.pool_start')).toBeNull();
    await toggle(inp(m.el, 'lan.untagged.dhcp4.enabled'), true);
    expect(live.cfg().lan.untagged?.dhcp4?.enabled).toBe(true);
    await change(inp(m.el, 'lan.untagged.v4'), '');
    expect(live.cfg().lan.untagged?.v4).toBeUndefined();
    // Clients: DNS servers, reservations, routes, managed network.
    await change(m.el.querySelector('textarea[data-path="lan.untagged.dns_servers"]') as HTMLTextAreaElement, '192.168.50.2\n, 192.168.50.3');
    await click(m.el, 'Add reservation');
    await change(inp(m.el, 'lan.untagged.reservations[0].mac'), '00:11:22:33:44:55');
    await change(inp(m.el, 'lan.untagged.reservations[0].ip'), '192.168.50.5');
    await change(inp(m.el, 'lan.untagged.reservations[0].hostname'), 'nas');
    await change(inp(m.el, 'lan.untagged.reservations[0].hostname'), '');
    await click(m.el, 'Add static route');
    await change(inp(m.el, 'lan.untagged.static_routes[0].dest'), '10.20.0.0/16');
    expect(live.cfg().lan.untagged?.static_routes).toEqual([]);
    await change(inp(m.el, 'lan.untagged.static_routes[0].via'), '192.168.50.9');
    expect(live.cfg().lan.untagged?.static_routes).toHaveLength(1);
    await toggle(inp(m.el, 'lan.untagged.managed_network'), true);
    await toggle(inp(m.el, 'lan.preserve_existing'), true);
    expect(live.cfg().lan.untagged).toMatchObject({
      dns_servers: ['192.168.50.2', '192.168.50.3'],
      reservations: [{ mac: '00:11:22:33:44:55', ip: '192.168.50.5', hostname: null, duid: null, ipv6: null }],
      static_routes: [{ dest: '10.20.0.0/16', via: '192.168.50.9', descr: '' }],
      managed_network: true,
    });
    expect(live.cfg().lan.preserve_existing).toBe(true);
    expect(live.refused()).toBe(0);
    // Off: the LAN port carries only VLANs.
    await toggle(inp(m.el, 'lan.untagged'), false);
    expect(live.cfg().lan.untagged).toBeUndefined();
  });

  it('a network without DHCP gets the pool defaults when DHCP is turned on', async () => {
    const live = liveDraft({ ...DESIRED, lan: { untagged: { ...newNet('LAN', '192.168.9.0/24', { kind: 'none' }, 0), dhcp4: null }, preserve_existing: false } });
    m = await wizardAt('LAN/VLANs', live.responders);
    expect(inp(m.el, 'lan.untagged.dhcp4.enabled').checked).toBe(false);
    expect(inp(m.el, 'lan.untagged.dhcp4.pool_start')).toBeNull();
    await toggle(inp(m.el, 'lan.untagged.dhcp4.enabled'), true);
    expect(live.cfg().lan.untagged?.dhcp4).toMatchObject({ enabled: true, pool_start: '192.168.9.100', pool_end: '192.168.9.199' });
  });

  it('uses the selected LAN, WAN and management networks when suggesting a VLAN', async () => {
    const live = liveDraft({
      ...DESIRED,
      lan: { untagged: newNet('Existing', '10.0.10.0/24', DESIRED.wan.v6, 0), preserve_existing: true },
      wan: { ...DESIRED.wan, mode4: { kind: 'static4', addr: '10.0.20.7/24', gw: '10.0.20.1' } },
      mgmt: { ...DESIRED.mgmt, v4: '10.0.30.0/30', host4: '10.0.30.1', guest4: '10.0.30.2' },
    });
    m = await wizardAt('LAN/VLANs', live.responders);
    await click(m.el, 'Add VLAN');
    expect(live.cfg().lan.untagged?.v4).toBe('10.0.10.0/24');
    expect(live.cfg().vlans[0]?.net.v4).toBe('10.0.40.0/24');
    await change(inp(m.el, 'lan.untagged.v4'), '10.0.0.0/8');
    await click(m.el, 'Add VLAN');
    expect(text(m.ctx.notify.el)).toContain('No free VLAN');
    expect(live.cfg().vlans).toHaveLength(1);
  });

  it('adds, edits and removes VLANs, and maps their issues', async () => {
    const live = liveDraft(DESIRED, [
      { path: 'vlans[0].net.v4', severity: 'error', message: 'overlaps LAN', req: 'NET-008' },
      { path: 'vlans[0].net.v6.addressing', severity: 'error', message: 'tracking requires DHCPv6-PD', req: 'NET-005' },
      { path: 'vlans[0].net.reservations[0].ip', severity: 'error', message: 'outside the subnet', req: 'NET-005' },
      { path: 'vlans[0].net.reservations[0]', severity: 'warning', message: 'duplicate', req: 'NET-005' },
      { path: 'vlans', severity: 'warning', message: 'many VLANs', req: 'NET-008' },
    ]);
    m = await wizardAt('LAN/VLANs', live.responders);
    await click(m.el, 'Add VLAN');
    await click(m.el, 'Add VLAN');
    expect(live.cfg().vlans.map((v) => v.id)).toEqual([10, 20]);
    expect(text(m.el)).toContain('VLAN 20: VLAN20');
    await change(inp(m.el, 'vlans[1].id'), '30');
    await change(inp(m.el, 'vlans[1].id'), '5000');
    expect(text(m.el)).toContain('between 1 and 4094');
    await change(inp(m.el, 'vlans[0].net.name'), 'IoT');
    await click(m.el, 'Add reservation');
    expect(live.cfg().vlans[0]?.net.reservations).toEqual([]);
    await change(inp(m.el, 'vlans[0].net.reservations[0].mac'), '00:11:22:33:44:55');
    await change(inp(m.el, 'vlans[0].net.reservations[0].ip'), '10.0.10.5');
    expect(live.cfg().vlans.map((v) => [v.id, v.net.name, v.net.reservations.length])).toEqual([
      [10, 'IoT', 1],
      [30, 'VLAN20', 0],
    ]);
    await change(sel(m.el, 'vlans[0].net.v6'), 'track');
    await click(m.el, 'Validate');
    expect(text(inp(m.el, 'vlans[0].net.v4').parentElement as HTMLElement)).toContain('overlaps LAN');
    expect(text(sel(m.el, 'vlans[0].net.v6').parentElement as HTMLElement)).toContain('tracking requires DHCPv6-PD');
    const resv = m.el.querySelector('[data-path="vlans[0].net.reservations"]') as HTMLElement;
    expect(text(resv)).toContain('outside the subnet');
    expect(text(resv)).toContain('duplicate');
    expect(text(m.el.querySelector('.net-form .issues') as HTMLElement)).toContain('vlans: many VLANs');
    expect(live.refused()).toBe(0);
    await click(m.el, 'Remove VLAN 10');
    expect(live.cfg().vlans.map((v) => v.id)).toEqual([30]);
  });
});

describe('management form', () => {
  it('edits the management network and takes the suggestion', async () => {
    const live = liveDraft(DESIRED);
    m = await wizardAt('Management', live.responders);
    expect(m.el.querySelector('textarea[data-path="mgmt"]')).toBeNull();
    await change(inp(m.el, 'mgmt.v4'), '10.255.253.0/30');
    await change(inp(m.el, 'mgmt.host4'), '10.255.253.1');
    await change(inp(m.el, 'mgmt.guest4'), '10.255.253.2');
    await change(inp(m.el, 'mgmt.v6'), 'fd00:255::/64');
    await change(inp(m.el, 'mgmt.opnsense_api_port'), '8443');
    await change(inp(m.el, 'mgmt.guestd_port'), '9443');
    expect(live.cfg().mgmt).toEqual({ v4: '10.255.253.0/30', host4: '10.255.253.1', guest4: '10.255.253.2', v6: 'fd00:255::/64', opnsense_api_port: 8443, guestd_port: 9443 });
    await change(inp(m.el, 'mgmt.v6'), '');
    expect(live.cfg().mgmt.v6).toBeUndefined();
    expect(text(m.el)).toContain('Skipped (in use on this host): 10.0.0.0/30');
    await click(m.el, 'Use suggestion');
    expect(live.cfg().mgmt).toEqual({ ...DESIRED.mgmt, v6: undefined });
  });

  it('without a suggestion says so', async () => {
    m = await wizardAt('Management', { ...liveDraft(DESIRED).responders, 'GET /network/mgmt-proposal': { proposal: null, rejected: [] } });
    expect(text(m.el)).toContain('Suggested management network');
    expect(Array.from(m.el.querySelectorAll('button')).some((b) => b.textContent === 'Use suggestion')).toBe(false);
  });
});

describe('settings that miss required fields', () => {
  const LAN = { ...DESIRED, lan: { untagged: newNet('LAN', '192.168.1.0/24', { kind: 'none' }, 0), preserve_existing: false } };
  const patches = (): number => (m as Mounted).transport.callsTo('PATCH', '/config/drafts').length;

  it('address syntax matches the types of the controller', () => {
    for (const s of ['0.0.0.0', '203.0.113.255']) expect(isIpv4(s), s).toBe(true);
    for (const s of ['', '1.2.3', '1.2.3.4.5', '01.2.3.4', '1.2.3.256', '1.2.3.x']) expect(isIpv4(s), s).toBe(false);
    for (const s of ['::', '::1', 'fd00:1::1', '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:1.2.3.4', '::ffff:1.2.3.4', 'FE80::A']) expect(isIpv6(s), s).toBe(true);
    for (const s of ['', ':', ':::', '1::2::3', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7::8', '1:2:3:4:5:6:7:8:9', 'fe80::1%eth0', '12345::', '1.2.3.4::', ':1:2:3:4:5:6:7:8']) expect(isIpv6(s), s).toBe(false);
    expect([isNet4('10.0.0.0/8'), isNet4('10.0.0.0'), isNet4('10.0.0.0/33'), isNet4('10.0.0.0/08')]).toEqual([true, false, false, false]);
    expect([isNet6('fd00::/64'), isNet6('fd00::/129'), isNet6('10.0.0.0/8')]).toEqual([true, false, false]);
    expect([isMac('00:11:22:aa:BB:ff'), isMac('00-11-22-33-44-55'), isMac('001122334455'), isMac('00:11:22:33:44')]).toEqual([true, true, false, false]);
    expect([net('10.0.0.0/8'), net('fd00::/8')]).toEqual([null, null]);
    expect(net('x')).toContain('not a network');
  });

  it('the test controller refuses what the Rust types cannot hold', () => {
    expect(unparsable(LAN)).toBeNull();
    expect(unparsable({ ...DESIRED, wan: { ...DESIRED.wan, mode4: { kind: 'static4', addr: '', gw: '' } } })).toContain('wan.mode4.addr');
    expect(unparsable({ ...DESIRED, wan: { ...DESIRED.wan, custom_dhcp_options: [{ code: 300, value: 'x' }] } })).toContain('code');
  });

  it('a static WAN address survives the other steps, blocks the plan, and can be undone', async () => {
    const live = liveDraft(DESIRED);
    m = await wizardAt('WAN', live.responders);
    await change(sel(m.el, 'wan.mode4'), 'static4');
    await change(inp(m.el, 'wan.mode4.addr'), '203.0.113.10');
    expect(text(m.el)).toContain('not an IPv4 address with prefix length');
    await change(inp(m.el, 'wan.mode4.addr'), '203.0.113.10/24');
    expect(patches()).toBe(0);
    expect(text(m.el.querySelector('.edit-status') as HTMLElement)).toContain('WAN static IPv4 address');
    // Other settings are still saved.
    await change(inp(m.el, 'wan.mtu'), '1400');
    expect(live.cfg().wan).toMatchObject({ mtu: 1400, mode4: { kind: 'pppoe' } });
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'DNS');
    await click(m.el, 'Plan');
    expect(text(m.ctx.notify.el)).toContain('Some settings are not saved yet');
    expect(m.transport.calls.some((c) => c.path.endsWith('/plan'))).toBe(false);
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'Review plan & activate');
    await click(m.el, 'Activate');
    expect(m.transport.callsTo('POST', '/setup/activate')).toHaveLength(0);
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'WAN');
    expect(sel(m.el, 'wan.mode4').value).toBe('static4');
    expect(inp(m.el, 'wan.mode4.addr').value).toBe('203.0.113.10/24');
    await click(m.el, 'Undo');
    expect(sel(m.el, 'wan.mode4').value).toBe('pppoe');
    // Choosing the draft's own mode again also drops the held one.
    await change(sel(m.el, 'wan.v6'), 'static6');
    await change(sel(m.el, 'wan.v6'), 'none');
    expect(m.el.querySelector('.incomplete-edit')).toBeNull();
    await click(m.el, 'Validate');
    expect(text(m.ctx.notify.el)).toContain('Validation passed.');
    expect(live.refused()).toBe(0);
  });

  it('a static LAN prefix is saved with its gateway, a DHCPv6 range with both ends', async () => {
    const live = liveDraft(LAN);
    m = await wizardAt('LAN/VLANs', live.responders);
    const v6 = 'lan.untagged.v6';
    await change(sel(m.el, v6), 'static');
    await change(inp(m.el, `${v6}.addressing.gateway`), 'fd00:1::1');
    expect(patches()).toBe(0);
    await change(inp(m.el, `${v6}.addressing.prefix`), 'fd00:1::/64');
    expect(live.cfg().lan.untagged?.v6?.addressing).toEqual({ kind: 'static', prefix: 'fd00:1::/64', gateway: 'fd00:1::1' });
    expect(m.el.querySelector('.held-note')).toBeNull();
    await change(sel(m.el, `${v6}.ra`), 'stateful');
    await change(inp(m.el, `${v6}.dhcp6_range.start`), 'fd00:1::10');
    expect(live.cfg().lan.untagged?.v6?.dhcp6_range ?? null).toBeNull();
    expect(text(m.el)).toContain('LAN: static IPv6: not saved yet');
    // SLAAC has no range: nothing is left to fill in.
    await change(sel(m.el, `${v6}.ra`), 'slaac');
    expect(m.el.querySelector('.held-note')).toBeNull();
    expect(live.cfg().lan.untagged?.v6).toMatchObject({ ra: 'slaac' });
    expect(live.refused()).toBe(0);
  });

  it('DHCP on a network too small for the default pool waits for the pool', async () => {
    const live = liveDraft({ ...LAN, lan: { ...LAN.lan, untagged: { ...newNet('LAN', '192.168.1.0/28', { kind: 'none' }, 0), dhcp4: null } } });
    m = await wizardAt('LAN/VLANs', live.responders);
    const d4 = 'lan.untagged.dhcp4';
    await toggle(inp(m.el, `${d4}.enabled`), true);
    expect(patches()).toBe(0);
    await toggle(inp(m.el, `${d4}.enabled`), false);
    expect(m.el.querySelector('.held-note')).toBeNull();
    await toggle(inp(m.el, `${d4}.enabled`), true);
    await change(inp(m.el, `${d4}.pool_start`), '192.168.1.2');
    await change(inp(m.el, `${d4}.pool_end`), '192.168.1.14');
    expect(live.cfg().lan.untagged?.dhcp4).toMatchObject({ enabled: true, pool_start: '192.168.1.2', pool_end: '192.168.1.14' });
    expect(live.refused()).toBe(0);
  });

  it('holds one new row per table, keeps it while other fields are saved, and checks every cell', async () => {
    const live = liveDraft(LAN);
    m = await wizardAt('LAN/VLANs', live.responders);
    const row = 'lan.untagged.reservations[0]';
    await click(m.el, 'Add reservation');
    expect(button(m.el, 'Add reservation').disabled).toBe(true);
    await change(inp(m.el, `${row}.mac`), '0011');
    expect(text(m.el)).toContain('MAC: not a MAC address');
    await change(inp(m.el, `${row}.mac`), '00:11:22:33:44:55');
    await change(inp(m.el, 'lan.untagged.name'), 'Home');
    expect(live.cfg().lan.untagged).toMatchObject({ name: 'Home', reservations: [] });
    expect(inp(m.el, `${row}.mac`).value).toBe('00:11:22:33:44:55');
    await change(inp(m.el, `${row}.ip`), '192.168.1.5');
    expect(live.cfg().lan.untagged?.reservations).toEqual([{ mac: '00:11:22:33:44:55', ip: '192.168.1.5', hostname: null, duid: null, ipv6: null }]);
    expect(m.el.querySelectorAll('[data-path="lan.untagged.reservations"] tbody tr')).toHaveLength(1);
    expect(button(m.el, 'Add reservation').disabled).toBe(false);
    await change(inp(m.el, `${row}.ip`), 'x');
    expect(text(m.el)).toContain('IPv4: not an IPv4 address');
    // A new row can be removed before it was ever saved.
    const before = patches();
    await click(m.el, 'Add static route');
    await click(m.el.querySelector('[data-path="lan.untagged.static_routes"]') as HTMLElement, 'Remove');
    expect(patches()).toBe(before);
    expect(m.el.querySelector('.incomplete-edit')).toBeNull();
    await change(m.el.querySelector('textarea[data-path="lan.untagged.dns_servers"]') as HTMLTextAreaElement, '192.168.1.2\nresolver');
    expect(text(m.el)).toContain('resolver: not an IP address');
    expect(live.cfg().lan.untagged?.dns_servers).toEqual([]);
  });

  it('held settings follow their VLAN, and go with a removed network', async () => {
    const live = liveDraft({ ...LAN, vlans: [10, 20].map((id) => ({ id, net: newNet(`V${id}`, `10.0.${id}.0/24`, { kind: 'none' }, 0) })) });
    m = await wizardAt('LAN/VLANs', live.responders);
    await change(sel(m.el, 'vlans[0].net.v6'), 'static');
    await change(sel(m.el, 'vlans[1].net.v6'), 'static');
    await change(inp(m.el, 'vlans[1].net.v6.addressing.prefix'), 'fd00:20::/64');
    await change(sel(m.el, 'lan.untagged.v6'), 'static');
    await click(m.el, 'Remove VLAN 10');
    expect(inp(m.el, 'vlans[0].net.v6.addressing.prefix').value).toBe('fd00:20::/64');
    await toggle(inp(m.el, 'lan.untagged'), false);
    expect(m.ctx.config.incompleteLabels()).toEqual(['V20: static IPv6']);
    await click(m.el, 'Undo incomplete settings');
    expect(m.ctx.config.incompleteLabels()).toEqual([]);
    expect(sel(m.el, 'vlans[0].net.v6').value).toBe('off');
  });

  it('discarding the draft forgets held settings', async () => {
    const live = liveDraft(DESIRED);
    m = await wizardAt('WAN', live.responders);
    await change(sel(m.el, 'wan.mode4'), 'static4');
    await m.ctx.config.discard();
    await settle();
    expect(sel(m.el, 'wan.mode4').value).toBe('pppoe');
  });

  it('a held group the controller refuses stays in the form for correction', async () => {
    const live = liveDraft(DESIRED);
    let refuse = true;
    const patch = live.responders['PATCH /config/drafts/:id'] as (c: { body?: unknown }) => unknown;
    m = await wizardAt('WAN', {
      ...live.responders,
      'PATCH /config/drafts/:id': (c: { body?: unknown }) => {
        if (refuse) throw new ApiError(422, { code: 'validation_failed', message: 'gateway not accepted', issues: [], request_id: null, operation_id: null, conflict: null });
        return patch(c);
      },
    });
    await change(sel(m.el, 'wan.mode4'), 'static4');
    await change(inp(m.el, 'wan.mode4.addr'), '203.0.113.10/24');
    await change(inp(m.el, 'wan.mode4.gw'), '203.0.113.9');
    expect(text(m.el.querySelector('.refused-edit') as HTMLElement)).toContain('gateway not accepted');
    expect(m.ctx.config.saveFailed.peek()).toBe(false);
    expect((m.el.querySelector('.edit-fields') as HTMLFieldSetElement).disabled).toBe(false);
    expect(inp(m.el, 'wan.mode4.gw').value).toBe('203.0.113.9');
    refuse = false;
    await change(inp(m.el, 'wan.mode4.gw'), '203.0.113.1');
    expect(live.cfg().wan.mode4).toMatchObject({ kind: 'static4', addr: '203.0.113.10/24', gw: '203.0.113.1' });
    expect(m.el.querySelector('.refused-edit')).toBeNull();
    expect(m.el.querySelector('.incomplete-edit')).toBeNull();
  });

  it('a lost connection keeps the completed settings as an unsaved edit', async () => {
    const live = liveDraft(DESIRED);
    let down = true;
    const patch = live.responders['PATCH /config/drafts/:id'] as (c: { body?: unknown }) => unknown;
    m = await wizardAt('WAN', {
      ...live.responders,
      'PATCH /config/drafts/:id': (c: { body?: unknown }) => {
        if (down) throw new ApiError(0, null, 'connection lost');
        return patch(c);
      },
    });
    await change(sel(m.el, 'wan.mode4'), 'static4');
    await change(inp(m.el, 'wan.mode4.addr'), '203.0.113.10/24');
    await change(inp(m.el, 'wan.mode4.gw'), '203.0.113.1');
    expect(m.ctx.config.saveFailed.peek()).toBe(true);
    expect(m.ctx.config.incompleteLabels()).toEqual([]);
    down = false;
    await click(m.el, 'Retry save');
    expect(live.cfg().wan.mode4).toMatchObject({ kind: 'static4', addr: '203.0.113.10/24', gw: '203.0.113.1' });
    expect(m.ctx.config.saveFailed.peek()).toBe(false);
  });
});

describe('focus and pointer while the form is refreshed', () => {
  const NET = { ...DESIRED, wan: { ...DESIRED.wan, mode4: { kind: 'dhcp4' as const, client_id: null } }, lan: { untagged: newNet('LAN', '192.168.1.0/24', { kind: 'none' }, 0), preserve_existing: false } };
  const focused = (): string | undefined => (document.activeElement as HTMLElement | null)?.dataset['path'];
  const press = (el: Element): boolean => el.dispatchEvent(new Event('pointerdown', { bubbles: true }));
  const release = (): boolean => document.dispatchEvent(new Event('pointerup'));
  /** Types into a field and leaves it for `next`, as a press on `next` does. */
  const leave = async (from: HTMLInputElement, value: string, next: HTMLElement): Promise<void> => {
    from.focus();
    from.value = value;
    press(next);
    from.dispatchEvent(new Event('change', { bubbles: true }));
    next.focus();
    await settle();
  };

  it('a button pressed while the previous field is saved still acts, on the saved settings', async () => {
    const live = liveDraft({ ...NET, vlans: [{ id: 10, net: newNet('V10', '10.0.10.0/24', { kind: 'none' }, 0) }] });
    m = await wizardAt('LAN/VLANs', live.responders);
    const add = button(m.el, 'Add VLAN');
    await leave(inp(m.el, 'vlans[0].net.name'), 'Guests', add);
    expect(live.cfg().vlans.map((v) => v.net.name)).toEqual(['Guests']);
    // Replaced between press and release, the button would never be clicked.
    expect(add.isConnected).toBe(true);
    release();
    add.click();
    await settle();
    expect(live.cfg().vlans.map((v) => v.net.name)).toEqual(['Guests', 'VLAN20']);
    expect(add.isConnected).toBe(false);
  });

  it('a checkbox or list pressed while the previous field is saved keeps both changes', async () => {
    const live = liveDraft({ ...NET, vlans: [{ id: 10, net: newNet('V10', '10.0.10.0/24', { kind: 'none' }, 0) }] });
    m = await wizardAt('LAN/VLANs', live.responders);
    const box = inp(m.el, 'vlans[0].net.managed_network');
    await leave(inp(m.el, 'vlans[0].net.name'), 'Guests', box);
    release();
    box.checked = true;
    box.dispatchEvent(new Event('change', { bubbles: true }));
    await settle();
    expect(live.cfg().vlans[0]?.net).toMatchObject({ name: 'Guests', managed_network: true });
    const list = sel(m.el, 'vlans[0].net.v6');
    const matches = list.matches.bind(list);
    let open = true;
    list.matches = ((q: string) => (q === ':open' ? open : matches(q))) as typeof list.matches;
    await leave(inp(m.el, 'vlans[0].net.name'), 'Visitors', list);
    release();
    await settle();
    expect(list.isConnected).toBe(true);
    open = false;
    list.value = 'track';
    list.dispatchEvent(new Event('change', { bubbles: true }));
    await settle();
    expect(list.isConnected).toBe(false);
    expect(live.cfg().vlans[0]?.net).toMatchObject({ name: 'Visitors', managed_network: true, v6: { addressing: { kind: 'track' } } });
  });

  it('the status above the form keeps its height while the pointer is pressed', async () => {
    const live = liveDraft(NET);
    m = await wizardAt('WAN', live.responders);
    await change(sel(m.el, 'wan.mode4'), 'static4');
    await change(inp(m.el, 'wan.mode4.addr'), '203.0.113.10/24');
    const validate = button(m.el, 'Validate');
    const status = m.el.querySelector('.edit-status') as HTMLElement;
    const before = status.innerHTML;
    await leave(inp(m.el, 'wan.mode4.gw'), '203.0.113.1', validate);
    expect(live.cfg().wan.mode4.kind).toBe('static4');
    expect(status.innerHTML).toBe(before);
    expect(m.el.querySelector('.held-note')).not.toBeNull();
    release();
    validate.click();
    await settle();
    expect(text(status)).toContain('Draft saved');
    expect(m.el.querySelector('.incomplete-edit, .held-note')).toBeNull();
    expect(text(m.ctx.notify.el)).toContain('Validation passed.');
  });

  it('a press that ends without a click lets the form refresh', async () => {
    const live = liveDraft(NET);
    m = await wizardAt('WAN', live.responders);
    const add = button(m.el, 'Add DHCP option');
    await leave(inp(m.el, 'wan.mtu'), '1400', add);
    expect(add.isConnected).toBe(true);
    release();
    await settle();
    expect(add.isConnected).toBe(false);
    expect(focused()).toBe('wan.custom_dhcp_options.add');
  });

  it('Undo stands before the fields, and the focus never falls out of the form', async () => {
    const live = liveDraft(NET);
    m = await wizardAt('WAN', live.responders);
    await change(sel(m.el, 'wan.mode4'), 'static4');
    const order = [...m.el.querySelectorAll<HTMLElement>('.net-form [data-path]')].map((n) => n.dataset['path']);
    expect(order.slice(0, 5)).toEqual(['wan.mode4.undo', 'wan.mode4', 'wan.mode4.addr', 'wan.mode4.gw', 'wan.v6']);
    const undo = button(m.el, 'Undo');
    undo.focus();
    undo.click();
    await settle();
    expect(focused()).toBe('wan.mode4');
    // Add leads to the new row; removing that row leads to a control that is left.
    await click(m.el, 'Add DHCP option');
    expect(focused()).toBe('wan.custom_dhcp_options[0].code');
    const remove = button(m.el, 'Remove');
    remove.focus();
    remove.click();
    await settle();
    expect(focused()).toBe('wan.custom_dhcp_options.add');
  });
});
