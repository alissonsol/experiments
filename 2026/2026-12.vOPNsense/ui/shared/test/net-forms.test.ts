// Requirements: NET-003, NET-004, NET-005, NET-008, NET-009, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e6a0b9-3c1d-4f78-8a52-91d4c7e0f3a2
// Network section forms: WAN, LAN/VLANs and management are edited with
// fields, lists and row tables instead of JSON; each change sends the merge
// patch from the section's current value to the new one, so a mode switch
// leaves no keys of the old mode and "off" is sent as null; issues are shown
// next to the field whose path they name.
import { afterEach, describe, expect, it } from 'vitest';
import type { DesiredConfig, DraftView, ValidationIssue } from '../src/generated/index';
import { defaultDhcp4, diffPatch, newNet, nextVlan, parseWhole, PPPOE_SECRET, wan6Of, wanModeOf } from '../src/tabs/configuration/net-forms';
import { DESIRED, NOW } from './fixtures';
import { click, mountView, settle, text, type Mounted } from './harness';

let m: Mounted | null = null;
afterEach(() => {
  m?.dispose();
  m = null;
  document.body.innerHTML = '';
});

/** RFC 7396 merge patch, as the controller applies it. */
function mergePatch(target: unknown, patch: unknown): unknown {
  if (typeof patch !== 'object' || patch === null || Array.isArray(patch)) return patch;
  const out: Record<string, unknown> = typeof target === 'object' && target !== null && !Array.isArray(target) ? { ...(target as Record<string, unknown>) } : {};
  for (const [k, v] of Object.entries(patch as Record<string, unknown>)) {
    if (v === null) delete out[k];
    else out[k] = mergePatch(out[k], v);
  }
  return out;
}

/** A draft that applies the patches it receives, and validation issues to report. */
function liveDraft(start: DesiredConfig, issues: ValidationIssue[] = []): { cfg: () => DesiredConfig; responders: Record<string, unknown> } {
  let cfg = start;
  let id = 10;
  const view = (): DraftView => ({ id, base: 3, status: 'draft', config: cfg, issues: [] });
  return {
    cfg: () => cfg,
    responders: {
      'GET /config': { revision: 3, config: start, applied_at: NOW - 1000 },
      'POST /config/drafts': () => view(),
      'PATCH /config/drafts/:id': (c: { body?: unknown }) => {
        cfg = mergePatch(cfg, (c.body as { patch: unknown }).patch) as DesiredConfig;
        id += 1;
        return view();
      },
      'POST /config/drafts/:id/validate': { valid: issues.length === 0, issues },
    },
  };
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
    expect(live.cfg().wan.mode4).toEqual({ kind: 'static4', addr: '', gw: '' });
    await change(inp(m.el, 'wan.mode4.addr'), '203.0.113.10/24');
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
    await change(inp(m.el, 'wan.custom_dhcp_options[0].value'), '');
    expect(text(m.el)).toContain('Value: a value is required');
    expect(live.cfg().wan.vlan ?? null).toBeNull();
    expect(live.cfg().wan).toMatchObject({ mtu: 1492, mac: '02:00:00:00:00:01', custom_dhcp_options: [{ code: 60, value: 'vendor' }] });
    await click(m.el, 'Remove');
    expect(live.cfg().wan.custom_dhcp_options).toEqual([]);
    // Unchanged input sends nothing.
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

describe('LAN and VLAN form', () => {
  it('turns the untagged network on, edits it, and turns IPv6 and DHCP off as null', async () => {
    const live = liveDraft({ ...DESIRED, wan: { ...DESIRED.wan, v6: { kind: 'dhcp6_pd', prefix_len: 56, request_na: true } } });
    m = await wizardAt('LAN/VLANs', live.responders);
    expect(m.el.querySelector('textarea[data-path="lan.untagged"]')).toBeNull();
    await toggle(inp(m.el, 'lan.untagged'), true);
    expect(live.cfg().lan.untagged).toMatchObject({ name: 'LAN', v4: '192.168.1.0/24', gw4: '192.168.1.1', v6: { addressing: { kind: 'track', pd_subnet_id: 0 } } });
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
    await toggle(inp(m.el, 'lan.untagged.managed_network'), true);
    await toggle(inp(m.el, 'lan.preserve_existing'), true);
    expect(live.cfg().lan.untagged).toMatchObject({
      dns_servers: ['192.168.50.2', '192.168.50.3'],
      reservations: [{ mac: '00:11:22:33:44:55', ip: '192.168.50.5', hostname: null, duid: null, ipv6: null }],
      static_routes: [{ dest: '10.20.0.0/16', via: '', descr: '' }],
      managed_network: true,
    });
    expect(live.cfg().lan.preserve_existing).toBe(true);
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
