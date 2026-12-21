// Requirements: PRX-003, PRX-007, NET-004, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cfeb19-43f6-454e-b1ae-dc199469200f
import { afterEach, describe, expect, it } from 'vitest';
import type { DhcpClient } from '../src/generated/index';
import { newNet } from '../src/tabs/configuration/net-forms';
import { authorizeSelection } from '../src/tabs/proxy/dhcp-authorization';
import { DESIRED, NOW, draftView, plan } from './fixtures';
import { answerDialog, click, mountView, openDialog, settle, text, type Mounted } from './harness';

const original = { mac: '02:00:00:00:00:01', ip: '10.10.10.8', hostname: 'printer', duid: null, ipv6: null };
const lan = { ...newNet('LAN', '10.10.10.0/24', { kind: 'none' }, 0), reservations: [original] };
const vlans = [20, 30].map(id => ({ id, net: newNet('Net' + id, `10.10.${id}.0/24`, { kind: 'none' }, id) }));
const config = { ...DESIRED, lan: { untagged: lan, preserve_existing: true }, vlans };
const laptop: DhcpClient = {
  network: 'LAN', mac: '02:00:00:00:00:02', ip: '10.10.10.120', hostname: 'device.local',
  expires_at: NOW + 60_000, needs_reservation: true, blocked_reason: null,
};
const tablet = { ...laptop, network: 'Net30', ip: '10.10.30.160', mac: '02:00:00:00:00:03' };
const keys = [laptop, tablet].map(({ mac, ip, network }) => ({ mac, ip, network }));
let m: Mounted;
afterEach(() => m?.dispose());

async function setup() {
  let revision = 3;
  m = await mountView('proxy', 'clients', {
    'GET /clients/dhcp': { collected_at: NOW, clients: [laptop, tablet] },
    'GET /config': () => ({ config, revision, applied_at: NOW }),
    'POST /config/drafts': draftView(10, config),
    'PATCH /config/drafts/:id': draftView(11, config),
    'POST /config/drafts/:id/validate': { valid: true, issues: [] },
    'POST /config/drafts/:id/plan': { ...plan(), draft: 11, requires_approval: true, diff: [{ path: 'lan.untagged.reservations', before: '[]', after: laptop.ip }] },
    'POST /config/drafts/:id/apply': () => { revision = 11; return { operation_id: 'apply-11' }; },
    'POST /clients/dhcp': { operation_id: 'authorize' },
  });
}
const sent = () => m.transport.callsTo('POST', '/clients/dhcp');

describe('DHCP reservations during checkbox authorization', () => {
  it('reviews one minimal LAN and VLAN change and posts identities only after the apply succeeds', async () => {
    await setup();
    m.el.querySelectorAll<HTMLInputElement>('table[aria-label="LAN DHCP clients"] input').forEach(box => box.click());
    await click(m.el, 'Authorize selected');
    await settle();
    const reservation = ({ mac, ip }: DhcpClient) => ({ mac, ip, hostname: null, duid: null, ipv6: null });
    expect(m.transport.callsTo('PATCH', '/config/drafts/10')[0]?.body).toEqual({
      expected: 10, patch: {
        lan: { untagged: { reservations: [original, reservation(laptop)] } },
        vlans: [vlans[0], { id: 30, net: { ...vlans[1]?.net, reservations: [reservation(tablet)] } }],
      },
    });
    expect(text(openDialog() as HTMLElement)).toContain(laptop.ip);
    expect(sent()).toHaveLength(0);
    await answerDialog();
    await settle();
    expect(m.transport.callsTo('POST', '/config/drafts/11/approve')[0]?.body).toEqual({ plan_hash: 'ph', confirmation: null });
    expect(m.transport.callsTo('GET', '/operations/apply-11')).toHaveLength(1);
    expect(m.ctx.config.applied.peek().value?.revision).toBe(11);
    expect(sent().map(c => c.body)).toEqual([{ clients: keys }]);
  });

  it('discards an unconfirmed proposal without applying or enrolling', async () => {
    await setup();
    const task = authorizeSelection(m.ctx, [laptop]);
    await settle();
    await answerDialog({}, false);
    expect(await task).toBeNull();
    expect(m.transport.callsTo('POST', '/config/drafts/11/discard')).toHaveLength(1);
    expect(m.transport.callsTo('POST', '/config/drafts/11/apply')).toHaveLength(0);
    expect(sent()).toHaveLength(0);
  });

  it('rejects a lease reassigned during review and drops the generated draft', async () => {
    await setup();
    const result = expect(authorizeSelection(m.ctx, [laptop])).rejects.toThrow('leases or network settings changed');
    await settle();
    m.transport.responses['GET /clients/dhcp'] = { collected_at: NOW, clients: [{ ...laptop, mac: tablet.mac }] };
    await answerDialog();
    await result;
    expect(m.ctx.config.draft.peek()).toBeNull();
    expect(m.transport.callsTo('POST', '/config/drafts/11/apply')).toHaveLength(0);
    expect(sent()).toHaveLength(0);
  });

  it('leaves unrelated pending configuration intact', async () => {
    await setup();
    const prior = draftView(6);
    m.ctx.config.draft.set(prior);
    await expect(authorizeSelection(m.ctx, [laptop])).rejects.toThrow('pending configuration');
    expect(m.ctx.config.draft.peek()).toBe(prior);
    expect(m.transport.callsTo('PATCH', '/config/drafts')).toHaveLength(0);
    expect(sent()).toHaveLength(0);
  });

  it('stops on a reservation conflict, failed validation or an unconfirmed operation', async () => {
    await setup();
    await expect(authorizeSelection(m.ctx, [{ ...laptop, ip: original.ip }])).rejects.toThrow('network settings changed');
    m.transport.responses['POST /config/drafts/:id/validate'] = { valid: false, issues: [] };
    await expect(authorizeSelection(m.ctx, [laptop])).rejects.toThrow('failed validation');
    m.transport.responses['POST /config/drafts/:id/validate'] = { valid: true, issues: [] };
    m.transport.responses['GET /operations/apply-11'] = { id: 'other' };
    const result = expect(authorizeSelection(m.ctx, [laptop])).rejects.toThrow('Could not confirm');
    await settle();
    await answerDialog();
    await result;
    expect(sent()).toHaveLength(0);
  });
});
