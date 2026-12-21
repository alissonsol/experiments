// Requirements: PRX-003, PRX-007, NET-004, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423a8574-d891-4d4a-8dfe-ecc73a683b8d
import type { DesiredConfig, DhcpClient, NetCfg, OperationAccepted } from '../../generated/index';
import { validOperation } from '../../store/store';
import type { ViewContext } from '../../view';
import { confirmPlan } from '../configuration/page';

const changed = 'The leases or network settings changed. Refresh the DHCP clients and select them again.';

function reservationPatch(cfg: DesiredConfig, clients: readonly DhcpClient[]): Record<string, unknown> {
  const additions = clients.filter(c => c.needs_reservation);
  let added = 0;
  function update(net: NetCfg): NetCfg {
    const rows = additions.filter(c => c.network === net.name);
    if (!rows.length) return net;
    if (!net.dhcp4?.enabled || net.managed_network) throw new Error(changed);
    const reservations = [...net.reservations];
    for (const { mac, ip } of rows) {
      if (reservations.some(r => r.mac === mac || r.ip === ip)) throw new Error(changed);
      // A lease hostname is supplied by the device. Never publish it in DNS.
      reservations.push({ mac, ip, hostname: null, duid: null, ipv6: null });
      added++;
    }
    return { ...net, reservations };
  }
  const patch: Record<string, unknown> = {};
  const lan = cfg.lan.untagged;
  if (lan) {
    const next = update(lan);
    if (next !== lan) patch.lan = { untagged: { reservations: next.reservations } };
  }
  const vlans = cfg.vlans.map(v => ({ ...v, net: update(v.net) }));
  if (vlans.some((v, i) => v.net !== cfg.vlans[i]?.net)) patch.vlans = vlans;
  if (added !== additions.length) throw new Error(changed);
  return patch;
}

async function reserve(ctx: ViewContext, clients: readonly DhcpClient[]): Promise<boolean> {
  const cs = ctx.config;
  await cs.load();
  const current = cs.applied.peek();
  if (current.error || current.status !== 'fresh' || !current.value || current.value.revision === null) {
    throw new Error('Could not read the applied configuration. Refresh and try again.');
  }
  if (cs.draft.peek() || cs.submitted.peek() || cs.retry.peek() || cs.saving.peek() || cs.saveFailed.peek()
    || cs.editConflict.peek() || cs.refused.peek() || cs.incompleteLabels().length) {
    throw new Error('Finish or discard pending configuration changes before reserving DHCP addresses.');
  }
  const draft = await cs.patch(reservationPatch(current.value.config, clients));
  let reviewed = false;
  let accepted: OperationAccepted | null;
  try {
    if (draft.base !== current.value.revision) throw new Error(changed);
    if (!await cs.validate()) throw new Error(cs.issues.peek()[0]?.message ?? 'The DHCP reservations failed validation.');
    accepted = await cs.apply(async (plan, disruptive) => {
      if (plan.draft !== draft.id || plan.base !== draft.base) throw new Error(changed);
      if (ctx.scope.disposed) return false;
      const answer = await confirmPlan(plan, disruptive);
      if (answer === false || ctx.scope.disposed) return false;
      // The operator may have left the dialog open through a lease change.
      const fresh = await ctx.api.dhcpClients();
      if (ctx.scope.disposed) return false;
      if (!clients.every(c => fresh.clients.some(r => r.network === c.network && r.mac === c.mac && r.ip === c.ip
        && r.expires_at > ctx.store.now() && r.blocked_reason === null && r.needs_reservation === c.needs_reservation))) {
        throw new Error(changed);
      }
      reviewed = true;
      return answer;
    });
  } finally {
    // Leave edits and uncertain submissions available for recovery.
    if (!reviewed && cs.draft.peek()?.id === draft.id && !cs.saving.peek()) await cs.discard();
  }
  if (!accepted) return false;
  ctx.notify.info('Applying DHCP reservations before authorizing the selected clients…');
  for (let attempt = 0; attempt < 120; attempt++) {
    const op = await ctx.api.operation(accepted.operation_id);
    if (!validOperation(op) || op.id !== accepted.operation_id || op.kind !== 'config.apply') break;
    if (op.state !== 'queued' && op.state !== 'running') {
      ctx.store.finishOperation(op);
      await cs.refreshSubmission(op);
      if (op.state === 'succeeded' && cs.applied.peek().value?.revision === draft.id) {
        ctx.notify.info('DHCP reservations applied. Checking the selected leases again…');
        return true;
      }
      break;
    }
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  throw new Error('Could not confirm the reservations. No clients were authorized. Check Operations & events.');
}

/** Recheck every selected identity on the controller after any DHCP changes. */
export async function authorizeSelection(ctx: ViewContext, clients: readonly DhcpClient[]): Promise<OperationAccepted | null> {
  if (clients.some(c => c.needs_reservation) && !await reserve(ctx, clients)) return null;
  return ctx.api.authorizeDhcpClients({ clients: clients.map(({ network, mac, ip }) => ({ network, mac, ip })) });
}
