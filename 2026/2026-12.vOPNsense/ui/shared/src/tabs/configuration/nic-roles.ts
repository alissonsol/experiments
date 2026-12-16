// Requirements: NET-002, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fd99f6-b098-4d6b-a5c9-de9d7f179cf9
// WAN/LAN role selection from the host's discovered NICs (NET-002). The
// operator picks one NIC per role from a list that shows what each port is
// (model, MAC, link, addresses, default route); the draft stores the NIC's
// stable identity (PCI path and permanent MAC), never a typed value. A
// configured NIC that discovery no longer finds stays selected and is marked
// missing: it is never silently replaced by another NIC.
import { actionButton } from '../../components/action';
import { val } from '../../components/value';
import { h } from '../../dom';
import { fmtMbps } from '../../format';
import type { HostInventory, NicIdentity, NicInfo, ValidationIssue } from '../../generated/index';
import { resource, type Resource } from '../../store/resource';
import { grid, loaded, panel, reactive, toolbar, type ViewContext } from '../../view';

/**
 * Which host network manager configures a NIC (HW-05): the NetworkManager
 * device state and connection, and the systemd-networkd `.network` file
 * (base name), or `null` when neither does.
 */
export function managedBy(n: Pick<NicInfo, 'networkd_file' | 'nm_state' | 'nm_connection'>): string | null {
  const parts: string[] = [];
  if (n.nm_state !== null) parts.push(`NetworkManager: ${n.nm_state}${n.nm_connection === null ? '' : ` (${n.nm_connection})`}`);
  if (n.networkd_file !== null) parts.push(`networkd: ${n.networkd_file.split('/').pop() ?? n.networkd_file}`);
  return parts.length ? parts.join('; ') : null;
}

/** A role a NIC can take. */
export type NicRole = 'wan' | 'lan';

const ROLES: readonly { role: NicRole; label: string; help: string }[] = [
  { role: 'wan', label: 'WAN port', help: 'The port cabled to the modem, ONT or upstream network.' },
  { role: 'lan', label: 'LAN port', help: 'The port cabled to the protected network or its switch.' },
];

/** Same physical NIC: the PCI path and permanent MAC match (the name may change). */
export function sameNic(a: NicIdentity | null | undefined, b: NicIdentity | null | undefined): boolean {
  return a != null && b != null && a.pci_path === b.pci_path && a.perm_mac === b.perm_mac;
}

/** Why a NIC cannot take a role, or `null` when it can (NET-002: dedicated physical Ethernet, no Wi-Fi). */
export function unusableReason(n: NicInfo): string | null {
  switch (n.identity.kind) {
    case 'ethernet':
      return null;
    case 'wireless':
      return 'Wi-Fi cannot be used (NET-002)';
    default:
      return 'not a physical Ethernet port (NET-002)';
  }
}

/** The NIC model from the inventory's qualification profile, if recorded. */
export function nicModel(inv: Pick<HostInventory, 'qualification_profile'>, id: NicIdentity): string | null {
  return inv.qualification_profile[`nic.pci:${id.pci_path}+${id.perm_mac}.model`] ?? null;
}

/** One-line description of a NIC for the role lists. */
export function nicLabel(n: NicInfo, model: string | null): string {
  const parts = [n.identity.name, model ?? n.driver, n.identity.perm_mac];
  parts.push(n.carrier === true ? `link up${n.speed_mbps ? ` at ${fmtMbps(n.speed_mbps) ?? ''}` : ''}` : n.carrier === false ? 'no link' : 'link unknown');
  const addrs = n.addresses.filter((a) => !a.startsWith('fe80:') && !a.startsWith('169.254.'));
  if (addrs.length) parts.push(addrs.join(', '));
  if (n.default_route) parts.push("carries the host's default route");
  return parts.join(' · ');
}

const NONE = '';
const MISSING = 'missing';

/** The role selector for one role. */
function roleSelect(
  ctx: ViewContext,
  inv: HostInventory,
  spec: (typeof ROLES)[number],
  chosen: NicIdentity | null,
  other: NicIdentity | null,
  issues: readonly ValidationIssue[],
): HTMLElement {
  const id = `nic-role-${spec.role}`;
  const found = inv.nics.findIndex((n) => sameNic(n.identity, chosen));
  const options: HTMLOptionElement[] = [h('option', { value: NONE, selected: chosen === null }, '(choose a port)')];
  if (chosen !== null && found < 0) {
    options.push(h('option', { value: MISSING, selected: true, disabled: true }, `${chosen.name} · ${chosen.perm_mac} · configured, but not found on this host`));
  }
  inv.nics.forEach((n, i) => {
    const reason = unusableReason(n) ?? (sameNic(n.identity, other) ? `already the ${spec.role === 'wan' ? 'LAN' : 'WAN'} port` : null);
    const text = nicLabel(n, nicModel(inv, n.identity)) + (reason ? ` (${reason})` : '');
    options.push(h('option', { value: String(i), selected: i === found, disabled: reason !== null && i !== found }, text));
  });
  const onchange = (e: Event): void => {
    const v = (e.target as HTMLSelectElement).value;
    if (v === MISSING) return;
    const nic = v === NONE ? null : (inv.nics[Number(v)]?.identity ?? null);
    ctx.config.edit(`interfaces.${spec.role}`, nic).catch((err: unknown) => ctx.notify.error(err));
  };
  const errId = `${id}-err`;
  const select = h('select', { id, onchange, 'aria-describedby': errId, 'aria-invalid': issues.some((i) => i.severity === 'error') ? 'true' : undefined, dataset: { path: `interfaces.${spec.role}` } }, options);
  // Set once the options exist: an option's `selected` set before it joins
  // the list is not kept by every engine.
  select.value = chosen === null ? NONE : found < 0 ? MISSING : String(found);
  return h(
    'div',
    { class: `field${issues.length ? ' has-issues' : ''}` },
    h('label', { for: id }, spec.label),
    select,
    h('div', { class: 'help' }, spec.help),
    h(
      'div',
      { class: 'field-error', id: errId, role: 'alert' },
      issues.map((i) => h('div', { class: `issue issue-${i.severity}` }, `${i.message} (${i.req})`)),
    ),
  );
}

/**
 * The role selection panel: one list per role filled from discovery, and
 * what activation does with the chosen ports.
 */
export function nicRolePanel(ctx: ViewContext, inv: Resource<HostInventory>): HTMLElement {
  const cs = ctx.config;
  return panel(
    'Choose the WAN and LAN ports',
    h(
      'p',
      null,
      'vOPNsense needs two Ethernet ports of this host: one toward the upstream network (WAN) and one toward the network it protects (LAN). ',
      'Activation hands both ports to the OPNsense VM and the host keeps no address on them, so a port that carries the host’s own network today ',
      '(its default route or your remote session) stops serving the host. Keep a third port for host administration, or administer the host from its local console.',
    ),
    loaded(ctx, inv, (v) =>
      reactive(ctx.scope, () => {
        const draft = cs.draft.get();
        const applied = cs.applied.get().value;
        const roles = (draft?.config ?? applied?.config)?.interfaces;
        const issues = cs.issues.get();
        const wan = roles?.wan ?? null;
        const lan = roles?.lan ?? null;
        const of = (role: NicRole): ValidationIssue[] => issues.filter((i) => i.path === `interfaces.${role}` || i.path.startsWith(`interfaces.${role}.`));
        const general = issues.filter((i) => i.path === 'interfaces');
        return h(
          'form',
          { class: 'config-form', onsubmit: (e: Event) => e.preventDefault() },
          roleSelect(ctx, v, ROLES[0] as (typeof ROLES)[number], wan, lan, of('wan')),
          roleSelect(ctx, v, ROLES[1] as (typeof ROLES)[number], lan, wan, of('lan')),
          general.length ? h('div', { class: 'issues', role: 'alert' }, general.map((i) => h('div', { class: `issue issue-${i.severity}` }, `${i.message} (${i.req})`))) : null,
        );
      }),
    ),
  );
}

/** The "Interfaces & roles" wizard step: the role lists and the ports found on this host. */
export function nicRoles(ctx: ViewContext): HTMLElement {
  const inv = resource(ctx.scope, ctx.store, () => ctx.api.hostInventory(), { collectedAt: (v) => v.collected_at });
  return h(
    'div',
    { class: 'nic-roles' },
    nicRolePanel(ctx, inv),
    panel(
      'Ports found on this host',
      toolbar(actionButton({ label: 'Rediscover host', notify: ctx.notify, run: () => ctx.api.rediscover() })),
      loaded(ctx, inv, (v) =>
        grid(
          ['Port', 'Model', 'MAC', 'Kind', 'Link', 'Addresses', 'Default route', 'Managed by'],
          v.nics.map((n) => [
            n.identity.name,
            nicModel(v, n.identity) ?? n.driver,
            n.identity.perm_mac,
            n.identity.kind,
            n.carrier === true ? `up${n.speed_mbps ? `, ${fmtMbps(n.speed_mbps) ?? ''}` : ''}` : n.carrier === false ? 'down' : val(null),
            n.addresses.join(', ') || '(none)',
            n.default_route ? 'yes' : 'no',
            managedBy(n) ?? '(none)',
          ]),
          'Host ports',
        ),
      ),
    ),
  );
}
