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
import type { DesiredConfig, HostInventory, NicIdentity, NicInfo, ValidationIssue } from '../../generated/index';
import { resource, type Resource } from '../../store/resource';
import { grid, loaded, panel, reactiveForm, toolbar, type ViewContext } from '../../view';
import { hostLanFields } from './net-forms';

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

const WIFI_BYPASS = 'Wi-Fi traffic can bypass the VM and its inspection during outages.';

/** Review the proposed route, separately from the links observed on Ubuntu. */
export function hostConnectivitySummary(cfg: DesiredConfig | undefined, inventory?: HostInventory): HTMLElement | null {
  if (!cfg) return null;
  const ip = cfg.lan.host_ipv4;
  const gateway = cfg.lan.untagged?.gw4;
  const route = !ip ? 'Ubuntu will stay off the LAN. Keep an independent connection or use the local console.' :
    !gateway || !cfg.lan.untagged?.v4 ? 'Configure the untagged LAN and its IPv4 gateway or turn off the Ubuntu LAN client.' :
      `Ubuntu will use ${ip} on the LAN and prefer the VM at ${gateway} for IPv4 internet access when reachable.`;
  return h('div', null,
    h('p', { class: 'note' }, h('strong', null, 'Ubuntu connectivity. '), route, ' The WAN stays isolated from Ubuntu.'),
    inventory ? wifiRecovery(inventory) : h('p', { class: 'warnings' }, WIFI_BYPASS));
}

function wifiRecovery(inv: HostInventory): HTMLElement {
  const radios = inv.nics.filter((n) => n.identity.kind === 'wireless');
  const connected = radios.find((n) => n.default_route && n.carrier !== false)
    ?? radios.find((n) => n.carrier ?? n.nm_state?.startsWith('connected'));
  const status = connected
    ? `Wi-Fi on ${connected.identity.name} ${connected.default_route ? 'carries a default route' : 'has a link but no reported default route'}. `
    : radios.length ? 'No active Wi-Fi link detected. ' : 'No Wi-Fi adapter detected. ';
  return h('p', { class: 'warnings', role: 'status' }, status,
    'For recovery, connect to an independent network in Ubuntu Settings → Wi-Fi (NetworkManager). Verify it works before activation. ', WIFI_BYPASS);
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
      'Choose two Ethernet ports for the OPNsense VM. Activation removes Ubuntu’s current addresses from both ports and can disconnect remote sessions.',
    ),
    loaded(ctx, inv, (v) =>
      reactiveForm(ctx, () => {
        const cfg = cs.proposed();
        const roles = cfg?.interfaces;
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
          cfg ? hostLanFields(ctx, cfg) : null,
          hostConnectivitySummary(cfg, v),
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
