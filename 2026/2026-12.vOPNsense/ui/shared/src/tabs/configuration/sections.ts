// Requirements: CFG-001, CFG-002, NET-001, PRX-007, CERT-001, CERT-002, CERT-005, CACHE-008, AV-002, UPD-001, UPD-002, DAT-003, DAT-004, UPD-004, VM-004, FAIL-001, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42883cc1-28ae-4e9d-a4d4-a756af8f532f
// Configuration sections after setup (design 21.2): the editable fields of
// `DesiredConfig` per section and the operational panels (discovery, CA,
// updates, backups, VM lifecycle, failure policy, diagnostics,
// deactivate-and-restore, components and compatibility).
import { actionButton } from '../../components/action';
import { advisoryList } from '../../components/advisories';
import { approvalsPanel } from '../../components/approvals';
import { imageRetentionPanel } from '../../components/images';
import { confirmDialog, formDialog } from '../../components/dialog';
import type { FieldDef } from '../../components/form';
import { badge, val } from '../../components/value';
import { h } from '../../dom';
import { fmtBool, fmtBytes, fmtCount, fmtDuration, fmtMbps, fmtTs, humanize } from '../../format';
import type {
  AvLimits,
  AvLimitsProvenance,
  BackupInfo,
  LimitProvenance,
  ConfigFormat,
  FailOpenDisclosure,
  FailurePolicy,
  ImportConfig,
  NicInfo,
  WanMode,
} from '../../generated/index';
import { resource } from '../../store/resource';
import { signal } from '../../store/signal';
import { grid, kv, loaded, panel, toolbar, type ViewContext } from '../../view';
import { CONFIRMATION_PHRASES, MIN_PASSPHRASE_LEN } from '../../generated/constants';
import { configPage, type ConfigPageOptions } from './page';

/** Typed confirmation phrases of destructive operations (CFG-002). */
export const PHRASES = CONFIRMATION_PHRASES;

const f = (path: string, label: string, kind: FieldDef['kind'], extra: Partial<FieldDef> = {}): FieldDef => ({ path, label, kind, ...extra });

/** Section field definitions (paths of `DesiredConfig`). */
export const FIELDS = {
  network: [
    f('interfaces.wan', 'WAN NIC (identity from discovery)', 'json'),
    f('interfaces.lan', 'LAN NIC (identity from discovery)', 'json'),
    f('wan.mode4', 'WAN IPv4 mode', 'json', { help: '{"kind":"dhcp4","client_id":null} | {"kind":"static4",...} | {"kind":"pppoe",...}' }),
    f('wan.v6', 'WAN IPv6', 'json'),
    f('wan.vlan', 'WAN VLAN tag', 'optional-number'),
    f('wan.mac', 'WAN MAC override', 'optional-text'),
    f('wan.mtu', 'WAN MTU', 'optional-number'),
    f('wan.custom_dhcp_options', 'WAN DHCP options', 'json'),
    f('lan.untagged', 'LAN (untagged network)', 'json'),
    f('lan.preserve_existing', 'Preserve existing LAN settings', 'bool'),
    f('vlans', 'VLANs', 'json'),
    f('mgmt', 'Management network', 'json'),
    f('dns.mode', 'DNS mode', 'select', { options: ['recursive', 'forward'] }),
    f('dns.upstreams', 'DNS upstreams', 'list'),
    f('dns.dot', 'DNS over TLS', 'bool'),
    f('dns.dot_server_name', 'DoT server name', 'optional-text'),
    f('dns.local_domain', 'Local domain', 'text'),
  ],
  firewall: [
    f('firewall.port_forwards', 'Port forwards', 'json'),
    f('firewall.inter_vlan_exceptions', 'Inter-VLAN exceptions (default: isolated)', 'json'),
  ],
  inspection: [
    f('ids.mode', 'IDS/IPS mode', 'select', { options: ['ids', 'ips'] }),
    f('ids.sources', 'Rule sources', 'list', { help: 'et_open, abuse_ch_sslbl, abuse_ch_urlhaus, abuse_ch_threatfox' }),
    f('proxy.block_quic', 'Block QUIC for enrolled clients', 'bool'),
    f('proxy.quic_exceptions', 'QUIC exceptions', 'list'),
    f('exclusions', 'Exclusion policy', 'json'),
  ],
  clients: [
    f('enrollment.probe_host', 'Trust probe host', 'text'),
    f('enrollment.managed_networks', 'Managed networks', 'list'),
    f('enrollment.probe_ttl_secs', 'Probe validity (s)', 'number'),
    f('enrollment.conflict_window_secs', 'Address conflict window (s)', 'number'),
    f('enrollment.stale_after_secs', 'Binding stale after (s)', 'number'),
    f('enrollment.trust_fail_threshold', 'Trust failure threshold', 'number'),
    f('enrollment.trust_fail_window_secs', 'Trust failure window (s)', 'number'),
    f('enroll_page.enabled_networks', 'Download page networks', 'list'),
    f('enroll_page.port', 'Download page port', 'number'),
    f('enroll_page.auto_disable_after_hours', 'Disable download page after (h)', 'optional-number'),
  ],
  ca: [
    f('ca.algorithm', 'Key algorithm', 'select', { options: ['rsa2048', 'rsa3072', 'rsa4096', 'ecdsa_p256', 'ecdsa_p384'] }),
    f('ca.validity_days', 'Validity (days)', 'number'),
    f('ca.expiry_warning_days', 'Expiry warning (days)', 'number'),
    f('ca.rotation_overlap_days', 'Rotation overlap (days)', 'number'),
  ],
  proxyCache: [
    f('proxy.explicit_enabled', 'Explicit proxy', 'bool'),
    f('proxy.explicit_port', 'Explicit proxy port', 'number'),
    f('proxy.transparent_http_port', 'Transparent HTTP port', 'number'),
    f('proxy.transparent_https_port', 'Transparent HTTPS port', 'number'),
    f('proxy.memory_cache', 'Memory cache', 'bytes'),
    f('proxy.hold_window', 'Inspection hold window', 'bytes'),
    f('cache.enabled', 'Disk cache', 'bool'),
    f('cache.max_object', 'Maximum object size', 'bytes'),
    f('cache.reserve_override', 'Free-space reserve override', 'optional-bytes'),
    f('cache.ceiling', 'Cache ceiling', 'optional-bytes'),
    f('cache.quarantine_quota_pct', 'Quarantine quota (%)', 'number'),
  ],
  antivirus: [f('av.approved_limits', 'Approved limits', 'json'), f('av.alert_exceeds_max', 'Alert when limits exceed maximum', 'bool')],
  storage: [
    f('storage.runtime_root', 'Runtime root', 'optional-text', { readonly: true, help: 'Changed only by setup or restore.' }),
    f('telemetry.retention_days', 'Telemetry retention (days)', 'number'),
    f('telemetry.ceiling', 'Telemetry size ceiling', 'bytes'),
  ],
  updates: [f('updates.phased', 'Phased updates', 'bool'), f('updates.check_interval_hours', 'Check interval (h)', 'number')],
  vm: [
    f('resources.vcpus', 'vCPUs', 'number'),
    f('resources.memory', 'Memory', 'bytes'),
    f('resources.system_disk', 'System disk', 'bytes'),
    f('resources.cache_disk', 'Cache disk', 'bytes'),
    f('resources.cpu_pinning', 'CPU pinning', 'json'),
    f('resources.hugepages', 'Huge pages', 'bool'),
  ],
  startup: [f('startup.autostart', 'Start automatically at boot', 'bool')],
  failure: [f('failure.policy', 'Failure policy', 'select', { options: ['fail_closed', 'fail_open'], readonly: true, help: 'Changed below with the required disclosures.' })],
} satisfies Record<string, readonly FieldDef[]>;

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

function networkExtras(ctx: ViewContext): HTMLElement {
  const ifs = resource(ctx.scope, ctx.store, () => ctx.api.interfaces(), { refreshMs: 5000 });
  const inv = resource(ctx.scope, ctx.store, () => ctx.api.hostInventory(), { collectedAt: (v) => v.collected_at });
  const proposal = resource(ctx.scope, ctx.store, () => ctx.api.mgmtProposal());
  const setPppoe = actionButton({
    label: 'Set PPPoE password',
    notify: ctx.notify,
    run: async () => {
      const d = await ctx.config.ensureDraft();
      const mode: WanMode = d.config.wan.mode4;
      if (mode.kind !== 'pppoe') throw new Error('WAN IPv4 mode is not PPPoE');
      const r = await formDialog({ title: 'PPPoE password', fields: [{ name: 'pw', label: 'Password', type: 'password', required: true }] });
      if (!r) return null;
      return ctx.config.patch({}, { [mode.secret]: r['pw'] ?? '' });
    },
  });
  return h(
    'div',
    null,
    panel(
      'Discovery',
      toolbar(actionButton({ label: 'Rediscover host', notify: ctx.notify, run: () => ctx.api.rediscover() }), setPppoe),
      loaded(ctx, inv, (v) =>
        grid(
          ['NIC', 'MAC', 'Driver', 'Kind', 'Link', 'Speed', 'Addresses', 'Default route', 'IOMMU group', 'Master', 'Managed by', 'Role'],
          v.nics.map((n) => [
            n.identity.name,
            n.identity.perm_mac,
            n.driver,
            n.identity.kind,
            val(fmtBool(n.carrier)),
            val(fmtMbps(n.speed_mbps)),
            n.addresses.join(', ') || '(none)',
            n.default_route ? 'yes' : 'no',
            val(n.iommu_group === null ? null : String(n.iommu_group)),
            n.master ?? '(none)',
            managedBy(n) ?? '(none)',
            val(n.role),
          ]),
          'Host NICs',
        ),
      ),
      // The inventory's own findings (per-NIC ethtool facts such as fixed
      // VLAN filtering, the runtime root sharing a filesystem): only the
      // inventory collects them, so the prerequisites view never shows them.
      loaded(ctx, inv, (v) => advisoryList(v.advisories)),
      loaded(ctx, ifs, (v) => grid(['Interface', 'Role', 'Link'], v.interfaces.map((i) => [i.name, i.role, val(fmtBool(i.link))]), 'Interfaces')),
    ),
    panel(
      'Management network proposal',
      loaded(ctx, proposal, (p) => [
        p.proposal ? kv([['Host network', p.proposal.v4], ['Host address', p.proposal.host4], ['Guest address', p.proposal.guest4]]) : val(null, 'no proposal'),
        p.rejected.length ? h('p', { class: 'muted' }, `Rejected candidates: ${p.rejected.join(', ')}`) : null,
        p.proposal
          ? actionButton({ label: 'Use proposal', notify: ctx.notify, run: () => ctx.config.edit('mgmt', p.proposal) })
          : null,
      ]),
    ),
  );
}

function inspectionExtras(ctx: ViewContext): HTMLElement {
  const ex = resource(ctx.scope, ctx.store, () => ctx.api.exclusions());
  return panel(
    'Exclusions approval',
    loaded(ctx, ex, (v) => [
      kv([
        ['Policy version', v.policy.version],
        ['Approved', val(fmtTs(v.policy.approved_at), 'not approved')],
        ['Approved by', val(v.policy.approved_by, 'not approved')],
      ]),
      grid(
        ['Category', 'Target', 'Reason'],
        v.policy.entries.map((e) => [humanize(e.category), e.target.kind === 'domain' ? e.target.name : e.target.net, e.reason]),
        'Exclusions',
      ),
      actionButton({ label: 'Approve exclusions', kind: 'primary', notify: ctx.notify, run: () => ctx.api.setExclusions(v) }),
    ]),
    h('p', null, h('a', { href: '#/filtering/rules' }, 'IDS rule review and mode → Filtering › Rules')),
  );
}

function clientsExtras(ctx: ViewContext): HTMLElement {
  const page = resource(ctx.scope, ctx.store, () => ctx.api.downloadPage(), { topics: ['clients'] });
  return panel(
    'Enrollment download page',
    loaded(ctx, page, (p) => [
      kv([
        ['Enabled', p.enabled ? 'yes' : 'no'],
        ['Networks', p.networks.join(', ') || '(none)'],
        ['URLs', p.urls.join(' ') || '(none)'],
        ['Disables at', val(fmtTs(p.disable_at), 'no automatic disable')],
        ['Downloads', val(fmtCount(p.downloads))],
      ]),
      actionButton({
        label: p.enabled ? 'Disable download page' : 'Enable download page',
        notify: ctx.notify,
        run: () => {
          const cfg = ctx.config.applied.peek().value?.config.enroll_page;
          return ctx.api.setDownloadPage({
            enabled: !p.enabled,
            networks: cfg?.enabled_networks ?? p.networks,
            auto_disable_hours: cfg?.auto_disable_after_hours ?? null,
          });
        },
      }),
    ]),
    h('p', null, h('a', { href: '#/proxy/clients' }, 'Client list and enrollment actions → Proxy › Clients')),
  );
}

function caExtras(ctx: ViewContext): HTMLElement {
  const ca = resource(ctx.scope, ctx.store, () => ctx.api.ca(), { topics: ['clients'] });
  return h(
    'div',
    null,
    panel(
      'CA identity and verification',
      loaded(ctx, ca, (s) => [
        grid(
          ['Generation', 'State', 'Subject', 'Serial', 'SHA-256 fingerprint', 'Valid from', 'Valid until', 'Clients'],
          s.generations.map((g) => [String(g.generation), badge(g.state, `ca-${g.state}`), g.subject, h('code', null, g.serial_hex), h('code', null, g.fp_sha256), val(fmtTs(g.not_before)), val(fmtTs(g.not_after)), String(g.clients)]),
          'CA generations',
        ),
        s.rotation ? h('p', null, `Rotation in progress (operation ${s.rotation}).`) : null,
      ]),
      toolbar(
        actionButton({
          label: 'Export enrollment package',
          notify: ctx.notify,
          run: async () => {
            const blob = await ctx.api.transport.download(ctx.api.caPackagePath());
            ctx.save(blob, 'vopnsense-enrollment.zip');
            return blob;
          },
        }),
        actionButton({ label: 'Start rotation', notify: ctx.notify, confirm: () => confirmDialog({ title: 'Start CA rotation', message: 'A next CA generation is created; clients must trust it before commit.' }), run: () => ctx.api.caRotate() }),
        actionButton({ label: 'Commit rotation', notify: ctx.notify, confirm: () => confirmDialog({ title: 'Commit CA rotation', message: 'The next generation becomes active.', danger: true }), run: () => ctx.api.caRotation('commit') }),
        actionButton({ label: 'Abort rotation', notify: ctx.notify, run: () => ctx.api.caRotation('abort') }),
        actionButton({
          label: 'Mark compromised',
          kind: 'danger',
          notify: ctx.notify,
          run: async () => {
            const r = await formDialog({
              title: 'Mark CA generation compromised',
              message: 'Interception with this generation stops; clients must remove it.',
              fields: [{ name: 'generation', label: 'Generation', type: 'number', required: true }],
              phrase: PHRASES.compromised,
              danger: true,
            });
            if (!r) return null;
            return ctx.api.caCompromised({ generation: Number(r['generation']), confirmation: PHRASES.compromised });
          },
        }),
      ),
    ),
    panel(
      'Removal instructions',
      h('p', null, 'On each client, remove the CA by its fingerprint with the client utility from the enrollment package:'),
      h('pre', null, './Install-vOPNsenseCA.ps1 -Action Remove -ExpectedSha256 <fingerprint>'),
      h('p', null, 'Then de-enroll the client in Proxy › Clients so that its traffic is no longer intercepted.'),
    ),
  );
}

/** How an effective limit was established (AV-002). */
export function provenanceText(p: LimitProvenance | undefined): string | null {
  if (p === undefined) return null;
  switch (p.kind) {
    case 'probed':
      return `probed ${fmtTs(p.at) ?? ''}`.trim();
    case 'configured':
      return 'configured (not probed)';
    case 'unverified':
      return 'unverified';
  }
}

const LIMIT_KEYS: readonly (keyof AvLimits & keyof AvLimitsProvenance)[] = [
  'stream_max_length',
  'max_scan_size',
  'max_file_size',
  'max_recursion',
  'max_files',
  'max_embedded_pe',
  'max_scan_time_ms',
];

function limitsRows(l: AvLimits): [string, string | null][] {
  return [
    ['Stream max length', fmtBytes(l.stream_max_length)],
    ['Max scan size', fmtBytes(l.max_scan_size)],
    ['Max file size', fmtBytes(l.max_file_size)],
    ['Max recursion', fmtCount(l.max_recursion)],
    ['Max files', fmtCount(l.max_files)],
    ['Max embedded PE', fmtBytes(l.max_embedded_pe)],
    ['Max scan time', fmtDuration(l.max_scan_time_ms)],
  ];
}

function proxyCacheExtras(ctx: ViewContext): HTMLElement {
  const cap = resource(ctx.scope, ctx.store, () => ctx.api.cacheCapacity(), { topics: ['cache'] });
  return panel(
    'Cache capacity',
    loaded(ctx, cap, (c) => [
      kv([
        ['Squid cache_dir', val(fmtBytes(c.squid_cache_dir))],
        ['Cache disk', val(fmtBytes(c.cache_disk))],
        ['Quarantine quota', val(fmtBytes(c.quarantine_quota))],
        ['Reserve', `${fmtBytes(c.reserve) ?? ''} (${humanize(c.reserve_basis)})`],
        ['Committed', val(fmtBytes(c.committed))],
        ['Host available', val(fmtBytes(c.host_available))],
        ['Host free', val(fmtBytes(c.host_fs_free))],
        ['Binding constraint', humanize(c.binding)],
        ['Admission', c.admission_allowed ? 'allowed' : 'suspended'],
      ]),
      c.warnings.length ? h('ul', { class: 'warnings' }, c.warnings.map((w) => h('li', null, humanize(w)))) : null,
    ]),
    actionButton({
      label: 'Purge cache',
      kind: 'danger',
      notify: ctx.notify,
      confirm: () => confirmDialog({ title: 'Purge the whole cache', message: 'Every cached object is removed.', phrase: PHRASES.purge, danger: true }),
      run: () => ctx.api.purgeCache({ confirmation: PHRASES.purge }),
    }),
  );
}

function antivirusExtras(ctx: ViewContext): HTMLElement {
  const lim = resource(ctx.scope, ctx.store, () => ctx.api.avLimits());
  return panel(
    'Effective limits',
    loaded(ctx, lim, (r) => {
      const eff = r.effective ? limitsRows(r.effective) : null;
      return [
        grid(
          ['Limit', 'Configured', 'Effective (verified)', 'Provenance'],
          limitsRows(r.configured).map(([k, v], i) => {
            const key = LIMIT_KEYS[i];
            return [
              k,
              val(v),
              val(eff ? (eff[i]?.[1] ?? null) : null, 'not verified'),
              val(r.provenance && key ? provenanceText(r.provenance[key]) : null, 'no provenance reported'),
            ];
          }),
          'Antivirus limits',
        ),
        kv([
          ['Verified', val(fmtTs(r.verified_at), 'never verified')],
          ['Memory budget', val(fmtBytes(r.budget))],
          ['Supported formats', val(r.supported_formats.length ? r.supported_formats.join(', ') : null, 'not reported by the scanner')],
        ]),
        r.mismatches.length ? h('ul', { class: 'warnings' }, r.mismatches.map((m) => h('li', null, m))) : null,
      ];
    }),
    actionButton({ label: 'Verify limits', notify: ctx.notify, run: () => ctx.api.verifyAvLimits() }),
  );
}

/** Guest firmware items (`opnsense:*`) take a VM snapshot before applying. */
export function isGuestFirmware(id: string): boolean {
  return id.startsWith('opnsense:');
}

function updatesExtras(ctx: ViewContext): HTMLElement {
  const upd = resource(ctx.scope, ctx.store, () => ctx.api.updates(), { topics: ['operations'] });
  const adv = resource(ctx.scope, ctx.store, () => ctx.api.advisories());
  const selected = new Set<string>();
  return h(
    'div',
    null,
    panel(
      'Updates',
      toolbar(
        actionButton({ label: 'Check now', notify: ctx.notify, run: () => ctx.api.checkUpdates() }),
        actionButton({
          label: 'Apply selected',
          kind: 'primary',
          notify: ctx.notify,
          run: async () => {
            const report = upd.state.peek().value;
            const items = report?.items.filter((i) => selected.has(i.id)) ?? [];
            if (items.length === 0) throw new Error('select at least one update');
            const disruptive = items.some((i) => i.disruptive);
            const virt = new Set(report?.virtualization);
            const firmware = items.some((i) => isGuestFirmware(i.id));
            const r = await formDialog({
              title: 'Apply updates',
              message: h(
                'div',
                null,
                h('p', null, items.map((i) => `${i.entry.component} ${i.entry.installed ?? '?'} → ${i.entry.available ?? '?'}`).join('; ')),
                items.some((i) => virt.has(i.id))
                  ? h('p', { class: 'warning' }, 'Virtualization components (QEMU, libvirt, OVMF) take effect only after the next VM restart.')
                  : null,
              ),
              fields: firmware
                ? [{ name: 'snapshot_only', label: 'If the guest config.xml cannot be exported, continue with the VM disk snapshot alone', type: 'checkbox' }]
                : [],
              ...(disruptive ? { phrase: PHRASES.update, danger: true } : {}),
            });
            if (!r) return null;
            return ctx.api.applyUpdates(
              { items: items.map((i) => i.id), confirmation: disruptive ? PHRASES.update : null },
              { snapshot_only: r['snapshot_only'] === 'true' },
            );
          },
        }),
      ),
      loaded(ctx, upd, (r) => [
        kv([['Last check', val(fmtTs(r.checked_at), 'never checked')]]),
        grid(
          ['', 'Component', 'Installed', 'Available', 'Compatible', 'Qualified', 'Disruptive', 'Interruption', 'Virtualization', 'Approval'],
          r.items.map((i) => [
            h('input', {
              type: 'checkbox',
              'aria-label': `Select ${i.entry.component}`,
              checked: selected.has(i.id),
              onchange: (e: Event) => ((e.target as HTMLInputElement).checked ? selected.add(i.id) : selected.delete(i.id)),
            }),
            i.entry.component,
            val(i.entry.installed),
            val(i.entry.available),
            val(fmtBool(i.entry.compatible)),
            i.entry.qualified ? 'yes' : 'no',
            i.disruptive ? badge('disruptive', 'disruptive') : 'no',
            val(i.expected_interruption_secs === null ? null : fmtDuration(i.expected_interruption_secs * 1000)),
            r.virtualization.includes(i.id) ? badge('after VM restart', 'virtualization') : 'no',
            i.requires_approval ? 'required' : 'not required',
          ]),
          'Updates',
        ),
      ]),
    ),
    panel(
      'Security advisories',
      loaded(ctx, adv, (a) => [
        kv([['Fetched', val(fmtTs(a.fetched_at), 'never fetched')]]),
        grid(
          ['Advisory', 'Source', 'Component', 'Severity', 'CVSS', 'Applicability', 'Affected', 'Remediation'],
          a.advisories.map((x) => [x.id, x.source, x.component, badge(x.severity, `sev-${x.severity}`), val(x.cvss === null ? null : x.cvss.toFixed(1)), humanize(x.applicable), x.affected_versions, humanize(x.remediation)]),
          'Advisories',
        ),
      ]),
    ),
  );
}

/**
 * The inspection CA a backup holds: its shortened SHA-256 fingerprint (full
 * value as tooltip), whether its key is included, and a badge when restoring
 * it would change the CA identity (`ca_change`).
 */
export function backupCa(b: BackupInfo): HTMLElement {
  if (b.ca_fingerprint === null) return h('span', null, 'none');
  return h(
    'span',
    null,
    h('code', { title: b.ca_fingerprint }, `${b.ca_fingerprint.slice(0, 16)}…`),
    b.includes_ca_key ? ' with key' : ' certificate only',
    b.ca_change ? [' ', badge('differs from active', 'ca-change')] : null,
  );
}

function backupsExtras(ctx: ViewContext): HTMLElement {
  const list = resource(ctx.scope, ctx.store, () => ctx.api.backups(), { topics: ['operations'] });
  const lastExport = signal<string | null>(null);
  const passField = { name: 'passphrase', label: 'Passphrase (encrypted backups)', type: 'password' } as const;
  /**
   * Restore keeping the active inspection CA. A backup whose CA (with its
   * key) differs from the active one (`ca_change`) is restored with
   * `keep_ca`, so enrolled clients keep working; adopting its CA is the
   * separate "Restore with its CA" action.
   */
  const restore = (b: BackupInfo): HTMLButtonElement =>
    actionButton({
      label: 'Restore',
      kind: 'danger',
      notify: ctx.notify,
      run: async () => {
        const r = await formDialog({
          title: `Restore backup ${b.id}`,
          message: h(
            'div',
            null,
            h('p', null, 'The current configuration and state are replaced by the backup.'),
            b.ca_change
              ? h(
                  'p',
                  { class: 'hint' },
                  b.ca_restore_blocked === null
                    ? 'This backup holds a different inspection CA than the active one. This restore keeps the active CA, so enrolled clients keep working; to adopt the CA of the backup instead, use "Restore with its CA".'
                    : `This backup holds a different inspection CA than the active one. This restore keeps the active CA, so enrolled clients keep working; adopting the CA of the backup is unavailable: ${b.ca_restore_blocked}.`,
                )
              : null,
          ),
          fields: [passField],
          phrase: PHRASES.restore,
          danger: true,
        });
        if (!r) return null;
        return ctx.api.restoreBackup(b.id, { passphrase: r['passphrase'] || null, confirmation: PHRASES.restore }, { keep_ca: b.ca_change });
      },
    });
  const restoreCa = (id: string): HTMLButtonElement =>
    actionButton({
      label: 'Restore with its CA',
      kind: 'danger',
      title: 'Restore the backup together with the inspection CA it holds (CA identity change)',
      notify: ctx.notify,
      run: async () => {
        const r = await formDialog({
          title: `Restore backup ${id} and change the CA identity`,
          message: h(
            'div',
            null,
            h('p', null, 'The current configuration and state are replaced by the backup, and the inspection CA of the backup replaces the active one.'),
            h('p', { class: 'warning' }, 'Every enrolled client must trust the restored CA again; until then their HTTPS inspection fails. The controller asks for a separate approval.'),
          ),
          fields: [passField],
          phrase: PHRASES.restoreCaChange,
          danger: true,
        });
        if (!r) return null;
        return ctx.api.restoreBackup(id, { passphrase: r['passphrase'] || null, confirmation: PHRASES.restoreCaChange });
      },
    });
  /**
   * "Restore with its CA" only for a backup whose CA differs from the active
   * one (`ca_change`) and only when the controller would accept it; when it
   * would refuse (compromised CA, CA install unsupported) the reason is shown
   * instead of an action that always fails.
   */
  const caRestoreAction = (b: BackupInfo): HTMLElement | null => {
    if (!b.ca_change) return null;
    if (b.ca_restore_blocked !== null) return h('span', { class: 'hint ca-restore-blocked', title: b.ca_restore_blocked }, 'CA restore unavailable');
    return restoreCa(b.id);
  };
  return h(
    'div',
    null,
    panel(
      'Backups',
      actionButton({
        label: 'Create backup',
        notify: ctx.notify,
        run: async () => {
          const r = await formDialog({
            title: 'Create backup',
            fields: [
              { name: 'passphrase', label: `Passphrase (optional, encrypts secrets; at least ${MIN_PASSPHRASE_LEN} characters)`, type: 'password', minLength: MIN_PASSPHRASE_LEN },
              { name: 'note', label: 'Note' },
            ],
          });
          if (!r) return null;
          return ctx.api.createBackup({ passphrase: r['passphrase'] || null, note: r['note'] || null });
        },
      }),
      loaded(ctx, list, (b) =>
        grid(
          ['Backup', 'Created', 'Size', 'Revision', 'Encrypted', 'Reason', 'Note', 'Inspection CA', ''],
          b.backups.map((x) => [
            x.id,
            val(fmtTs(x.created_at)),
            val(fmtBytes(x.size)),
            val(x.revision === null ? null : String(x.revision)),
            x.encrypted ? 'yes' : 'no',
            x.reason,
            x.note ?? '',
            backupCa(x),
            h('span', { class: 'actions' }, restore(x), caRestoreAction(x)),
          ]),
          'Backups',
        ),
      ),
    ),
    panel(
      'Import and export',
      toolbar(
        ...(['toml', 'json'] as const).map((format: ConfigFormat) =>
          actionButton({
            label: `Export ${format.toUpperCase()} (secret-free)`,
            notify: ctx.notify,
            run: async () => {
              const blob = await ctx.api.transport.download(ctx.api.exportConfigPath({ format }));
              ctx.save(blob, `vopnsense-config.${format}`);
              return blob;
            },
          }),
        ),
        actionButton({
          label: 'Protected export (with secrets)',
          notify: ctx.notify,
          run: async () => {
            const r = await formDialog({ title: 'Protected export', fields: [{ name: 'passphrase', label: `Passphrase (at least ${MIN_PASSPHRASE_LEN} characters)`, type: 'password', required: true, minLength: MIN_PASSPHRASE_LEN }] });
            if (!r) return null;
            return ctx.api.protectedExport({ format: 'toml', passphrase: r['passphrase'] ?? '' });
          },
          onDone: (acc) => {
            if (acc) lastExport.set(acc.operation_id);
          },
        }),
        actionButton({
          label: 'Download protected export',
          title: 'One-time download once the export operation succeeded (after its approval)',
          notify: ctx.notify,
          run: async () => {
            const r = await formDialog({
              title: 'Download protected export',
              message: 'The export can be downloaded once; it is deleted afterwards or when it expires.',
              fields: [{ name: 'operation', label: 'Export operation id', value: lastExport.peek() ?? '', required: true }],
            });
            if (!r) return null;
            const id = (r['operation'] ?? '').trim();
            const blob = await ctx.api.transport.download(ctx.api.protectedExportPath(id));
            ctx.save(blob, `vopnsense-config-${id}.vopx`);
            lastExport.set(null);
            return blob;
          },
        }),
        actionButton({
          label: 'Import',
          notify: ctx.notify,
          run: async () => {
            const r = await formDialog({
              title: 'Import configuration',
              message: 'The import is validated and becomes a draft; nothing is applied until you plan and apply it.',
              fields: [
                { name: 'format', label: 'Format (toml or json)', value: 'toml', required: true },
                { name: 'content', label: 'Content', type: 'textarea', required: true },
              ],
            });
            if (!r) return null;
            const body: ImportConfig = { content: r['content'] ?? '', format: r['format'] === 'json' ? 'json' : 'toml' };
            const d = await ctx.api.importConfig(body);
            ctx.config.adopt(d);
            ctx.navigate({ tab: 'configuration', view: 'network' });
            return d;
          },
        }),
      ),
    ),
  );
}

function vmExtras(ctx: ViewContext): HTMLElement {
  const vm = resource(ctx.scope, ctx.store, () => ctx.api.vm(), { refreshMs: 5000, topics: ['operations'] });
  const foreign = resource(ctx.scope, ctx.store, () => ctx.api.foreignVms());
  const tail = resource(ctx.scope, ctx.store, () => ctx.api.consoleTail());
  const act = (action: 'start' | 'stop' | 'restart' | 'force-stop', label: string): HTMLButtonElement =>
    actionButton({
      label,
      kind: action === 'force-stop' ? 'danger' : 'normal',
      notify: ctx.notify,
      run: async () => {
        if (action === 'start') return ctx.api.vmAction(action, { confirmation: null });
        const force = action === 'force-stop';
        const ok = await confirmDialog({
          title: `${label} the OPNsense VM`,
          message: 'Routing and protection are interrupted while the VM is down; the failure policy applies.',
          danger: true,
          ...(force ? { phrase: PHRASES.forceStop } : {}),
        });
        if (!ok) return null;
        return ctx.api.vmAction(action, { confirmation: force ? PHRASES.forceStop : null });
      },
    });
  return h(
    'div',
    null,
    panel(
      'VM lifecycle',
      loaded(ctx, vm, (s) =>
        kv([
          ['State', humanize(s.state)],
          ['vCPUs', String(s.vcpus)],
          ['Memory (allocated)', val(fmtBytes(s.memory))],
          ['Memory (actual)', val(fmtBytes(s.memory_actual))],
          ['Guest agent', s.guest_agent ? 'connected' : 'not connected'],
          ['Uptime', val(s.uptime_secs === null ? null : fmtDuration(s.uptime_secs * 1000))],
          ['Autostart', s.autostart ? 'yes' : 'no'],
        ]),
      ),
      toolbar(act('start', 'Start'), act('stop', 'Stop'), act('restart', 'Restart'), act('force-stop', 'Force stop')),
    ),
    panel('Other virtual machines', loaded(ctx, foreign, (r) => grid(['Name', 'Hypervisor', 'Running', 'Conflicts'], r.vms.map((x) => [x.name, x.hypervisor, x.running ? 'yes' : 'no', x.conflicts ? badge('conflict', 'conflict') : 'no']), 'Foreign VMs'))),
    panel('Console', loaded(ctx, tail, (t) => [h('pre', { class: 'console' }, t.lines.join('\n')), t.truncated ? h('p', { class: 'muted' }, 'Truncated.') : null])),
  );
}

function startupExtras(ctx: ViewContext): HTMLElement {
  return panel(
    'Automatic startup now',
    h('p', null, 'Sets the boot-time start of the controller and VM directly (also recorded in the configuration).'),
    toolbar(
      actionButton({ label: 'Enable', notify: ctx.notify, run: () => ctx.api.setStartup({ autostart: true }) }),
      actionButton({ label: 'Disable', notify: ctx.notify, run: () => ctx.api.setStartup({ autostart: false }) }),
    ),
  );
}

/** Disclosures to acknowledge before selecting fail-open (FAIL-001). */
export const DISCLOSURE_TEXT: Record<FailOpenDisclosure, string> = {
  absent_protections:
    'While fail-open is active, routed traffic continues without IDS/IPS, TLS inspection, antivirus or cache protection.',
  explicit_proxy_unavailable: 'Clients configured for the explicit proxy lose connectivity through it during fail-open.',
};

function failureExtras(ctx: ViewContext): HTMLElement {
  const st = resource(ctx.scope, ctx.store, () => ctx.api.failure(), { topics: ['state'] });
  const ev = resource(ctx.scope, ctx.store, () => ctx.api.failureEvents(), { topics: ['state'] });
  const choose = (policy: FailurePolicy): HTMLButtonElement =>
    actionButton({
      label: policy === 'fail_open' ? 'Select fail-open' : 'Select fail-closed',
      kind: policy === 'fail_open' ? 'danger' : 'normal',
      notify: ctx.notify,
      run: async () => {
        if (policy === 'fail_closed') return ctx.api.setFailurePolicy({ policy, acknowledged: [] });
        const keys = Object.keys(DISCLOSURE_TEXT) as FailOpenDisclosure[];
        const r = await formDialog({
          title: 'Select fail-open',
          message: 'Acknowledge each disclosure:',
          fields: keys.map((k) => ({ name: k, label: DISCLOSURE_TEXT[k], type: 'checkbox' as const })),
          phrase: PHRASES.failOpen,
          danger: true,
        });
        if (!r) return null;
        const acknowledged = keys.filter((k) => r[k] === 'true');
        if (acknowledged.length !== keys.length) throw new Error('every disclosure must be acknowledged for fail-open');
        return ctx.api.setFailurePolicy({ policy, acknowledged });
      },
    });
  return h(
    'div',
    null,
    panel(
      'Failure policy',
      loaded(ctx, st, (s) => [
        h('p', null, h('span', { class: `policy policy-${s.policy}` }, s.policy === 'fail_open' ? 'Fail-open' : 'Fail-closed')),
        kv([
          ['Disclosures acknowledged', s.disclosures.map((d) => humanize(d)).join(', ') || '(none)'],
          ['Active failure', s.active ? `${humanize(s.active.class)}: ${s.active.reason} since ${fmtTs(s.active.started_at) ?? ''}` : 'none'],
        ]),
      ]),
      toolbar(choose('fail_closed'), choose('fail_open')),
    ),
    panel(
      'Failure events',
      loaded(ctx, ev, (l) =>
        grid(
          ['Class', 'Policy', 'Reason', 'Started', 'Ended', 'Absent protections'],
          l.events.map((e) => [humanize(e.class), e.policy, e.reason, val(fmtTs(e.started_at)), val(fmtTs(e.ended_at), 'ongoing'), e.absent_protections.join(', ') || '(none)']),
          'Failure events',
        ),
      ),
    ),
  );
}

function diagnosticsExtras(ctx: ViewContext): HTMLElement {
  return panel(
    'Collect diagnostics',
    h('p', null, 'Creates a redacted diagnostics archive in the runtime root. Nothing is sent anywhere.'),
    actionButton({
      label: 'Collect',
      kind: 'primary',
      notify: ctx.notify,
      run: async () => {
        const r = await formDialog({
          title: 'Collect diagnostics',
          fields: [
            { name: 'console_tail', label: 'Include VM console tail', type: 'checkbox', value: 'true' },
            { name: 'privileged_journal', label: 'Include privileged journal', type: 'checkbox', value: 'true' },
            { name: 'config', label: 'Include configuration (secret-free)', type: 'checkbox', value: 'true' },
            { name: 'note', label: 'Note' },
          ],
        });
        if (!r) return null;
        return ctx.api.diagnostics({
          console_tail: r['console_tail'] === 'true',
          privileged_journal: r['privileged_journal'] === 'true',
          config: r['config'] === 'true',
          events_since: null,
          note: r['note'] || null,
        });
      },
    }),
  );
}

function deactivateExtras(ctx: ViewContext): HTMLElement {
  const caps = resource(ctx.scope, ctx.store, () => ctx.api.hostCaptures());
  const run = (captureId: string | null): HTMLButtonElement =>
    actionButton({
      label: captureId ? `Restore capture ${captureId}` : 'Deactivate and restore latest capture',
      kind: 'danger',
      notify: ctx.notify,
      confirm: () =>
        confirmDialog({
          title: 'Deactivate vOPNsense',
          message: 'The VM stops, routing through vOPNsense ends and the captured host network configuration is restored.',
          phrase: PHRASES.deactivate,
          danger: true,
        }),
      run: () => ctx.api.deactivateRestore({ capture_id: captureId, confirmation: PHRASES.deactivate }),
    });
  return panel(
    'Deactivate and restore',
    loaded(ctx, caps, (l) =>
      grid(['Capture', 'Captured', 'Reason', 'Files', ''], l.captures.map((c) => [c.id, val(fmtTs(c.captured_at)), c.reason, String(c.files.length), run(c.id)]), 'Host network captures'),
    ),
    run(null),
  );
}

function componentsExtras(ctx: ViewContext): HTMLElement {
  const ver = resource(ctx.scope, ctx.store, () => ctx.api.versions());
  const pre = resource(ctx.scope, ctx.store, () => ctx.api.prerequisites(), { topics: ['operations'] });
  return h(
    'div',
    null,
    panel(
      'Components and compatibility',
      loaded(ctx, ver, (r) => [
        grid(
          ['Component', 'Installed', 'Available', 'Compatible', 'Qualified', 'Source', 'Checked', 'Status'],
          r.inventory.map((e) => [
            e.component,
            val(e.installed),
            val(e.available),
            val(fmtBool(e.compatible)),
            e.qualified ? 'yes' : 'no',
            e.source,
            val(fmtTs(e.checked_at)),
            e.status.kind === 'ok' ? 'ok' : `check failed: ${e.status.error}`,
          ]),
          'Version inventory',
        ),
        r.qualification ? kv([['Qualification', humanize(r.qualification.status)], ['OPNsense', r.qualification.opnsense], ['FreeBSD', r.qualification.freebsd]]) : val(null, 'no qualification record'),
      ]),
    ),
    imageRetentionPanel(ctx),
    panel(
      'Host prerequisites',
      loaded(ctx, pre, (p) => [
        grid(['Package', 'Installed', 'Candidate', 'Satisfied'], p.items.map((i) => [i.package, val(i.installed, 'not installed'), val(i.candidate), i.satisfied ? 'yes' : badge('missing', 'missing')]), 'Prerequisites'),
        p.conditions.length ? h('ul', { class: 'warnings' }, p.conditions.map((c) => h('li', null, c))) : null,
        advisoryList(p.advisories, p.notes),
      ]),
      actionButton({
        label: 'Install missing prerequisites',
        notify: ctx.notify,
        confirm: () => confirmDialog({ title: 'Install prerequisites', message: 'Packages are installed on the host after authorization.' }),
        run: () => ctx.api.installPrerequisites(),
      }),
    ),
    approvalsPanel(ctx),
  );
}

/** Section page options by view id. */
export const SECTIONS: Record<string, ConfigPageOptions> = {
  network: { title: 'Network', fields: FIELDS.network, extras: networkExtras },
  firewall: { title: 'Firewall & Segmentation', fields: FIELDS.firewall, intro: 'VLANs are isolated from each other unless an exception is listed.' },
  inspection: { title: 'Inspection & Exclusions', fields: FIELDS.inspection, extras: inspectionExtras },
  clients: { title: 'Clients & Enrollment', fields: FIELDS.clients, extras: clientsExtras },
  ca: { title: 'CA', fields: FIELDS.ca, extras: caExtras },
  'proxy-cache': { title: 'Proxy & Cache', fields: FIELDS.proxyCache, extras: proxyCacheExtras },
  antivirus: { title: 'Antivirus limits', fields: FIELDS.antivirus, extras: antivirusExtras },
  storage: { title: 'Storage & Retention', fields: FIELDS.storage },
  updates: { title: 'Updates & Advisories', fields: FIELDS.updates, extras: updatesExtras },
  backups: { title: 'Backups & Restore', fields: [], extras: backupsExtras },
  vm: { title: 'VM & Resources', fields: FIELDS.vm, extras: vmExtras },
  startup: { title: 'Startup', fields: FIELDS.startup, extras: startupExtras },
  failure: { title: 'Failure behavior', fields: FIELDS.failure, extras: failureExtras },
  diagnostics: { title: 'Diagnostics', fields: [], extras: diagnosticsExtras },
  deactivate: { title: 'Deactivate & Restore', fields: [], extras: deactivateExtras },
  components: { title: 'Components & Compatibility', fields: [], extras: componentsExtras },
};

/** Builds a section view. */
export function sectionView(id: string): (ctx: ViewContext) => HTMLElement {
  return (ctx) => {
    const opts = SECTIONS[id];
    if (!opts) return h('p', null, `Unknown section ${id}`);
    return configPage(ctx, opts);
  };
}

