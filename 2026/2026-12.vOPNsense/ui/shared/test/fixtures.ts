// Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42936de5-cb82-44ed-950f-6710a41e9e25
// Test fixtures: contract-typed payloads for every endpoint the GUI reads,
// and a fake Transport that answers them and can push stream events.
import type * as T from '../src/generated/index';
import type { ConnectionStatus, EventHandler, StatusHandler, Transport } from '../src/transport/Transport';
import { ApiError } from '../src/transport/Transport';

export const NOW = Date.UTC(2026, 11, 14, 12, 0, 0);

export function cap(id: T.CapabilityId, status: T.CapStatus = 'verified', lastVerified: number | null = NOW - 5000): T.Capability {
  return { id, enabled: true, mandatory: true, status, detail: `${id} ok`, last_verified: lastVerified };
}

export function snapshot(over: Partial<T.StateSnapshot> = {}): T.StateSnapshot {
  return {
    state: 'operational',
    reason: 'all mandatory capabilities verified',
    since: NOW - 3_600_000,
    activity: null,
    failure_policy: 'fail_closed',
    capabilities: [cap('firewall'), cap('ids_network'), cap('proxy', 'degraded'), cap('cache', 'unknown', null)],
    alarms: [
      {
        id: 'a1',
        code: 'restart-limit-reached',
        severity: 'critical',
        component: 'hypervisor',
        message: 'VM restart limit reached',
        remediation: null,
        raised_at: NOW - 60_000,
        cleared_at: null,
        acknowledged_by: null,
        acknowledged_at: null,
      },
    ],
    pending_approvals: 2,
    forwarding: 'available',
    protection: 'reduced',
    ...over,
  };
}

export function attentionItem(id: string, over: Partial<T.AttentionItem> = {}): T.AttentionItem {
  return {
    id,
    kind: { kind: 'operation_completed', operation_id: `op-${id}`, outcome: 'succeeded' },
    severity: 'info',
    created_at: NOW - 1000,
    acknowledged_by: null,
    acknowledged_at: null,
    ...over,
  };
}

export const DESIRED: T.DesiredConfig = {
  revision: 3,
  storage: { runtime_root: '/srv/vopnsense' },
  startup: { autostart: true },
  resources: { vcpus: 4, memory: 8 * 2 ** 30, system_disk: 20 * 2 ** 30, cache_disk: 100 * 2 ** 30, cpu_pinning: [], hugepages: false },
  interfaces: { wan: null, lan: null },
  wan: { mode4: { kind: 'pppoe', user: 'u', secret: 'secret:pppoe', service: null }, v6: { kind: 'none' }, vlan: null, mac: null, mtu: null, custom_dhcp_options: [] },
  lan: { untagged: null, preserve_existing: false },
  vlans: [],
  mgmt: { v4: '169.254.10.0/30', host4: '169.254.10.1', guest4: '169.254.10.2', v6: null, opnsense_api_port: 443, guestd_port: 8443 },
  dns: { mode: 'recursive', upstreams: [], dot: false, dot_server_name: null, local_domain: 'lan' },
  firewall: { port_forwards: [], inter_vlan_exceptions: [] },
  ids: { mode: 'ids', sources: ['et_open'] },
  proxy: { explicit_enabled: false, explicit_port: 3128, transparent_http_port: 3129, transparent_https_port: 3130, memory_cache: 268435456, hold_window: 1048576, block_quic: true, quic_exceptions: [] },
  enrollment: { probe_host: 'enroll-probe.vopnsense.internal', managed_networks: [], probe_ttl_secs: 600, conflict_window_secs: 300, stale_after_secs: 86400, trust_fail_threshold: 3, trust_fail_window_secs: 600 },
  exclusions: { version: '1', entries: [], approved_at: null, approved_by: null },
  av: { approved_limits: null, alert_exceeds_max: true },
  cache: { enabled: true, mandatory: true, max_object: 1073741824, reserve_override: null, ceiling: null, quarantine_quota_pct: 5 },
  telemetry: { retention_days: 30, ceiling: 21474836480 },
  updates: { phased: true, check_interval_hours: 24 },
  failure: { policy: 'fail_closed', disclosures_acknowledged: [], acknowledged_at: null, acknowledged_by: null },
  ca: { algorithm: 'rsa3072', validity_days: 825, expiry_warning_days: 30, rotation_overlap_days: 30 },
  enroll_page: { enabled_networks: [], port: 8080, auto_disable_after_hours: null },
  gui: { https_port: 47443 },
  qualification_profile: false,
};

const traffic = (n: number): T.TrafficCounters => ({ bytes: n * 1000, packets: n * 10, flows: n, requests: n });

export const secEvent: T.SecurityEvent = {
  id: 'e1',
  source_ts: NOW - 2000,
  ingest_ts: NOW - 1000,
  component: 'network_suricata',
  category: 'routed_ids',
  severity: 'high',
  src: '192.168.1.10:51000',
  dst: '203.0.113.5:443',
  proto: 'TCP',
  iface: 'vtnet1',
  vlan: 20,
  rule: { source: 'et_open', sid: 2001, rev: 3, msg: 'ET test', classtype: null },
  description: 'ET test signature',
  action: 'terminated',
  outcome: { kind: 'ips_blocked', sid: 2001, rev: 3 },
  client_id: 'c1',
  request_id: null,
  bytes_before_action: 4096,
  treatment: 'transparent_interception',
};

export const proxyTx: T.ProxyTransaction = {
  txid: 't1',
  ts: NOW - 3000,
  client_addr: '192.168.1.10',
  client_id: 'c1',
  method: 'GET',
  sanitized_url: 'https://example.org/file.iso',
  origin_host: 'example.org',
  status: 200,
  result: 'hit',
  bytes_to_client: 1000,
  bytes_from_origin: 0,
  treatment: 'transparent_interception',
  reason: null,
  outcome: { kind: 'clean' },
};

export const cacheObject: T.CacheObject = {
  key_hash: 'k1',
  sanitized_url: 'https://example.org/file.iso',
  origin_host: 'example.org',
  name: 'file.iso',
  size: 123456,
  first_retrieved: NOW - 86_400_000,
  last_request: NOW - 1000,
  last_hit: null,
  requests: 3,
  hits: 0,
  tracking_since: NOW - 86_400_000,
  freshness: { kind: 'fresh', until: NOW + 1000 },
  inspection: { kind: 'clean' },
  verdict_versions: null,
  state: 'reusable',
  residency_verified_at: NOW - 5000,
};

const versionEntry = (component: string, installed: string | null): T.VersionInventoryEntry => ({
  component,
  installed,
  available: null,
  compatible: null,
  qualified: false,
  checked_at: NOW - 1000,
  source: 'test',
  status: { kind: 'ok' },
});

const opsList: T.Operation[] = [
  {
    id: 'op1',
    kind: 'config.apply',
    domain: 'guest_config',
    state: 'failed',
    steps: [{ name: 'render', state: 'failed', started_at: NOW - 5000, ended_at: NOW - 4000, message: 'boom' }],
    progress_pct: 50,
    cancellable: false,
    requested_at: NOW - 6000,
    started_at: NOW - 5000,
    ended_at: NOW - 4000,
    message: 'boom',
    rollback: { kind: 'complete' },
    requested_by: { uid: 1000, user: 'op' },
  },
];

/** Default responses by `METHOD path` (path without query string). */
export function defaultResponses(): Record<string, unknown> {
  const accepted: T.OperationAccepted = { operation_id: 'op-x' };
  return {
    'GET /session': { user: 'op', uid: 1000, csrf_token: 'tok', expires_at: NOW + 1e6, admin_cert_fp_sha256: 'AA:BB' } satisfies T.SessionInfo,
    'POST /session/login': { user: 'op', uid: 1000, csrf_token: 'tok', expires_at: NOW + 1e6, admin_cert_fp_sha256: 'AA:BB' } satisfies T.SessionInfo,
    'GET /state': snapshot(),
    'GET /attention': { items: [] } satisfies T.AttentionList,
    'GET /attention/preferences': { uid: 1000, sound: 'chime', volume_pct: 80, repeat_interval_secs: 10, muted_until: null } satisfies T.UserAttentionPrefs,
    'GET /operations': { operations: opsList } satisfies T.OperationList,
    'GET /operations/:id': (c: Call) => ({ ...opsList[0], id: c.path.split('/').at(-1), state: 'succeeded', progress_pct: 100, message: null, steps: [] }),
    'GET /approvals': {
      approvals: [
        { id: 'ap1', kind: 'config_apply', subject_hash: 'h', summary: 'Apply revision 4', disruptive: true, impact: 'WAN interruption ~5 s', requested_at: NOW - 1000, requested_by: null, decided_at: null, decided_by: null, decision: null, expires_at: NOW + 60_000 },
        { id: 'ap2', kind: 'update', subject_hash: 'h2', summary: 'Update squid', disruptive: false, impact: null, requested_at: NOW - 1000, requested_by: { uid: 1, user: 'x' }, decided_at: null, decided_by: null, decision: null, expires_at: NOW + 60_000 },
      ],
    } satisfies T.ApprovalList,
    'GET /versions': { inventory: [versionEntry('vopnsense', '0.1.0'), versionEntry('opnsense', null)], qualification: null } satisfies T.VersionsReport,
    'GET /images': {
      available: true,
      images: [
        { file: 'OPNsense-26.7-nano-amd64.img', version: '26.7', kind: 'nano', verified_at: NOW - 5000, provisioned_ok: true, role: 'latest_verified' },
      ],
      released: [],
      limitations: ['no previous image known to provision successfully is available'],
      recorded_at: NOW - 4000,
    } satisfies T.ImageRetentionReport,
    'GET /host/inventory': {
      collected_at: NOW - 1000,
      os: 'Ubuntu 26.04',
      kernel: '7.0',
      cpus: 8,
      memory: 32 * 2 ** 30,
      kvm: true,
      iommu: false,
      nics: [
        { identity: { pci_path: 'pci-0000:03:00.0', perm_mac: '00:11:22:33:44:55', name: 'enp3s0', kind: 'ethernet' }, driver: 'igc', carrier: null, speed_mbps: null, addresses: [], default_route: false, iommu_group: null, sriov: false, role: null, master: null, networkd_file: null, nm_state: null, nm_connection: null },
      ],
      fs_total: null,
      fs_free: null,
      advisories: [],
      qualification_fingerprint: '',
      qualification_profile: {},
    } satisfies T.HostInventory,
    'GET /vm': { state: 'running', vcpus: 4, memory: 8 * 2 ** 30, memory_actual: null, guest_agent: true, uptime_secs: null, autostart: true } satisfies T.VmStatus,
    'GET /config': { revision: 3, config: DESIRED, applied_at: NOW - 1000 } satisfies T.ConfigView,
    'GET /config/revisions': { revisions: [{ id: 3, status: 'applied', parent: 2, author: 'op', created_at: NOW - 5000, applied_at: NOW - 1000, summary: 'dns' }] } satisfies T.RevisionList,
    'GET /network/interfaces': {
      interfaces: [{ name: 'vtnet0', role: 'wan', link: true, speed_mbps: 1000, rx_bytes: null, tx_bytes: 5, rx_packets: null, tx_packets: 1234567, rx_rate: null, tx_rate: 1e6, errors: null, collected_at: NOW - 500 }],
      roles: null,
    } satisfies T.InterfaceList,
    'GET /network/mgmt-proposal': { proposal: DESIRED.mgmt, rejected: ['10.0.0.0/30'] } satisfies T.MgmtProposal,
    'GET /network/host-captures': { captures: [{ id: 'cap1', captured_at: NOW - 1e6, reason: 'activation', files: ['a', 'b'] }] } satisfies T.HostCaptureList,
    'GET /filtering/stats': {
      from: NOW - 3_600_000,
      to: NOW,
      enrolled: traffic(10),
      direct: traffic(5),
      excluded: traffic(1),
      alerts: 7,
      blocks: 2,
      failure_fallback: traffic(3),
      failure_fallback_blocks: 6,
      top_rules: [{ key: '2001', count: 4 }],
      top_categories: [{ key: 'routed_ids', count: 4 }],
      top_clients: [{ key: 'c1', count: 4 }],
    } satisfies T.FilteringStats,
    'GET /filtering/events': { events: [secEvent], next_cursor: null, total: 1 } satisfies T.SecurityEventPage,
    'GET /filtering/coverage': { scope: ['Routed IPv4/IPv6 traffic'], gaps: ['QUIC when not blocked'], generated_at: NOW - 1000 } satisfies T.CoverageReport,
    'GET /ids/inventory': {
      mode: 'ids',
      version: 'v1',
      rules: [
        { sid: 2001, rev: 3, ruleset: 'et_open', msg: 'ET test', action: 'alert', pending_review: true },
        { sid: 2002, rev: 1, ruleset: 'et_open', msg: 'ET other', action: 'drop', pending_review: false },
      ],
      pending_review: 1,
    } satisfies T.IdsInventory,
    'GET /exceptions': {
      exceptions: [{ id: 'x1', scope: { kind: 'domain', name: 'bank.example' }, control: 'https_inspection', value: '*', author: 'op', created_at: NOW - 1000, expires_at: null, reason: 'banking', outcome: null }],
    } satisfies T.ExceptionList,
    'GET /clients/dhcp': { collected_at: NOW, clients: [] } satisfies T.DhcpClientList,
    'GET /clients': {
      clients: [
        {
          client: { id: 'c1', display_name: 'Laptop', kind: 'device', status: 'active', reason: null, policy_id: null, ca_generation: 1, ca_fp_sha256: 'AA', last_probe_at: NOW - 1000, last_probe_result: 'verified', trust_failed: false, created_at: NOW - 1e6, updated_at: NOW - 1000 },
          binding: { client_id: 'c1', mac: '00:11:22:33:44:66', dhcp4_reservation: '192.168.1.10', duid: null, ipv6_static: null, vlan_id: 20, network_id: 'lan', verified_at: null, conflict: true },
          addresses: ['192.168.1.10'],
        },
        {
          client: { id: 'c2', display_name: 'TV', kind: 'device', status: 'direct', reason: { kind: 'incompatible' }, policy_id: null, ca_generation: null, ca_fp_sha256: null, last_probe_at: null, last_probe_result: null, trust_failed: false, created_at: NOW - 1e6, updated_at: NOW - 1000 },
          binding: null,
          addresses: [],
        },
      ],
    } satisfies T.ClientList,
    'GET /proxy/transactions': { transactions: [proxyTx, { ...proxyTx, txid: 't2', result: 'tunnel', treatment: 'approved_tunnel' }], next_cursor: null } satisfies T.ProxyTransactionPage,
    'GET /proxy/metrics': {
      cache: {
        metrics: { window_start: NOW - 3_600_000, window_end: NOW, eligible_completed: 0, hits_completed: 0, eligible_bytes: 0, hit_bytes: 0, revalidations: 1, tunnel_requests: 2, evictions: 0, reclaimed_bytes: 0, resident_objects: 1, resident_bytes: 1000 },
        request_hit_ratio: null,
        byte_hit_ratio: null,
        savings_estimate: 0,
      },
      capacity: capacity(),
      resident_objects: 1,
      evictions: 0,
      reclaimed: 0,
      direct: traffic(3),
      tunnelled: traffic(2),
      collected_at: NOW - 1000,
    } satisfies T.ProxyMetrics,
    'GET /proxy/exclusions': { policy: { version: '1', entries: [{ category: 'banking_finance', target: { kind: 'domain', name: 'bank.example' }, reason: 'privacy' }, { category: 'custom', target: { kind: 'cidr', net: '10.0.0.0/8' }, reason: 'x' }], approved_at: null, approved_by: null } } satisfies T.ExclusionsView,
    'GET /ca': {
      generations: [{ generation: 1, state: 'active', subject: 'CN=vOPNsense CA 1', serial_hex: '5f3a9c01', fp_sha256: 'AA:BB', not_before: NOW - 1e6, not_after: NOW + 1e9, clients: 1 }],
      rotation: 'op-rot',
      zip_sha256: null, install_script_sha256: null,
      enroll_page: { enabled: false, setup_ready: false, setup_issue: null, pac_urls: [], networks: [], port: 8080, urls: [], disable_at: null, downloads: 0 },
    } satisfies T.CaStatus,
    'GET /ca/download-page': { enabled: true, setup_ready: true, setup_issue: null, pac_urls: [], networks: ['lan'], port: 8080, urls: ['http://192.168.1.1:8080/'], disable_at: null, downloads: 2 } satisfies T.EnrollPageStatus,
    'GET /cache/inventory': { objects: [cacheObject, { ...cacheObject, key_hash: 'k2', residency_verified_at: null }], next_cursor: null, reconciled_at: null, uncertain: true } satisfies T.CacheInventoryResponse,
    'GET /cache/capacity': capacity(),
    'GET /cache/quarantine': {
      items: [{ id: 'q1', key_hash: 'k9', sanitized_url: 'https://x/big.bin', origin_host: 'x', size: 5e9, declared_length: null, stored_at: NOW - 1000, reason: 'late_oversize', state: 'quarantined', last_reinspect_at: null, last_outcome: null }],
      used: 5e9,
      quota: 1e10,
    } satisfies T.QuarantineView,
    'GET /av/limits': {
      configured: limits(),
      effective: null,
      verified_at: null,
      mismatches: ['max_scan_size differs'],
      budget: 2 ** 30,
      provenance: {
        stream_max_length: { kind: 'probed', at: NOW - 60_000 },
        max_scan_size: { kind: 'configured' },
        max_file_size: { kind: 'unverified' },
        max_recursion: { kind: 'unverified' },
        max_files: { kind: 'unverified' },
        max_embedded_pe: { kind: 'unverified' },
        max_scan_time_ms: { kind: 'unverified' },
      },
      supported_formats: ['zip', 'pdf'],
    } satisfies T.AvLimitsReport,
    'GET /updates': {
      checked_at: NOW - 1000,
      items: [{ id: 'u1', entry: versionEntry('squid', '6.1'), disruptive: true, expected_interruption_secs: 5, requires_approval: true }],
      virtualization: [],
    } satisfies T.UpdatesView,
    'GET /advisories': {
      advisories: [{ id: 'FreeBSD-SA-26:01', source: 'freebsd', component: 'base', severity: 'high', cvss: null, applicable: 'unassessed', affected_versions: '< 15.1', remediation: 'unresolved', assessed_at: null }],
      fetched_at: null,
    } satisfies T.AdvisoryList,
    'GET /backups': {
      backups: [
        { id: 'b1', created_at: NOW - 1000, size: 1000, revision: null, encrypted: true, reason: 'manual', note: 'before upgrade', path: '/var/lib/vopnsense/backups/b1.vopbak', ca_fingerprint: 'ab'.repeat(32), includes_ca_key: true, ca_change: true, ca_restore_blocked: null },
        { id: 'b2', created_at: NOW - 2000, size: 900, revision: 3, encrypted: false, reason: 'scheduled', note: null, path: '/var/lib/vopnsense/backups/b2.vopbak', ca_fingerprint: 'cd'.repeat(32), includes_ca_key: false, ca_change: false, ca_restore_blocked: null },
        { id: 'b3', created_at: NOW - 3000, size: 800, revision: null, encrypted: false, reason: 'manual', note: null, path: '/var/lib/vopnsense/backups/b3.vopbak', ca_fingerprint: null, includes_ca_key: false, ca_change: false, ca_restore_blocked: null },
      ],
    } satisfies T.BackupList,
    'GET /vm/foreign': { vms: [{ name: 'other', hypervisor: 'lxd', running: true, conflicts: true }] } satisfies T.ForeignVmReport,
    'GET /vm/console-tail': { lines: ['login:'], truncated: true } satisfies T.ConsoleTail,
    'GET /failure': {
      policy: 'fail_closed',
      disclosures: [],
      active: { class: 'vm', policy: 'fail_closed', reason: 'VM down', started_at: NOW - 1000, ended_at: null, absent_protections: ['ids'] },
    } satisfies T.FailureStatus,
    'GET /failure/events': { events: [{ class: 'vm', policy: 'fail_closed', reason: 'VM down', started_at: NOW - 1000, ended_at: null, absent_protections: [] }] } satisfies T.FailureEventList,
    'GET /host/prerequisites': { items: [{ package: 'qemu-kvm', installed: null, candidate: '1:9', satisfied: false }], conditions: ['KVM missing'], advisories: [], notes: [] } satisfies T.PrerequisiteReport,
    'GET /setup/status': { step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft: null, activation: null, setup_mode: false, os_supported: true } satisfies T.SetupStatus,
    'GET /events': { events: [], next_since: 0, more: false } satisfies T.EventsPage,
    'GET /config/drafts/:id': (c: Call) => draftView(Number(c.path.split('/').at(-1))),
    'POST /config/drafts': draftView(10),
    'PATCH /config/drafts/:id': draftView(10),
    'POST /config/drafts/:id/validate': { valid: false, issues: [{ path: 'dns.upstreams[0]', severity: 'error', message: 'bad address', req: 'NET-008' }, { path: 'zzz', severity: 'warning', message: 'other', req: 'CFG-001' }] } satisfies T.ValidationReport,
    'POST /config/drafts/:id/plan': plan(),
    'POST /config/drafts/:id/approve': { ok: true } satisfies T.Ack,
    'POST /config/drafts/:id/discard': { ok: true } satisfies T.Ack,
    'POST /config/import': draftView(11),
    'POST /clients/:id/verify-code': {
      client: { id: 'c1', display_name: 'Laptop', kind: 'device', status: 'active', reason: null, policy_id: null, ca_generation: 1, ca_fp_sha256: null, last_probe_at: null, last_probe_result: null, trust_failed: false, created_at: NOW, updated_at: NOW },
      binding: null,
      addresses: [],
    } satisfies T.ClientView,
    'POST /approvals/:id/approve': { decision: 'approved', operation_id: 'op-ap' } satisfies T.ApprovalDecisionResponse,
    'POST /approvals/:id/deny': { decision: 'denied', operation_id: null } satisfies T.ApprovalDecisionResponse,
    'POST /attention/:id/ack': { ok: true } satisfies T.Ack,
    'POST /attention/ack-all': { acknowledged: 1 } satisfies T.AckAllResult,
    'PUT /attention/preferences': (c: Call) => ({ uid: 1000, ...(c.body as T.SetAttentionPreferences) }),
    'GET /telemetry/exports/:id': { operation_id: 'op-x', ready: true, size: 4, rows: 1, download: '/api/v1/telemetry/exports/op-x/file' } satisfies T.TelemetryExportStatus,
    'POST *': accepted,
    'PUT *': accepted,
    'DELETE *': accepted,
  };
}

export function draftView(id: number, over: Partial<T.DesiredConfig> = {}): T.DraftView {
  return { id, base: 3, status: 'draft', config: { ...DESIRED, ...over }, issues: [] };
}

export function plan(disruptive = false): T.Plan {
  return {
    draft: 10,
    base: 3,
    diff: [{ path: 'dns.mode', before: '"recursive"', after: '"forward"' }],
    steps: [
      { name: 'guest config', description: 'render unbound', impact: 'reload', expected_interruption_ms: null, privileged: false },
      { name: 'host network', description: 'bridges', impact: disruptive ? 'host_network' : 'none', expected_interruption_ms: disruptive ? 5000 : null, privileged: true },
    ],
    plan_hash: 'ph',
    requires_approval: false,
  };
}

function capacity(): T.CapacityReport {
  return {
    reserve: 20 * 2 ** 30,
    reserve_basis: 'minimum20_gib',
    committed: 50 * 2 ** 30,
    host_available: 100 * 2 ** 30,
    cache_disk: 100 * 2 ** 30,
    quarantine_quota: 5 * 2 ** 30,
    squid_cache_dir: 90 * 2 ** 30,
    binding: 'host_capacity',
    admission_allowed: true,
    resume_threshold: 0,
    host_fs_free: 200 * 2 ** 30,
    warnings: ['below_twice_max_object'],
  };
}

function limits(): T.AvLimits {
  return { stream_max_length: 2 ** 30, max_scan_size: 2 ** 30, max_file_size: 2 ** 30, max_recursion: 16, max_files: 10000, max_embedded_pe: 2 ** 20, max_scan_time_ms: 120000 };
}

/** A recorded request. */
export interface Call {
  method: T.HttpMethod;
  path: string;
  body: unknown;
}

/** Handler result: a value, an Error to reject with, or a promise of either. */
export type Responder = unknown | ((call: Call) => unknown);

/** Fake transport with programmable responses and pushable stream events. */
export class FakeTransport implements Transport {
  readonly calls: Call[] = [];
  readonly responses: Record<string, Responder>;
  private handlers: { onEvent: EventHandler; onStatus?: StatusHandler }[] = [];
  readonly downloads: string[] = [];

  constructor(over: Record<string, Responder> = {}) {
    this.responses = { ...defaultResponses(), ...over };
  }

  async request<R>(method: T.HttpMethod, path: string, body?: unknown): Promise<R> {
    const call = { method, path, body };
    this.calls.push(call);
    const bare = path.split('?')[0] as string;
    const key = `${method} ${bare}`;
    let r: Responder = key in this.responses ? this.responses[key] : this.match(method, bare);
    if (typeof r === 'function') r = (r as (c: Call) => unknown)(call);
    if (r instanceof Promise) r = await r;
    if (r instanceof Error) throw r;
    if (r === undefined) throw new ApiError(404, { code: 'not_found', message: `no fixture for ${key}`, request_id: null, issues: [], conflict: null, operation_id: null });
    return structuredClone(r) as R;
  }

  private match(method: string, path: string): Responder {
    const parts = path.split('/');
    for (const [k, v] of Object.entries(this.responses)) {
      const [m, p] = k.split(' ') as [string, string];
      if (m !== method || !p.includes(':')) continue;
      const tp = p.split('/');
      if (tp.length === parts.length && tp.every((x, i) => x.startsWith(':') || x === parts[i])) return v;
    }
    return this.responses[`${method} *`];
  }

  subscribe(onEvent: EventHandler, onStatus?: StatusHandler): () => void {
    const h = onStatus ? { onEvent, onStatus } : { onEvent };
    this.handlers.push(h);
    onStatus?.('open');
    return () => {
      this.handlers = this.handlers.filter((x) => x !== h);
    };
  }

  async download(path: string): Promise<Blob> {
    this.downloads.push(path);
    return new Blob(['data']);
  }

  emit(event: T.DomainEvent, seq: number | null = null): void {
    for (const h of this.handlers) h.onEvent(event, seq);
  }

  status(s: ConnectionStatus): void {
    for (const h of this.handlers) h.onStatus?.(s);
  }

  get subscribers(): number {
    return this.handlers.length;
  }

  callsTo(method: T.HttpMethod, prefix: string): Call[] {
    return this.calls.filter((c) => c.method === method && c.path.startsWith(prefix));
  }
}

/** Resolves pending promises (several microtask turns). */
export async function flush(times = 10): Promise<void> {
  for (let i = 0; i < times; i += 1) await Promise.resolve();
}

/** Fake AudioContext counting played buffers. */
export class FakeAudioContext {
  state = 'suspended';
  sampleRate = 8000;
  destination = {};
  started = 0;
  resumeWorks = true;
  async resume(): Promise<void> {
    if (this.resumeWorks) this.state = 'running';
  }
  createBuffer(_channels: number, length: number): { getChannelData(): Float32Array } {
    const data = new Float32Array(length);
    return { getChannelData: () => data };
  }
  createBufferSource(): { buffer: unknown; connect(): unknown; start(): void } {
    const self = this;
    return {
      buffer: null,
      connect: () => undefined,
      start() {
        self.started += 1;
      },
    };
  }
  createGain(): { gain: { value: number }; connect(): unknown } {
    return { gain: { value: 1 }, connect: () => undefined };
  }
}
