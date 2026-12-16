// Requirements: MON-001, APP-006, GUI-002, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42be3467-4d74-4bc1-a500-9b2122c51245
// Monitoring tab (design 21.2): Overview, Host, VM, OPNsense, Interfaces,
// Security health, Proxy & cache health, and the operations and events
// timeline. Units and measurement intervals are explicit; unavailable
// values show "—".
import { advisoryList } from '../../components/advisories';
import { imageRetentionPanel } from '../../components/images';
import { DataTable } from '../../components/table';
import { agoText, badge, val } from '../../components/value';
import { h } from '../../dom';
import { fmtBool, fmtBps, fmtBytes, fmtCount, fmtDuration, fmtMbps, fmtRatio, fmtTs, humanize } from '../../format';
import type { Capability, ProxyMetrics, StateSnapshot } from '../../generated/index';
import { CAP_STATUS_LABEL, capabilityLabel, POLICY_LABEL, STATE_LABEL } from '../../i18n/en';
import { routeDef } from '../../routes';
import { resource } from '../../store/resource';
import type { Scope } from '../../store/scope';
import { grid, kv, loaded, panel, reactive, type TabModule, type ViewContext, type ViewFactory } from '../../view';
import { METRIC, metricsGrid } from './metrics';

/** Capability grid with last-verified timestamps. */
export function capabilityGrid(ctx: ViewContext, caps: readonly Capability[], scope: Scope = ctx.scope): HTMLElement {
  return grid(
    ['Capability', 'Status', 'Enabled', 'Mandatory', 'Detail', 'Last verified'],
    caps.map((c) => [
      capabilityLabel(c.id),
      badge(CAP_STATUS_LABEL[c.status], `cap-${c.status}`),
      c.enabled ? 'yes' : 'no',
      c.mandatory ? 'yes' : 'no',
      c.detail,
      c.last_verified === null ? val(null, 'never verified') : h('span', { class: 'val' }, `${fmtTs(c.last_verified) ?? ''} (`, agoText(scope, ctx.store, c.last_verified), ')'),
    ]),
    'Capabilities',
  );
}

function snapshotOr(ctx: ViewContext, render: (s: StateSnapshot, scope: Scope) => Node | Node[]): HTMLElement {
  return reactive(ctx.scope, (scope) => {
    const t = ctx.store.snapshot.get();
    if (t.value === null) return val(null, t.error ?? 'state not loaded');
    return render(t.value, scope);
  });
}

function overview(ctx: ViewContext): HTMLElement {
  const versions = resource(ctx.scope, ctx.store, () => ctx.api.versions());
  return h(
    'div',
    null,
    h('h1', null, 'Overview'),
    panel(
      'State',
      snapshotOr(ctx, (s, scope) => {
        const uptime = ctx.store.metric(METRIC.hostUptime);
        const v = versions.state.get().value?.inventory.find((e) => e.component === 'vopnsense');
        return kv([
          ['State', badge(STATE_LABEL[s.state], `state-${s.state}`)],
          ['Reason', s.reason],
          ['In this state since', h('span', null, `${fmtTs(s.since) ?? ''} (`, agoText(scope, ctx.store, s.since), ')')],
          ['Activity', s.activity ? `${humanize(s.activity.kind)}: ${s.activity.reason}` : 'none'],
          ['Failure policy', h('span', { class: `policy policy-${s.failure_policy}` }, POLICY_LABEL[s.failure_policy])],
          ['Uptime', val(uptime === undefined || uptime.latest.value === null ? null : fmtDuration(uptime.latest.value * 1000))],
          ['Version', val(v?.installed ?? null)],
          ['Forwarding', s.forwarding],
          ['Protection', s.protection],
        ]);
      }),
    ),
    panel('Capabilities', snapshotOr(ctx, (s, scope) => capabilityGrid(ctx, s.capabilities, scope))),
    panel(
      'Recent errors and alarms',
      snapshotOr(ctx, (s) =>
        grid(
          ['Raised', 'Severity', 'Component', 'Message', 'Remediation'],
          [...s.alarms].sort((a, b) => b.raised_at - a.raised_at).map((a) => [val(fmtTs(a.raised_at)), badge(a.severity, `sev-${a.severity}`), humanize(a.component), a.message, val(a.remediation, 'none')]),
          'Alarms',
        ),
      ),
    ),
    panel(
      'Operations in progress',
      reactive(ctx.scope, () => {
        const ops = [...ctx.store.operations.get().values()].filter((o) => o.state === 'running' || o.state === 'queued');
        if (ops.length === 0) return h('p', { class: 'muted' }, 'No operation in progress.');
        return ops.map((o) =>
          h('div', { class: 'op' }, `${o.kind}: ${o.step ?? o.state} `, h('progress', { max: 100, value: o.progress_pct, 'aria-label': o.kind }), ` ${o.progress_pct} %`),
        );
      }),
    ),
  );
}

function host(ctx: ViewContext): HTMLElement {
  const inv = resource(ctx.scope, ctx.store, () => ctx.api.hostInventory(), { collectedAt: (v) => v.collected_at });
  return h(
    'div',
    null,
    h('h1', null, 'Host'),
    panel(
      'Utilization',
      metricsGrid(ctx, [
        { label: 'CPU utilization', name: METRIC.hostCpu, max: 100 },
        { label: 'Memory used', name: METRIC.hostMemUsed },
        { label: 'Memory utilization', name: METRIC.hostMemUtil, max: 100 },
        { label: 'Swap used', name: METRIC.hostSwapUsed },
        { label: 'Memory pressure, some (10 s)', name: METRIC.hostMemPressureSomeAvg10, max: 100 },
        { label: 'Memory pressure, some (60 s)', name: METRIC.hostMemPressureSomeAvg60, max: 100 },
        { label: 'Memory pressure, full (60 s)', name: METRIC.hostMemPressureFullAvg60, max: 100 },
        { label: 'CPU temperature', name: METRIC.hostCpuTemp, perSeries: true },
        { label: 'CPU clock, average', name: METRIC.hostCpuFreqAvg },
        { label: 'CPU clock, lowest CPU', name: METRIC.hostCpuFreqMin },
        { label: 'CPU clock, highest CPU', name: METRIC.hostCpuFreqMax },
        { label: 'Disk utilization', name: METRIC.hostDiskUtil, max: 100, perSeries: true },
        { label: 'Disk used', name: METRIC.hostDiskUsed, perSeries: true },
        { label: 'Disk total', name: METRIC.hostDiskTotal, perSeries: true },
      ]),
    ),
    panel(
      'Inventory',
      loaded(ctx, inv, (v) =>
        kv([
          ['OS', v.os],
          ['Kernel', v.kernel],
          ['CPUs', String(v.cpus)],
          ['Memory', val(fmtBytes(v.memory))],
          ['KVM', v.kvm ? 'available' : 'unavailable'],
          ['IOMMU', v.iommu ? 'enabled' : 'disabled'],
          ['Filesystem total', val(fmtBytes(v.fs_total))],
          ['Filesystem free', val(fmtBytes(v.fs_free))],
          ['Qualification fingerprint', val(v.qualification_fingerprint || null, 'not computed')],
        ]),
      ),
      loaded(ctx, inv, (v) => advisoryList(v.advisories)),
    ),
  );
}

function vm(ctx: ViewContext): HTMLElement {
  const st = resource(ctx.scope, ctx.store, () => ctx.api.vm(), { refreshMs: 5000 });
  const cfg = resource(ctx.scope, ctx.store, () => ctx.api.config(), { topics: ['config'] });
  return h(
    'div',
    null,
    h('h1', null, 'VM'),
    panel(
      'Status',
      loaded(
        ctx,
        st,
        (s) => {
          const res = cfg.state.get().value?.config.resources;
          return grid(
            ['Resource', 'Allocated (configured)', 'Actual'],
            [
              ['State', humanize(s.state), s.guest_agent ? 'guest agent connected' : 'guest agent not connected'],
              ['vCPUs', val(res ? String(res.vcpus) : null), String(s.vcpus)],
              ['Memory', val(fmtBytes(res?.memory ?? s.memory)), val(fmtBytes(s.memory_actual))],
              ['System disk', val(fmtBytes(res?.system_disk)), val(null)],
              ['Cache disk', val(fmtBytes(res?.cache_disk)), val(null)],
              ['Uptime', '', val(s.uptime_secs === null ? null : fmtDuration(s.uptime_secs * 1000))],
            ],
            'VM resources',
          );
        },
        '5 s',
      ),
    ),
    panel(
      'Guest utilization',
      metricsGrid(ctx, [
        { label: 'VM CPU (host view)', name: METRIC.vmCpu, max: 100 },
        { label: 'VM memory actual', name: METRIC.vmMemActual },
        { label: 'Guest CPU', name: METRIC.guestCpu, max: 100 },
        { label: 'Guest memory', name: METRIC.guestMemUtil, max: 100 },
        { label: 'Guest disk', name: METRIC.guestDiskUtil, max: 100 },
      ]),
    ),
  );
}

const GUEST_CAPS = new Set(['guest_agent', 'firewall', 'ids_network', 'ids_payload', 'proxy', 'icap', 'antivirus', 'cache', 'dns', 'dhcp4', 'dhcp6_ra']);

function opnsense(ctx: ViewContext): HTMLElement {
  const ver = resource(ctx.scope, ctx.store, () => ctx.api.versions());
  return h(
    'div',
    null,
    h('h1', null, 'OPNsense'),
    panel(
      'Versions',
      loaded(ctx, ver, (r) => [
        grid(
          ['Component', 'Installed', 'Available', 'Compatible', 'Qualified', 'Checked'],
          r.inventory.map((e) => [e.component, val(e.installed), val(e.available), val(fmtBool(e.compatible)), e.qualified ? 'yes' : 'no', val(fmtTs(e.checked_at))]),
          'Versions',
        ),
        r.qualification ? kv([['Qualified set status', humanize(r.qualification.status)]]) : val(null, 'no qualification record'),
      ]),
    ),
    panel('Service health', snapshotOr(ctx, (s, scope) => capabilityGrid(ctx, s.capabilities.filter((c) => GUEST_CAPS.has(c.id)), scope))),
    imageRetentionPanel(ctx),
  );
}

function interfaces(ctx: ViewContext): HTMLElement {
  const ifs = resource(ctx.scope, ctx.store, () => ctx.api.interfaces(), { refreshMs: 2000 });
  return h(
    'div',
    null,
    h('h1', null, 'Interfaces'),
    panel(
      'Interfaces',
      loaded(
        ctx,
        ifs,
        (l) =>
          grid(
            ['Interface', 'Role', 'Link', 'Speed', 'RX bytes', 'TX bytes', 'RX packets', 'TX packets', 'RX rate', 'TX rate', 'Errors', 'Collected'],
            l.interfaces.map((i) => [
              i.name,
              i.role,
              val(i.link === null ? null : i.link ? 'up' : 'down'),
              val(fmtMbps(i.speed_mbps)),
              val(fmtBytes(i.rx_bytes)),
              val(fmtBytes(i.tx_bytes)),
              val(fmtCount(i.rx_packets)),
              val(fmtCount(i.tx_packets)),
              val(fmtBps(i.rx_rate)),
              val(fmtBps(i.tx_rate)),
              val(fmtCount(i.errors)),
              val(fmtTs(i.collected_at)),
            ]),
            'Interfaces',
          ),
        '2 s',
      ),
    ),
    panel(
      'Rates',
      reactive(ctx.scope, (s) => {
        const names = ifs.state.get().value?.interfaces.map((i) => i.name) ?? [];
        return metricsGrid(
          { ...ctx, scope: s },
          names.flatMap((n) => [
            { label: `${n} receive`, name: METRIC.nicRxRate, labels: { iface: n } },
            { label: `${n} transmit`, name: METRIC.nicTxRate, labels: { iface: n } },
            { label: `${n} receive packets`, name: METRIC.nicRxPps, labels: { iface: n } },
            { label: `${n} transmit packets`, name: METRIC.nicTxPps, labels: { iface: n } },
          ]),
          'Interface rates',
        );
      }),
    ),
  );
}

const SECURITY_CAPS = new Set(['firewall', 'ids_network', 'ids_payload', 'tls_inspection', 'antivirus']);

function security(ctx: ViewContext): HTMLElement {
  const stats = resource(ctx.scope, ctx.store, () => ctx.api.filteringStats(), { refreshMs: 10_000 });
  const ids = resource(ctx.scope, ctx.store, () => ctx.api.idsInventory());
  return h(
    'div',
    null,
    h('h1', null, 'Security health'),
    panel('Protection components', snapshotOr(ctx, (s, scope) => capabilityGrid(ctx, s.capabilities.filter((c) => SECURITY_CAPS.has(c.id)), scope))),
    panel(
      'Counters and freshness',
      metricsGrid(ctx, [
        { label: 'Firewall states', name: METRIC.fwStates },
        { label: 'Firewall blocks', name: METRIC.fwBlocks },
        { label: 'IDS/IPS alerts', name: METRIC.idsAlerts },
        { label: 'IDS/IPS blocks', name: METRIC.idsBlocks },
        { label: 'Rule age (since last successful update)', name: METRIC.idsRulesAge },
        { label: 'Payload IDS inspected', name: METRIC.payloadInspected },
        { label: 'Payload IDS not inspectable', name: METRIC.payloadUninspectable },
        { label: 'AV scans', name: METRIC.avScans },
        { label: 'AV detections', name: METRIC.avDetections },
        { label: 'AV incomplete scans', name: METRIC.avIncomplete },
        { label: 'Signature age (since last successful update)', name: METRIC.avSignaturesAge },
      ]),
    ),
    panel(
      'Window totals',
      loaded(ctx, stats, (s) => kv([['Window', `${fmtTs(s.from) ?? ''} – ${fmtTs(s.to) ?? ''}`], ['Alerts (events)', val(fmtCount(s.alerts))], ['Blocks (events)', val(fmtCount(s.blocks))]]), '10 s'),
      loaded(ctx, ids, (i) => kv([['IDS mode', i.mode.toUpperCase()], ['Rule inventory', i.version], ['Rules pending review', String(i.pending_review)]])),
    ),
  );
}

/** Ratio with its denominator (PXY-003); zero denominators are unavailable. */
export function ratioText(num: number, den: number, ratio: number | null): HTMLElement {
  const r = fmtRatio(ratio);
  return r === null ? val(null, `unavailable (denominator ${den})`) : val(`${r} (${num} / ${den})`);
}

function proxyCache(ctx: ViewContext): HTMLElement {
  const pm = resource(ctx.scope, ctx.store, () => ctx.api.proxyMetrics(), { refreshMs: 5000, collectedAt: (v) => v.collected_at });
  return h(
    'div',
    null,
    h('h1', null, 'Proxy & cache health'),
    panel('Components', snapshotOr(ctx, (s, scope) => capabilityGrid(ctx, s.capabilities.filter((c) => ['proxy', 'icap', 'cache', 'tls_inspection'].includes(c.id)), scope))),
    panel('Health', loaded(ctx, pm, (m) => proxySummary(m), '5 s')),
  );
}

/** Proxy and cache summary (shared with the Proxy tab). */
export function proxySummary(m: ProxyMetrics): HTMLElement {
  const c = m.cache.metrics;
  const util = m.capacity.squid_cache_dir > 0 ? c.resident_bytes / m.capacity.squid_cache_dir : null;
  return kv([
    ['Cache utilization', val(util === null ? null : `${fmtRatio(util) ?? ''} (${fmtBytes(c.resident_bytes) ?? ''} of ${fmtBytes(m.capacity.squid_cache_dir) ?? ''})`)],
    ['Request hit ratio', ratioText(c.hits_completed, c.eligible_completed, m.cache.request_hit_ratio)],
    ['Byte hit ratio', ratioText(c.hit_bytes, c.eligible_bytes, m.cache.byte_hit_ratio)],
    ['Estimated external bandwidth savings (estimate)', val(fmtBytes(m.cache.savings_estimate))],
    ['Resident objects', val(fmtCount(m.resident_objects))],
    ['Window', `${fmtTs(c.window_start) ?? ''} – ${fmtTs(c.window_end) ?? ''}`],
  ]);
}

/** One timeline row. */
interface TimelineRow {
  readonly key: string;
  readonly ts: number;
  readonly component: string;
  readonly severity: string;
  readonly description: string;
  readonly outcome: string | null;
}

function timeline(ctx: ViewContext): HTMLElement {
  const ops = resource(ctx.scope, ctx.store, () => ctx.api.operations(), { topics: ['operations'] });
  const table = new DataTable<TimelineRow>({
    label: 'Operations and events',
    rowKey: (r) => r.key,
    initialSort: { id: 'ts', dir: 'desc' },
    columns: [
      { id: 'ts', label: 'Timestamp', value: (r) => r.ts, render: (r) => val(fmtTs(r.ts)) },
      { id: 'component', label: 'Component', value: (r) => r.component },
      { id: 'severity', label: 'Severity', value: (r) => r.severity, render: (r) => badge(r.severity, `sev-${r.severity}`) },
      { id: 'description', label: 'Description', value: (r) => r.description },
      { id: 'outcome', label: 'Outcome', value: (r) => r.outcome },
    ],
  });
  ctx.scope.effect(() => {
    const rows: TimelineRow[] = [];
    for (const o of ops.state.get().value?.operations ?? []) {
      const failed = o.state === 'failed' || o.state === 'rolled_back';
      rows.push({
        key: `op-${o.id}`,
        ts: o.ended_at ?? o.started_at ?? o.requested_at,
        component: humanize(o.domain),
        severity: failed ? 'warning' : 'info',
        description: `${o.kind}${o.message ? `: ${o.message}` : ''}${o.requested_by ? ` (by ${o.requested_by.user})` : ''}`,
        outcome: o.rollback ? `${o.state} (rollback ${o.rollback.kind})` : o.state,
      });
    }
    for (const p of ctx.store.operations.get().values()) {
      if (rows.some((r) => r.key === `op-${p.operation_id}`)) continue;
      rows.push({ key: `op-${p.operation_id}`, ts: p.ts, component: 'operation', severity: p.state === 'failed' ? 'warning' : 'info', description: `${p.kind}${p.message ? `: ${p.message}` : ''}`, outcome: p.state });
    }
    for (const a of ctx.store.snapshot.get().value?.alarms ?? []) {
      rows.push({ key: `alarm-${a.id}`, ts: a.raised_at, component: humanize(a.component), severity: a.severity, description: a.message, outcome: a.cleared_at ? 'cleared' : 'active' });
    }
    table.setRows(rows);
  });
  return h('div', null, h('h1', null, 'Operations & events'), table.el);
}

const factories: Record<string, ViewFactory> = {
  overview,
  host,
  vm,
  opnsense,
  interfaces,
  security,
  'proxy-cache': proxyCache,
  timeline,
};

for (const v of routeDef('monitoring').views) if (!factories[v.id]) throw new Error(`monitoring view ${v.id} missing`);

/** The Monitoring tab. */
export const monitoringTab: TabModule = Object.freeze({ tab: 'monitoring', views: Object.freeze(factories) });

