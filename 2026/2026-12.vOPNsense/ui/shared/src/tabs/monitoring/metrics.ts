// Requirements: MON-001, GUI-002
// Metric names the GUI displays (MetricSample.name, design 19) and a
// reusable live metrics grid: value in its unit, measurement interval, last
// collection time, freshness and a sparkline. A metric that has not been
// reported is shown as unavailable ("—"), never as zero.
import { sparkline } from '../../components/sparkline';
import { badge, val } from '../../components/value';
import { h } from '../../dom';
import { fmtDuration, fmtMetric, fmtTs } from '../../format';
import { classify } from '../../store/freshness';
import type { MetricSeries } from '../../store/store';
import { reactive, type ViewContext } from '../../view';

/**
 * Metric names (controller telemetry, design 19 "Monitoring metrics").
 * The `host.*` and `nic.*` names and labels are those emitted by
 * vop-telemetry (services/telemetry/src/metrics.rs: `host.disk.*` carry a
 * `path` label, `nic.*` an `iface` label); test/contract_drift.test.ts
 * checks them against that source. The remaining names have no producer
 * yet and display "—" until the controller emits them.
 */
export const METRIC = Object.freeze({
  hostUptime: 'host.uptime',
  hostCpu: 'host.cpu.util',
  hostMemTotal: 'host.mem.total',
  hostMemUsed: 'host.mem.used',
  hostMemUtil: 'host.mem.util',
  hostDiskTotal: 'host.disk.total',
  hostDiskUtil: 'host.disk.util',
  hostDiskUsed: 'host.disk.used',
  vmCpu: 'vm.cpu.util',
  vmMemActual: 'vm.mem.actual',
  guestCpu: 'guest.cpu.util',
  guestMemUtil: 'guest.mem.util',
  guestDiskUtil: 'guest.disk.util',
  nicRxRate: 'nic.rx.rate',
  nicTxRate: 'nic.tx.rate',
  nicErrors: 'nic.errors',
  nicDropped: 'nic.dropped',
  nicLinkUp: 'nic.link.up',
  nicLinkSpeed: 'nic.link.speed',
  fwStates: 'fw.states',
  fwBlocks: 'fw.blocks',
  idsAlerts: 'ids.alerts',
  idsBlocks: 'ids.blocks',
  idsRulesAge: 'ids.rules.age',
  payloadInspected: 'payload_ids.inspected',
  payloadUninspectable: 'payload_ids.uninspectable',
  avScans: 'av.scans',
  avDetections: 'av.detections',
  avIncomplete: 'av.incomplete',
  avSignaturesAge: 'av.signatures.age',
  proxyRequests: 'proxy.requests',
  cacheUtil: 'cache.util',
});

/** Metric names emitted today by vop-telemetry (the rest are pending). */
export const PRODUCED_METRICS: readonly string[] = Object.freeze([
  METRIC.hostUptime,
  METRIC.hostCpu,
  METRIC.hostMemTotal,
  METRIC.hostMemUsed,
  METRIC.hostMemUtil,
  METRIC.hostDiskTotal,
  METRIC.hostDiskUtil,
  METRIC.hostDiskUsed,
  METRIC.nicRxRate,
  METRIC.nicTxRate,
  METRIC.nicErrors,
  METRIC.nicDropped,
  METRIC.nicLinkUp,
  METRIC.nicLinkSpeed,
]);

/** One displayed metric. */
export interface MetricSpec {
  readonly label: string;
  readonly name: string;
  /** Exact labels of the series (default: none). */
  readonly labels?: Record<string, string>;
  /**
   * Show one row per reported series of `name`, whatever its labels (e.g.
   * `host.disk.*` per `path`); one "—" row when none was reported.
   */
  readonly perSeries?: boolean;
  readonly max?: number;
}

function labelText(labels: Record<string, string>): string {
  return Object.keys(labels)
    .sort()
    .map((k) => labels[k])
    .join(', ');
}

/** Expands per-series specs into one spec per reported series. */
export function expandSpecs(series: ReadonlyMap<string, MetricSeries>, specs: readonly MetricSpec[]): MetricSpec[] {
  return specs.flatMap((s) => {
    if (!s.perSeries) return [s];
    const found = [...series.values()]
      .filter((m) => m.latest.name === s.name)
      .map((m) => m.latest.labels)
      .sort((a, b) => labelText(a).localeCompare(labelText(b)));
    if (found.length === 0) return [{ label: s.label, name: s.name }];
    return found.map((labels) => {
      const l = labelText(labels);
      return { name: s.name, label: l ? `${s.label} (${l})` : s.label, labels, ...(s.max !== undefined ? { max: s.max } : {}) };
    });
  });
}

/** Live metric grid fed by SSE `metric` events. */
export function metricsGrid(ctx: ViewContext, specs: readonly MetricSpec[], title = 'Live metrics'): HTMLElement {
  return reactive(ctx.scope, () => {
    const all = ctx.store.metrics.get();
    const now = ctx.store.clock.get();
    return h(
      'table',
      { class: 'data metrics', 'aria-label': title },
      h('thead', null, h('tr', null, ['Metric', 'Value', 'Interval', 'Collected', 'Trend'].map((c) => h('th', { scope: 'col' }, c)))),
      h(
        'tbody',
        null,
        expandSpecs(all, specs).map((s) => {
          const series = ctx.store.metric(s.name, s.labels ?? {});
          if (!series) {
            return h('tr', { dataset: { metric: s.name } }, h('th', { scope: 'row' }, s.label), h('td', null, val(null)), h('td', null, val(null)), h('td', null, val(null)), h('td', null, val(null)));
          }
          const m = series.latest;
          const status = m.value === null ? 'unavailable' : classify(m.ts, now, m.interval_ms);
          const v = val(fmtMetric(m.value, m.unit));
          if (status === 'stale') v.classList.add('stale');
          return h(
            'tr',
            { dataset: { metric: s.name } },
            h('th', { scope: 'row' }, s.label),
            h('td', null, v, status === 'stale' ? badge('stale', 'stale') : null),
            h('td', null, val(fmtDuration(m.interval_ms))),
            h('td', null, val(fmtTs(m.ts))),
            h('td', null, sparkline(series.history, { label: `${s.label} trend`, ...(s.max !== undefined ? { max: s.max } : {}) })),
          );
        }),
      ),
    );
  });
}
