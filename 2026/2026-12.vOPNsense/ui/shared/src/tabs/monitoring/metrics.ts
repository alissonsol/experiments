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
import { reactive, type ViewContext } from '../../view';

/** Metric names (controller telemetry, design 19 "Monitoring metrics"). */
export const METRIC = Object.freeze({
  appUptime: 'app.uptime',
  hostCpu: 'host.cpu.util',
  hostMemUsed: 'host.mem.used',
  hostMemUtil: 'host.mem.util',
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

/** One displayed metric. */
export interface MetricSpec {
  readonly label: string;
  readonly name: string;
  readonly labels?: Record<string, string>;
  readonly max?: number;
}

/** Live metric grid fed by SSE `metric` events. */
export function metricsGrid(ctx: ViewContext, specs: readonly MetricSpec[], title = 'Live metrics'): HTMLElement {
  return reactive(ctx.scope, () => {
    ctx.store.metrics.get();
    const now = ctx.store.clock.get();
    return h(
      'table',
      { class: 'data metrics', 'aria-label': title },
      h('thead', null, h('tr', null, ['Metric', 'Value', 'Interval', 'Collected', 'Trend'].map((c) => h('th', { scope: 'col' }, c)))),
      h(
        'tbody',
        null,
        specs.map((s) => {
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
