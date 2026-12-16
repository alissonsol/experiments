// Requirements: MON-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42baa16c-c5ab-4827-8ffa-0d47c2dd0e5c
// Metric names the GUI displays (MetricSample.name, design 19) and a
// reusable live metrics grid: value in its unit, measurement interval, last
// collection time, freshness and a sparkline. A metric that has not been
// reported is shown as unavailable ("—"), never as zero.
import { sparkline } from '../../components/sparkline';
import { badge, val } from '../../components/value';
import { h } from '../../dom';
import { fmtDuration, fmtMetric, fmtTs } from '../../format';
import { classify } from '../../store/freshness';
import { seriesLabels, type MetricSeries } from '../../store/store';
import { METRIC_NAMES } from '../../generated/constants';
import { reactive, type ViewContext } from '../../view';

/**
 * Metric names (controller telemetry, design 19 "Monitoring metrics"),
 * generated from `vop_contracts::metrics` so the GUI cannot drift from the
 * producers. The `host.*` and `nic.*` names are emitted by vop-telemetry
 * (every one with a `host` label, which the store ignores; `host.disk.*`
 * also carry a `path` label, `nic.*` an `iface` label, `host.cpu.temp` a
 * `sensor` label such as `k10temp/Tctl`); the remaining names display "—"
 * until the controller emits them.
 */
export const METRIC = METRIC_NAMES;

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
  METRIC.hostSwapTotal,
  METRIC.hostSwapUsed,
  METRIC.hostMemPressureSomeAvg10,
  METRIC.hostMemPressureSomeAvg60,
  METRIC.hostMemPressureFullAvg10,
  METRIC.hostMemPressureFullAvg60,
  METRIC.hostCpuTemp,
  METRIC.hostCpuFreqMin,
  METRIC.hostCpuFreqAvg,
  METRIC.hostCpuFreqMax,
  METRIC.nicRxBytes,
  METRIC.nicTxBytes,
  METRIC.nicRxPackets,
  METRIC.nicTxPackets,
  METRIC.nicRxRate,
  METRIC.nicTxRate,
  METRIC.nicRxPps,
  METRIC.nicTxPps,
  METRIC.nicErrors,
  METRIC.nicDropped,
  METRIC.nicLinkUp,
  METRIC.nicLinkSpeed,
]);

/** One displayed metric. */
export interface MetricSpec {
  readonly label: string;
  readonly name: string;
  /** Labels of the series, without `host` (default: none). */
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
      .map((m) => seriesLabels(m.latest.labels))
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
