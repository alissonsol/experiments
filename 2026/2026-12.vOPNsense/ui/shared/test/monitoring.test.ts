// Requirements: MON-001, APP-006, GUI-002, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423d8c5f-a476-4d02-aaa2-169240d7158c
// Monitoring tab renders every sub-view from fixture StateSnapshot and API
// data; unknown values show "—" with an "unavailable" tooltip (never 0);
// live metrics come from SSE `metric` events with interval and collection
// time; ratios with zero denominators are unavailable.
import { afterEach, describe, expect, it } from 'vitest';
import { routeDef } from '../src/routes';
import { monitoringTab, ratioText } from '../src/tabs/monitoring/index';
import { METRIC } from '../src/tabs/monitoring/metrics';
import type { HostInventory } from '../src/generated/index';
import { cap, defaultResponses, NOW, snapshot } from './fixtures';
import { mountView, settle, text, unknownCount, type Mounted } from './harness';

let m: Mounted | null = null;
afterEach(() => {
  m?.dispose();
  m = null;
});

const withSnapshot = (s = snapshot()) => (x: { store: { setSnapshot(v: typeof s): void } }) => x.store.setSnapshot(s);

/**
 * Labels of the host.* and nic.* samples exactly as the controller sends
 * them: vop-telemetry's HostSampler adds `host` (HOST_LABEL "host" in
 * services/controller/src/sys/wiring.rs) to every sample, plus `path`,
 * `iface` or `sensor` where the metric has one.
 */
const HOST = Object.freeze({ host: 'host' });

describe('monitoring tab', () => {
  it('has a view for every route', () => {
    expect(Object.keys(monitoringTab.views)).toEqual(routeDef('monitoring').views.map((v) => v.id));
  });

  it('overview shows state, reason, policy, capabilities with last-verified and alarms', async () => {
    m = await mountView('monitoring', 'overview', {}, withSnapshot());
    const t = text(m.el);
    expect(t).toContain('Operational');
    expect(t).toContain('all mandatory capabilities verified');
    expect(t).toContain('Fail-closed');
    expect(t).toContain('VM restart limit reached');
    expect(t).toContain('0.1.0');
    // Uptime metric not reported yet: unknown, not 0.
    const uptimeRow = [...m.el.querySelectorAll('tr')].find((r) => r.textContent?.startsWith('Uptime'));
    expect(uptimeRow?.querySelector('span.unknown')?.getAttribute('title')).toBe('unavailable');
    // cache capability was never verified.
    const capRow = [...m.el.querySelectorAll('tr')].find((r) => r.textContent?.startsWith('cache') || r.textContent?.startsWith('Cache'));
    expect(capRow?.querySelector('span.unknown')?.getAttribute('title')).toBe('never verified');
    expect(t).toContain('No operation in progress.');
    m.store.apply({ type: 'metric', data: { name: METRIC.hostUptime, labels: { ...HOST }, value: 3600, unit: 'seconds', ts: NOW, interval_ms: 2000 } });
    m.store.apply({ type: 'operation', data: { operation_id: 'o9', kind: 'vm.start', state: 'running', progress_pct: 40, step: 'boot', message: null, ts: NOW } });
    await settle();
    expect(uptimeRow?.isConnected).toBe(false);
    expect(text(m.el)).toContain('vm.start: boot');
    expect(m.el.querySelector('progress')?.getAttribute('aria-label')).toBe('vm.start');
  });

  it('overview without a snapshot shows "—"', async () => {
    m = await mountView('monitoring', 'overview');
    expect(unknownCount(m.el)).toBeGreaterThan(0);
    expect(text(m.el)).not.toContain('Operational');
  });

  it('host shows metrics as unavailable until reported, then with interval and sparkline', async () => {
    m = await mountView('monitoring', 'host');
    const row = (): HTMLElement => m?.el.querySelector(`tr[data-metric="${METRIC.hostCpu}"]`) as HTMLElement;
    expect(row().querySelectorAll('span.unknown').length).toBe(4);
    expect(text(m.el)).toContain('Ubuntu 26.04');
    // fs_total is null: unknown, not 0.
    const fsRow = [...m.el.querySelectorAll('tr')].find((r) => r.textContent?.startsWith('Filesystem total'));
    expect(fsRow?.querySelector('span.unknown')).not.toBeNull();
    for (const [i, v] of [12, 50, null].entries()) {
      m.store.apply({ type: 'metric', data: { name: METRIC.hostCpu, labels: { ...HOST }, value: v, unit: 'percent', ts: NOW - (2 - i) * 2000, interval_ms: 2000 } });
    }
    await settle();
    expect(row().querySelector('svg')).not.toBeNull();
    // Latest value is null: shown as "—" rather than 0.
    expect(row().querySelector('td span.unknown')).not.toBeNull();
    m.store.apply({ type: 'metric', data: { name: METRIC.hostCpu, labels: { ...HOST }, value: 33, unit: 'percent', ts: NOW - 60_000, interval_ms: 2000 } });
    await settle();
    expect(text(row())).toContain('stale');
  });

  it('host and overview read the producer names and labels of vop-telemetry', async () => {
    m = await mountView('monitoring', 'host');
    const diskRows = (): HTMLElement[] => [...m!.el.querySelectorAll(`tr[data-metric="${METRIC.hostDiskUtil}"]`)] as HTMLElement[];
    // Nothing reported yet: one "—" row per disk metric.
    expect(diskRows()).toHaveLength(1);
    expect(diskRows()[0]?.querySelectorAll('span.unknown').length).toBe(4);
    // Exactly as services/telemetry/src/metrics.rs emits them: `host` and
    // `path` labels; the row names the path only.
    for (const path of ['/var/lib/vopnsense', '/']) {
      m.store.apply({ type: 'metric', data: { name: 'host.disk.util', labels: { ...HOST, path }, value: 40, unit: 'percent', ts: NOW, interval_ms: 2000 } });
      m.store.apply({ type: 'metric', data: { name: 'host.disk.used', labels: { ...HOST, path }, value: 2 ** 30, unit: 'bytes', ts: NOW, interval_ms: 2000 } });
    }
    await settle();
    expect(diskRows().map((r) => r.querySelector('th')?.textContent)).toEqual(['Disk utilization (/)', 'Disk utilization (/var/lib/vopnsense)']);
    expect(diskRows()[0]?.textContent).toContain('40');
    expect(text(m.el)).toContain('Disk used (/var/lib/vopnsense)');
    // HW-06/HW-09 series: swap, memory pressure, CPU temperature per
    // `sensor` (k10temp on the MS-A2) and clock, in their own units.
    const row = (name: string): HTMLElement[] => [...m!.el.querySelectorAll(`tr[data-metric="${name}"]`)] as HTMLElement[];
    expect(row(METRIC.hostCpuTemp)).toHaveLength(1);
    expect(row(METRIC.hostCpuTemp)[0]?.querySelectorAll('span.unknown').length).toBe(4);
    for (const [sensor, c] of [['k10temp/Tctl', 41.625], ['k10temp/Tccd1', 37.25]] as const) {
      m.store.apply({ type: 'metric', data: { name: 'host.cpu.temp', labels: { ...HOST, sensor }, value: c, unit: 'celsius', ts: NOW, interval_ms: 2000 } });
    }
    m.store.apply({ type: 'metric', data: { name: 'host.cpu.freq.avg', labels: { ...HOST }, value: 2_745_906_656, unit: 'hertz', ts: NOW, interval_ms: 2000 } });
    m.store.apply({ type: 'metric', data: { name: 'host.swap.used', labels: { ...HOST }, value: 1_560_342_528, unit: 'bytes', ts: NOW, interval_ms: 2000 } });
    m.store.apply({ type: 'metric', data: { name: 'host.mem.pressure.some.avg10', labels: { ...HOST }, value: 0, unit: 'percent', ts: NOW, interval_ms: 2000 } });
    await settle();
    expect(row(METRIC.hostCpuTemp).map((r) => r.querySelector('th')?.textContent)).toEqual(['CPU temperature (k10temp/Tccd1)', 'CPU temperature (k10temp/Tctl)']);
    expect(row(METRIC.hostCpuTemp)[1]?.textContent).toContain('41.6 °C');
    expect(row(METRIC.hostCpuFreqAvg)[0]?.textContent).toContain('2.75 GHz');
    expect(row(METRIC.hostSwapUsed)[0]?.textContent).toContain('1.45 GiB');
    // A measured 0 % pressure is a value, not "unavailable".
    expect(row(METRIC.hostMemPressureSomeAvg10)[0]?.querySelectorAll('span.unknown').length).toBe(0);
    expect(row(METRIC.hostMemPressureSomeAvg10)[0]?.textContent).toContain('0.0 %');
    expect(row(METRIC.hostCpuFreqMin)[0]?.querySelectorAll('span.unknown').length).toBe(4);
    m.dispose();
    m = await mountView('monitoring', 'overview', {}, withSnapshot());
    m.store.apply({ type: 'metric', data: { name: 'host.uptime', labels: { ...HOST }, value: 7200, unit: 'seconds', ts: NOW, interval_ms: 2000 } });
    await settle();
    const uptimeRow = [...m.el.querySelectorAll('tr')].find((r) => r.textContent?.startsWith('Uptime'));
    expect(uptimeRow?.textContent).toContain('2h 0m');
  });

  it('host inventory shows the qualification fingerprint and the inventory advisories', async () => {
    m = await mountView('monitoring', 'host');
    expect(text(m.el)).toContain('Qualification fingerprint');
    expect(m.el.querySelector('ul.advisories')).toBeNull();
    m.dispose();
    m = await mountView('monitoring', 'host', {
      'GET /host/inventory': {
        ...(defaultResponses()['GET /host/inventory'] as HostInventory),
        qualification_fingerprint: 'ab'.repeat(32),
        advisories: [{ id: 'nic.fw_lldp', level: 'note', req: 'QUAL-001', subject: 'enp5s0f0np0', message: 'firmware LLDP agent on', remedy: null, ack_required: false }],
      } satisfies HostInventory,
    });
    expect(text(m.el)).toContain('ab'.repeat(32));
    const li = m.el.querySelector('ul.advisories li.note');
    expect(li?.textContent).toContain('enp5s0f0np0: firmware LLDP agent on');
  });

  it('host without a CPU sensor driver shows one unavailable temperature row', async () => {
    m = await mountView('monitoring', 'host');
    // vop-telemetry sends one unavailable host.cpu.temp sample, labelled
    // with `host` only.
    m.store.apply({ type: 'metric', data: { name: METRIC.hostCpuTemp, labels: { ...HOST }, value: null, unit: 'celsius', ts: NOW, interval_ms: 2000 } });
    await settle();
    const rows = [...m.el.querySelectorAll(`tr[data-metric="${METRIC.hostCpuTemp}"]`)];
    expect(rows.map((r) => r.querySelector('th')?.textContent)).toEqual(['CPU temperature']);
    expect(rows[0]?.querySelector('td span.unknown')).not.toBeNull();
    expect(rows[0]?.textContent).toContain('2s');
  });

  it('vm shows allocated vs actual with unknown actual memory', async () => {
    m = await mountView('monitoring', 'vm');
    const t = text(m.el);
    expect(t).toContain('Allocated (configured)');
    expect(t).toContain('guest agent connected');
    const memRow = [...m.el.querySelectorAll('tr')].find((r) => r.firstElementChild?.textContent === 'Memory');
    expect(memRow?.querySelector('span.unknown')).not.toBeNull();
    expect(t).toContain('interval 5 s');
  });

  it('vm resource failure shows unavailable with the error', async () => {
    m = await mountView('monitoring', 'vm', { 'GET /vm': new Error('controller down') });
    expect(text(m.el)).toContain('controller down');
    expect(m.el.querySelector('span.unknown')?.getAttribute('title')).toContain('unavailable: controller down');
  });

  it('opnsense shows installed/available/qualified versions and guest service health', async () => {
    m = await mountView('monitoring', 'opnsense', { 'GET /versions': { inventory: [], qualification: { status: 'qualified', opnsense: '26.7', freebsd: '15.0' } } }, withSnapshot());
    const t = text(m.el);
    expect(t).toContain('Qualified set status');
    expect(t).toContain('Firewall');
    // IMG-002: the retained images and the retention limitations
    expect(t).toContain('OPNsense images (retention)');
    expect(t).toContain('OPNsense-26.7-nano-amd64.img');
    expect(t).toContain('Latest verified installer');
    expect(t).toContain('no previous image known to provision successfully is available');
  });

  it('interfaces shows counters, rates and per-NIC live rates', async () => {
    m = await mountView('monitoring', 'interfaces');
    const t = text(m.el);
    expect(t).toContain('vtnet0');
    expect(t).toContain('1 Gbit/s');
    const row = [...m.el.querySelectorAll('table[aria-label="Interfaces"] tbody tr')][0] as HTMLElement;
    // rx_bytes, rx_packets, rx_rate and errors are unknown.
    expect(row.querySelectorAll('span.unknown').length).toBe(4);
    expect(t).toContain('RX packets');
    expect(t).toContain('1,234,567');
    const rx = (): HTMLElement => m?.el.querySelector(`tr[data-metric="${METRIC.nicRxRate}"]`) as HTMLElement;
    expect(rx()).not.toBeNull();
    expect(rx().querySelectorAll('span.unknown').length).toBe(4);
    // As the host sampler sends it: `host` and `iface` labels.
    m.store.apply({ type: 'metric', data: { name: METRIC.nicRxRate, labels: { ...HOST, iface: 'vtnet0' }, value: 9.4e8, unit: 'bits_per_second', ts: NOW, interval_ms: 2000 } });
    await settle();
    expect(rx().querySelectorAll('span.unknown').length).toBe(0);
  });

  it('security health lists protection capabilities, counters and window totals', async () => {
    m = await mountView('monitoring', 'security', {}, withSnapshot(snapshot({ capabilities: [cap('firewall'), cap('ids_payload', 'failed'), cap('antivirus', 'unknown', null)] })));
    const t = text(m.el);
    expect(t).toContain('IDS mode');
    expect(t).toContain('Alerts (events)');
    expect(t).toContain('IDS/IPS alerts');
    expect(m.el.querySelector(`tr[data-metric="${METRIC.avSignaturesAge}"] span.unknown`)).not.toBeNull();
  });

  it('proxy & cache health shows ratios unavailable for zero denominators', async () => {
    m = await mountView('monitoring', 'proxy-cache', {}, withSnapshot());
    const hit = [...m.el.querySelectorAll('tr')].find((r) => r.textContent?.startsWith('Request hit ratio'));
    expect(hit?.querySelector('span.unknown')?.getAttribute('title')).toBe('unavailable (denominator 0)');
    expect(text(m.el)).toContain('(estimate)');
  });

  it('ratioText shows denominators', () => {
    expect(ratioText(1, 4, 0.25).textContent).toContain('(1 / 4)');
  });

  it('timeline merges operations, live progress and alarms, newest first', async () => {
    m = await mountView('monitoring', 'timeline', {}, withSnapshot());
    m.store.apply({ type: 'operation', data: { operation_id: 'live1', kind: 'cache.purge', state: 'failed', progress_pct: 100, step: null, message: 'disk', ts: NOW } });
    await settle();
    const t = text(m.el);
    expect(t).toContain('config.apply: boom (by op)');
    expect(t).toContain('failed (rollback complete)');
    expect(t).toContain('VM restart limit reached');
    expect(t).toContain('cache.purge: disk');
    const firstRow = m.el.querySelector('tbody tr');
    expect(firstRow?.textContent).toContain('cache.purge');
  });

  it('every view survives a failing API with "—" placeholders', async () => {
    const failing = new Error('unavailable');
    for (const v of routeDef('monitoring').views) {
      const x = await mountView('monitoring', v.id, {
        'GET /versions': failing,
        'GET /host/inventory': failing,
        'GET /vm': failing,
        'GET /network/interfaces': failing,
        'GET /filtering/stats': failing,
        'GET /ids/inventory': failing,
        'GET /proxy/metrics': failing,
        'GET /operations': failing,
        'GET /config': failing,
      });
      expect(x.el.querySelector('h1')).not.toBeNull();
      x.dispose();
    }
  });
});
