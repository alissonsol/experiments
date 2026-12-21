// Requirements: GUI-002, APP-006, MON-001, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c0d8ae-845b-4588-af46-c12612f53499
// Store: stream event application, resync, metric history and resources.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient, qs, seg } from '../src/api/client';
import type { OperationList, StateSnapshot } from '../src/generated/index';
import { metricKey, seriesKey, seriesLabels, AppStore } from '../src/store/store';
import { resource } from '../src/store/resource';
import { Scope } from '../src/store/scope';
import { ApiError, isEventKind, parseStreamEvent, resyncEvent } from '../src/transport/Transport';
import { attentionItem, cap, FakeTransport, flush, NOW, proxyTx, secEvent, snapshot } from './fixtures';

afterEach(() => vi.useRealTimers());

describe('store', () => {
  it('applies every event kind', () => {
    const s = new AppStore({ now: () => NOW, operationsKept: 1, liveBuffer: 2, metricHistory: 2 });
    s.apply({ type: 'capability', data: cap('dns') });
    expect(s.snapshot.peek().value).toBeNull();
    s.apply({ type: 'state', data: snapshot() }, 7);
    expect(s.lastSeq).toBe(7);
    expect(s.snapshot.peek().status).toBe('fresh');
    s.apply({ type: 'capability', data: cap('firewall', 'failed') });
    s.apply({ type: 'capability', data: cap('dns') });
    expect(s.snapshot.peek().value?.capabilities.find((c) => c.id === 'firewall')?.status).toBe('failed');
    expect(s.snapshot.peek().value?.capabilities.some((c) => c.id === 'dns')).toBe(true);
    const alarm = { ...snapshot().alarms[0]!, id: 'a2' };
    s.apply({ type: 'alarm', data: alarm });
    expect(s.snapshot.peek().value?.alarms).toHaveLength(2);
    s.apply({ type: 'alarm', data: { ...alarm, cleared_at: NOW } });
    expect(s.snapshot.peek().value?.alarms).toHaveLength(1);
    const op = { operation_id: 'o1', kind: 'vm.start', state: 'running' as const, progress_pct: 10, step: null, message: null, ts: NOW };
    s.apply({ type: 'operation', data: op });
    s.apply({ type: 'operation', data: { ...op, state: 'succeeded' } });
    s.apply({ type: 'operation', data: { ...op, operation_id: 'o2', state: 'failed', ts: NOW + 1 } });
    expect([...s.operations.peek().keys()]).toEqual(['o2']);
    expect(s.topics.operations.peek()).toBe(2);
    s.apply({ type: 'security_event', data: secEvent });
    s.apply({ type: 'security_event', data: { ...secEvent, id: 'e2' } });
    s.apply({ type: 'security_event', data: { ...secEvent, id: 'e3' } });
    expect(s.securityEvents.peek().map((e) => e.id)).toEqual(['e3', 'e2']);
    s.apply({ type: 'proxy_tx', data: proxyTx });
    expect(s.proxyTx.peek()).toHaveLength(1);
    for (const v of [1, null, 3]) s.apply({ type: 'metric', data: { name: 'host.cpu.util', ts: NOW, value: v, unit: 'percent', interval_ms: 2000, labels: {} } });
    expect(s.metric('host.cpu.util')?.history).toEqual([null, 3]);
    s.apply({ type: 'cache_object', data: { change: 'added', object: {} as never } });
    s.apply({ type: 'client', data: { change: 'added', client: {} as never } });
    s.apply({ type: 'config', data: { revision: 1, change: 'applied', ts: NOW } });
    expect(s.topics.cache.peek()).toBe(1);
    expect(s.topics.clients.peek()).toBe(1);
    expect(s.topics.config.peek()).toBe(1);
    s.apply({ type: 'attention', data: attentionItem('x') });
    expect(s.attention.peek()).toHaveLength(1);
    s.apply({ type: 'attention', data: attentionItem('x', { acknowledged_at: NOW }) });
    expect(s.attention.peek()).toHaveLength(0);
    s.removeAttention('missing');
    s.apply({ type: 'resync', data: { reason: 'lagged', skipped: 3 } });
    s.tick();
    expect(s.clock.peek()).toBe(NOW);
  });

  it('metric keys sort labels', () => {
    expect(metricKey('a')).toBe('a');
    expect(metricKey('a', { z: '1', b: '2' })).toBe('a{b=2,z=1}');
  });

  it('series are found without the host label of the host sampler', () => {
    // vop-telemetry's HostSampler labels every host.* and nic.* sample
    // with `host` (the controller passes "host"); controller metrics such
    // as vm.cpu.util carry no labels.
    const s = new AppStore({ now: () => NOW });
    const sample = (name: string, labels: Record<string, string>, value: number) =>
      s.apply({ type: 'metric', data: { name, ts: NOW, value, unit: 'percent', interval_ms: 2000, labels } });
    sample('host.swap.used', { host: 'host' }, 1);
    sample('host.cpu.temp', { host: 'host', sensor: 'k10temp/Tctl' }, 41.625);
    sample('nic.rx.rate', { host: 'host', iface: 'enp4s0' }, 9);
    sample('vm.cpu.util', {}, 7);
    expect(s.metric('host.swap.used')?.latest.value).toBe(1);
    expect(s.metric('host.swap.used', { host: 'host' })?.latest.value).toBe(1);
    expect(s.metric('host.cpu.temp', { sensor: 'k10temp/Tctl' })?.latest.value).toBe(41.625);
    expect(s.metric('host.cpu.temp')).toBeUndefined();
    expect(s.metric('nic.rx.rate', { iface: 'enp4s0' })?.latest.value).toBe(9);
    expect(s.metric('vm.cpu.util')?.latest.value).toBe(7);
    // The sample keeps its labels; only the key leaves `host` out.
    expect(s.metric('host.swap.used')?.latest.labels).toEqual({ host: 'host' });
    expect(seriesKey('a', { host: 'h', z: '1' })).toBe('a{z=1}');
    const plain = { path: '/' };
    expect(seriesLabels(plain)).toBe(plain);
  });

  it('resync reloads snapshot, attention, operations and preferences', async () => {
    const t = new FakeTransport({ 'GET /attention': { items: [attentionItem('1'), attentionItem('2', { acknowledged_at: NOW })] } });
    const s = new AppStore({ now: () => NOW });
    await s.resync(new ApiClient(t));
    expect(s.snapshot.peek().value?.state).toBe('operational');
    expect(s.attention.peek().map((i) => i.id)).toEqual(['1']);
    expect(s.operations.peek().get('op1')?.state).toBe('failed');
    expect(s.prefs.peek()?.sound).toBe('chime');
    expect(s.resyncs.peek()).toBe(1);
    const failing = new FakeTransport({ 'GET /state': new Error('down') });
    await expect(s.resync(new ApiClient(failing))).rejects.toThrow('down');
    expect(s.snapshot.peek().value?.state).toBe('operational');
  });

  it('preserves live state and operation progress when an older snapshot arrives late', async () => {
    const store = new AppStore();
    let resolveState!: (s: StateSnapshot) => void;
    let resolveOps!: (o: OperationList) => void;
    const api = new ApiClient(new FakeTransport({
      'GET /state': () => new Promise((resolve) => { resolveState = resolve; }),
      'GET /operations': () => new Promise((resolve) => { resolveOps = resolve; }),
    }));
    const pending = store.resync(api);
    const event = { kind: 'network.deactivate-restore', operation_id: 'op-x', message: null, ts: NOW, progress_pct: 50, step: null };
    store.apply({ type: 'state', data: snapshot({ reason: 'from stream' }) });
    store.apply({ type: 'operation', data: { ...event, state: 'running' } });
    resolveState(snapshot({ reason: 'outdated snapshot' }));
    resolveOps({ operations: [] });
    await pending;
    expect(store.snapshot.peek().value?.reason).toBe('from stream');
    expect(store.operations.peek().get('op-x')?.state).toBe('running');
    store.apply({ type: 'operation', data: { ...event, state: 'succeeded', progress_pct: 100 } });
    store.apply({ type: 'operation', data: { ...event, state: 'running' } });
    expect(store.operations.peek().get('op-x')?.state).toBe('succeeded');
  });

  it('ignores stale resync results when a newer reconnect already succeeded', async () => {
    const store = new AppStore();
    let reply!: (o: OperationList) => void;
    const pending = store.resync(new ApiClient(new FakeTransport({
      'GET /state': new Error('old disconnect'),
      'GET /operations': () => new Promise((resolve) => { reply = resolve; }),
    })));
    await store.resync(new ApiClient(new FakeTransport()));
    reply({ operations: [] });
    await pending;
    expect(store.resyncs.peek()).toBe(1);
    expect(store.operations.peek().get('op1')?.state).toBe('failed');
    expect(store.snapshot.peek().status).toBe('fresh');
  });

  it('keeps the last valid values if a partial response or malformed stream event arrives', async () => {
    const store = new AppStore();
    await store.resync(new ApiClient(new FakeTransport()));
    const initial = store.snapshot.peek().value;
    store.apply({ type: 'state', data: { state: 'operational' } as never });
    store.apply({ type: 'metric', data: {} as never });
    store.apply({ type: 'operation', data: { state: 'running' } as never });
    expect(store.snapshot.peek().value).toBe(initial);
    expect(store.operations.peek().size).toBe(1);
    expect(store.metrics.peek().size).toBe(0);
    await expect(store.resync(new ApiClient(new FakeTransport({ 'GET /state': {} })))).rejects.toThrow('incomplete state');
    expect(store.snapshot.peek().value).toBe(initial);
    expect(store.snapshot.peek().status).toBe('stale');
    await expect(store.resync(new ApiClient(new FakeTransport({
      'GET /operations': { operations: [{ id: 'op1', kind: 'config.apply', progress_pct: 50, state: 'failed', steps: [null] }] },
    })))).rejects.toThrow('incomplete operations list');
    expect(store.operations.peek().get('op1')?.state).toBe('failed');
  });
});

describe('resource', () => {
  it('lets slow reads finish, combines invalidations and drops work on disposal', async () => {
    vi.useFakeTimers();
    const store = new AppStore();
    const scope = new Scope();
    let reply!: (n: number) => void;
    const load = vi.fn(() => new Promise<number>((resolve) => { reply = resolve; }));
    const r = resource(scope, store, load, { refreshMs: 2000, topics: ['operations'] });
    await vi.advanceTimersByTimeAsync(5000);
    store.invalidate('operations');
    store.invalidate('operations');
    expect(load).toHaveBeenCalledTimes(1);
    reply(1);
    await flush();
    expect(r.data.peek()).toBe(1);
    expect(r.loading.peek()).toBe(true);
    expect(load).toHaveBeenCalledTimes(2);
    store.invalidate('operations');
    scope.dispose();
    reply(2);
    await flush();
    await r.reload();
    await vi.advanceTimersByTimeAsync(5000);
    expect(load).toHaveBeenCalledTimes(2);
    expect(r.data.peek()).toBe(1);
  });

  it('loads, refreshes, keeps stale values on error and reloads on topics', async () => {
    vi.useFakeTimers();
    let n = 0;
    let fail = false;
    const store = new AppStore({ now: () => Date.now() });
    const scope = new Scope();
    const r = resource(scope, store, async () => {
      if (fail) throw new Error('gone');
      n += 1;
      return n;
    }, { refreshMs: 1000, topics: ['cache'] });
    await flush();
    expect(r.state.peek().value).toBe(1);
    vi.advanceTimersByTime(1000);
    await flush();
    expect(r.state.peek().value).toBe(2);
    store.invalidate('cache');
    await flush();
    expect(r.state.peek().value).toBe(3);
    fail = true;
    await r.reload();
    expect(r.state.peek()).toMatchObject({ value: 3, status: 'stale', error: 'gone' });
    vi.setSystemTime(Date.now() + 10_000);
    store.tick();
    expect(r.current().status).toBe('stale');
    expect(r.loading.peek()).toBe(false);
    scope.dispose();
    await r.reload();
  });

  it('marks never-loaded failures unavailable and uses value timestamps', async () => {
    const store = new AppStore({ now: () => 1000 });
    const scope = new Scope();
    const r = resource(scope, store, async () => {
      throw new Error('nope');
    });
    await flush();
    expect(r.state.peek()).toMatchObject({ value: null, status: 'unavailable', error: 'nope' });
    const r2 = resource(scope, store, async () => ({ at: 0 }), { collectedAt: (v) => v.at, refreshMs: 100 });
    await flush();
    expect(r2.state.peek().status).toBe('stale');
    scope.dispose();
  });
});

describe('transport helpers', () => {
  it('parses stream events in all accepted shapes', () => {
    expect(parseStreamEvent('state', 'not json')).toBeNull();
    expect(parseStreamEvent('state', '[1]')).toBeNull();
    expect(parseStreamEvent('x', JSON.stringify({ type: 'bogus', data: 1 }))).toBeNull();
    expect(parseStreamEvent('message', JSON.stringify({ type: 'operation', data: null }))).toBeNull();
    const d = parseStreamEvent('state', JSON.stringify({ type: 'state', data: snapshot() }), '42');
    expect(d?.seq).toBe(42);
    expect(d?.event.type).toBe('state');
    const seqd = parseStreamEvent('message', JSON.stringify({ seq: 9, at: NOW, event: { type: 'metric', data: {} } }));
    expect(seqd?.seq).toBe(9);
    const bare = parseStreamEvent('attention', JSON.stringify(attentionItem('a')), '');
    expect(bare?.event.type).toBe('attention');
    expect(parseStreamEvent('message', JSON.stringify({ a: 1 }))).toBeNull();
    expect(isEventKind('resync')).toBe(true);
    expect(resyncEvent('x')).toEqual({ type: 'resync', data: { reason: 'x', skipped: null } });
  });

  it('ApiError exposes code and message', () => {
    expect(new ApiError(0, null).code).toBe('service_unavailable');
    expect(new ApiError(500, null).message).toBe('HTTP 500');
    expect(new ApiError(409, { code: 'conflict', message: 'c', request_id: null, issues: [], conflict: null, operation_id: null }).code).toBe('conflict');
  });

  it('builds query strings and encodes segments', () => {
    expect(qs({ a: 1, b: null, c: '', d: 'x y' })).toBe('?a=1&d=x%20y');
    expect(qs({})).toBe('');
    expect(seg('a/b')).toBe('a%2Fb');
  });

  it('api client maps every endpoint to its method and path', async () => {
    const t = new FakeTransport();
    const api = new ApiClient(t);
    await Promise.all([
      api.login({ ott: 'x' }), api.logout(), api.session(), api.state(), api.capabilities().catch(() => 0), api.alarms().catch(() => 0),
      api.ackAlarm('a'), api.events({ since: 1, kind: 'alarm' }), api.operations(), api.operation('o').catch(() => 0), api.cancelOperation('o'),
      api.attention(), api.ackAttention('i'), api.ackAllAttention(), api.attentionPrefs(),
      api.setAttentionPrefs({ sound: 'bell', volume_pct: 1, repeat_interval_secs: 5, muted_until: null }), api.approvals(),
      api.decideApproval('p', true, { confirmation: null, comment: null }), api.decideApproval('p', false, { confirmation: null, comment: null }),
      api.hostInventory(), api.rediscover(), api.prerequisites(), api.installPrerequisites(), api.setupStatus(),
      api.setRuntimeRoot({ path: '/x' }), api.activate({ draft: 1, plan_hash: 'h', confirmation: 'ACTIVATE' }), api.config(), api.revisions(),
      api.createDraft({ base: null, config: null }), api.patchDraft(1, { expected: 1, patch: {} }), api.validateDraft(1), api.planDraft(1),
      api.approveDraft(1, { plan_hash: 'h', confirmation: null }), api.applyDraft(1, { plan_hash: 'h' }), api.discardDraft(1),
      api.importConfig({ content: '', format: 'toml' }), api.protectedExport({ format: null, passphrase: 'p' }), api.vm(),
      api.vmAction('start', { confirmation: null }), api.consoleTail(), api.foreignVms(), api.interfaces(), api.mgmtProposal(),
      api.deactivateRestore({ capture_id: null, confirmation: 'DEACTIVATE' }), api.hostCaptures(), api.failure(),
      api.setFailurePolicy({ policy: 'fail_closed', acknowledged: [] }), api.failureEvents(), api.securityEvents({ q: 'x', sort: 'desc' }),
      api.filteringStats(), api.coverage(), api.idsInventory(), api.reviewRules({ version: 'v', decisions: [] }), api.setIdsMode({ mode: 'ips' }),
      api.exceptions(), api.createException({ scope: { kind: 'ip', addr: '1.1.1.1' }, control: 'allow', value: 'x', expires_at: null, reason: 'r' }),
      api.removeException('x'), api.clients(), api.authorizeClient({ display_name: 'a', kind: 'device', mac: 'm', network: 'n', dhcp4_reservation: null, duid: null, enroll: true }),
      api.dhcpClients(), api.authorizeDhcpClients({ clients: [{ network: 'LAN', mac: '02:11:22:33:44:55', ip: '10.10.10.100' }] }),
      api.clientAction('c', 'disable'), api.verifyCode('c', { code: '1' }), api.deEnroll('c', { reason: 'r', keep_as_direct: true }),
      api.proxyTransactions({ result: 'hit' }), api.proxyMetrics(), api.exclusions(), api.setExclusions({ policy: { version: '1', entries: [], approved_at: null, approved_by: null } }),
      api.ca(), api.downloadPage(), api.setDownloadPage({ enabled: true, networks: [], auto_disable_hours: null }), api.caRotate(), api.caRotation('commit'),
      api.caCompromised({ generation: 1, confirmation: 'COMPROMISED' }), api.cacheInventory({ q: 'x' }), api.removeCacheObject('k'),
      api.purgeCache({ confirmation: 'PURGE' }), api.cacheCapacity(), api.quarantine(), api.reinspect('q'), api.avLimits(), api.verifyAvLimits(),
      api.updates(), api.checkUpdates(), api.applyUpdates({ items: [], confirmation: null }), api.applyUpdates({ items: [], confirmation: null }, { snapshot_only: true }), api.versions(), api.advisories(), api.backups(),
      api.createBackup({ passphrase: null, note: null }), api.restoreBackup('b', { passphrase: null, confirmation: 'RESTORE' }), api.restoreBackup('b', { passphrase: null, confirmation: 'RESTORE' }, { keep_ca: true }),
      api.diagnostics({ console_tail: true, privileged_journal: false, config: false, events_since: null, note: null }),
      api.telemetryExport({ dataset: 'audit', format: 'csv', from: null, to: null }), api.telemetryExportStatus('o').catch(() => 0), api.setStartup({ autostart: true }),
    ]);
    const keys = t.calls.map((c) => `${c.method} ${c.path}`);
    expect(keys).toContain('PATCH /config/drafts/1');
    expect(keys).toContain('GET /clients/dhcp');
    expect(keys).toContain('POST /clients/dhcp');
    expect(keys).toContain('DELETE /cache/objects/k');
    expect(keys).toContain('POST /approvals/p/deny');
    expect(keys).toContain('GET /filtering/events?q=x&sort=desc');
    expect(keys).toContain('PUT /attention/preferences');
    expect(keys).toContain('POST /updates/apply');
    expect(keys).toContain('POST /updates/apply?snapshot_only=true');
    expect(keys).toContain('POST /backups/b/restore');
    expect(keys).toContain('POST /backups/b/restore?keep_ca=true');
    expect(api.exportConfigPath({ format: 'json' })).toBe('/config/export?format=json');
    expect(api.caPackagePath()).toBe('/ca/package');
  });
});
