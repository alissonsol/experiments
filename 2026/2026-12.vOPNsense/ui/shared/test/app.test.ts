// Requirements: GUI-001, GUI-002, APP-006, FAIL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421c30b2-ae13-4d45-9df7-881d6075eeca
// Application shell: header status bar (state, distinct failure-policy
// badges, availability, degraded services, alarms, approvals, operation
// progress, stream freshness), the four tabs in fixed order with ARIA
// roles, hash routing that never awaits loads, SSE resync, approvals
// overlay with typed confirmation, audio unlock on first interaction.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mountApp, type AppHandle } from '../src/app';
import { WebAudioEngine, type AudioContextLike } from '../src/audio/engine';
import { APPROVE_PHRASE } from '../src/components/approvals';
import { degradedServices, policyActive } from '../src/components/statusBar';
import { fmtTs } from '../src/format';
import type { Operation } from '../src/generated/index';
import { AppStore } from '../src/store/store';
import { TABS } from '../src/tabs/index';
import { ApiError } from '../src/transport/Transport';
import type { TabModule } from '../src/view';
import { cap, FakeAudioContext, FakeTransport, NOW, snapshot, type Responder } from './fixtures';
import { answerDialog, button, click, openDialog, settle, text } from './harness';

let app: AppHandle | null = null;
afterEach(() => {
  app?.dispose();
  vi.useRealTimers();
  app = null;
  document.body.innerHTML = '';
});

interface Setup {
  app: AppHandle;
  root: HTMLElement;
  transport: FakeTransport;
  audio: FakeAudioContext;
  location: { hash: string };
  events: EventTarget;
}

async function setup(over: Record<string, Responder> = {}, hash = '', tabs?: readonly TabModule[]): Promise<Setup> {
  const root = document.createElement('div');
  document.body.appendChild(root);
  const transport = new FakeTransport(over);
  const audio = new FakeAudioContext();
  const location = { hash };
  const events = new EventTarget();
  app = mountApp({
    root,
    transport,
    audio: new WebAudioEngine(() => audio as unknown as AudioContextLike),
    store: new AppStore({ now: () => NOW }),
    location,
    events,
    ...(tabs ? { tabs } : {}),
  });
  await settle();
  return { app, root, transport, audio, location, events };
}

describe('app shell', () => {
  it('renders the header status bar with state, policy, availability, alarms and approvals', async () => {
    const s = await setup();
    const bar = s.root.querySelector('.status-bar') as HTMLElement;
    expect(bar.getAttribute('role')).toBe('status');
    const t = text(bar);
    expect(t).toContain('Operational');
    expect(t).toContain('Failure policy: Fail-closed');
    expect(t).not.toContain('(ACTIVE)');
    expect(t).toContain('Forwarding: available');
    expect(t).toContain('Protection: reduced');
    expect(t).toContain('Degraded services: 2');
    expect(t).toContain('Alarms: 1');
    expect(t).toContain('Pending approvals: 2');
    expect(t).toContain('live');
    expect(bar.querySelector('.alarms.critical')).not.toBeNull();
    expect(bar.querySelector('.policy-fail_closed')).not.toBeNull();
  });

  it('fail-open and fail-closed in force are visibly distinct from ordinary operation', async () => {
    const s = await setup();
    s.transport.emit({ type: 'state', data: snapshot({ state: 'fail_open', failure_policy: 'fail_open', activity: { kind: 'recovery', reason: 'VM restarting', since: NOW } }) });
    await settle();
    let bar = s.root.querySelector('.status-bar') as HTMLElement;
    expect(bar.querySelector('.policy-fail_open.policy-active')?.textContent).toBe('Failure policy: Fail-open (ACTIVE)');
    expect(bar.querySelector('.badge-activity-recovery')?.textContent).toBe('Recovering');
    expect(bar.querySelector('.badge-state-fail_open')).not.toBeNull();
    s.transport.emit({ type: 'state', data: snapshot({ state: 'fail_closed', activity: { kind: 'maintenance', reason: 'update', since: NOW } }) });
    await settle();
    bar = s.root.querySelector('.status-bar') as HTMLElement;
    expect(bar.querySelector('.policy-fail_closed.policy-active')).not.toBeNull();
    expect(bar.querySelector('.badge-activity-maintenance')?.textContent).toBe('Maintenance');
  });

  it('shows operation progress and stream staleness', async () => {
    const s = await setup();
    s.transport.emit({ type: 'operation', data: { operation_id: 'o1', kind: 'vm.start', state: 'running', progress_pct: 30, step: null, message: null, ts: NOW } });
    s.transport.status('reconnecting');
    await settle();
    const bar = s.root.querySelector('.status-bar') as HTMLElement;
    expect(bar.querySelector('[role="progressbar"]')?.getAttribute('aria-valuenow')).toBe('30');
    expect(text(bar)).toContain('Operations: 1 running (vm.start 30 %)');
    expect(bar.querySelector('.badge-stale')?.textContent).toBe('reconnecting');
    expect(bar.querySelector('.state.stale')).not.toBeNull();
    s.transport.status('closed');
    await settle();
    expect(s.root.querySelector('.status-bar .badge-stale')?.textContent).toBe('disconnected');
  });

  it('shows "—" for state until the snapshot is loaded', async () => {
    const s = await setup({ 'GET /state': new Error('controller starting') });
    const bar = s.root.querySelector('.status-bar') as HTMLElement;
    expect(bar.querySelector('span.unknown')).not.toBeNull();
    expect(text(s.app.notify.el)).toContain('controller starting');
  });

  it('registers four tabs in fixed order with ARIA roles and routes by hash', async () => {
    const s = await setup();
    const tabs = [...s.root.querySelectorAll('nav.tabs [role="tab"]')];
    expect(tabs.map((t) => t.textContent)).toEqual(['Monitoring', 'Configuration', 'Filtering', 'Proxy']);
    expect(s.root.querySelector('nav.tabs [role="tablist"]')).not.toBeNull();
    expect(tabs[0]?.getAttribute('aria-selected')).toBe('true');
    expect(s.app.current()).toEqual({ tab: 'monitoring', view: 'overview' });
    // Configuration opens its sections once configured.
    expect(tabs[1]?.getAttribute('href')).toBe('#/configuration/network');
    s.app.navigate({ tab: 'proxy', view: 'metrics' });
    expect(s.location.hash).toBe('#/proxy/metrics');
    expect(s.root.querySelector('main h1')?.textContent).toBe('Metrics');
    expect(s.root.querySelector('nav.subtabs [aria-current="page"]')?.textContent).toBe('Metrics');
    s.location.hash = '#/filtering/coverage';
    s.events.dispatchEvent(new Event('hashchange'));
    expect(s.root.querySelector('main h1')?.textContent).toBe('Coverage');
    expect(s.root.querySelector('nav.tabs [aria-selected="true"]')?.textContent).toBe('Filtering');
  });

  it('points Configuration to the setup wizard while unconfigured', async () => {
    const s = await setup({ 'GET /state': snapshot({ state: 'configuration_required' }) });
    const conf = s.root.querySelectorAll('nav.tabs [role="tab"]')[1];
    expect(conf?.getAttribute('href')).toBe('#/configuration/setup');
  });

  it('starts on the route in the hash', async () => {
    const s = await setup({}, '#/proxy/direct');
    expect(s.app.current()).toEqual({ tab: 'proxy', view: 'direct' });
  });

  it('navigation never awaits loads', async () => {
    const never = (): Promise<never> => new Promise<never>(() => undefined);
    const s = await setup({ 'GET /proxy/metrics': never, 'GET /clients': never });
    s.app.navigate({ tab: 'proxy', view: 'metrics' });
    expect(s.root.querySelector('main h1')?.textContent).toBe('Metrics');
    s.app.navigate({ tab: 'proxy', view: 'clients' });
    expect(s.root.querySelector('main h1')?.textContent).toBe('Clients');
  });

  it('reports missing and failing views without breaking navigation', async () => {
    const broken: TabModule = {
      tab: 'monitoring',
      views: {
        overview: () => {
          throw new Error('render failed');
        },
      },
    };
    const s = await setup({}, '', [broken, ...TABS.slice(1)]);
    expect(text(s.root.querySelector('main') as HTMLElement)).toContain('This view failed to render.');
    expect(text(s.app.notify.el)).toContain('render failed');
    s.app.navigate({ tab: 'monitoring', view: 'host' });
    expect(text(s.root.querySelector('main') as HTMLElement)).toContain('Unknown view monitoring/host');
  });

  it('reloads the snapshot on a resync event', async () => {
    const s = await setup();
    const before = s.transport.callsTo('GET', '/state').length;
    s.transport.responses['GET /state'] = snapshot({ reason: 'after resync' });
    s.transport.emit({ type: 'resync', data: { reason: 'reconnected', skipped: null } });
    await settle();
    expect(s.transport.callsTo('GET', '/state').length).toBe(before + 1);
    expect(text(s.root.querySelector('.status-bar') as HTMLElement)).toContain('after resync');
  });

  it('marks an old snapshot stale, retries failed reads and stops retries on disposal', async () => {
    vi.useFakeTimers();
    const s = await setup();
    const reconnect = (): void => s.transport.emit({ type: 'resync', data: { reason: 'reconnected', skipped: null } });
    s.transport.responses['GET /state'] = new Error('controller starting');
    reconnect();
    await settle();
    expect(s.root.querySelector('.status-bar .state.stale')).not.toBeNull();
    expect(s.root.querySelector('.status-bar .badge-stale')?.textContent).toBe('stale');
    s.transport.responses['GET /state'] = snapshot({ reason: 'fresh state' });
    await vi.advanceTimersByTimeAsync(2000);
    expect(text(s.root.querySelector('.status-bar .state')!)).toContain('fresh state');
    expect(s.root.querySelector('.status-bar .state.stale')).toBeNull();
    s.transport.responses['GET /operations'] = new Error('operations unavailable');
    reconnect();
    await settle();
    s.app.dispose();
    app = null;
    const calls = s.transport.calls.length;
    await vi.advanceTimersByTimeAsync(30_000);
    expect(s.transport.calls).toHaveLength(calls);
  });

  it('opens pending approvals; disruptive approval needs typed confirmation; deny asks a reason', async () => {
    const s = await setup();
    await click(s.root, 'Pending approvals: 2');
    const overlay = s.root.querySelector('.overlay [role="dialog"]') as HTMLElement;
    expect(text(overlay)).toContain('Apply revision 4');
    expect(text(overlay)).toContain('Impact: WAN interruption ~5 s');
    expect(overlay.querySelector('.badge-disruptive')).not.toBeNull();
    const items = overlay.querySelectorAll('li');
    await click(items[0] as HTMLElement, 'Approve');
    await answerDialog({ confirmation: APPROVE_PHRASE });
    expect(s.transport.callsTo('POST', '/approvals/ap1/approve')[0]?.body).toEqual({ confirmation: 'APPROVE', comment: null });
    expect(text(s.app.notify.el)).toContain('accepted as operation op-ap');
    await click(items[0] as HTMLElement, 'Approve');
    await answerDialog({}, false);
    expect(s.transport.callsTo('POST', '/approvals/ap1/approve')).toHaveLength(1);
    await click(items[1] as HTMLElement, 'Approve');
    expect(s.transport.callsTo('POST', '/approvals/ap2/approve')[0]?.body).toEqual({ confirmation: null, comment: null });
    await click(items[1] as HTMLElement, 'Deny');
    await answerDialog({ comment: 'not now' });
    expect(s.transport.callsTo('POST', '/approvals/ap2/deny')[0]?.body).toEqual({ confirmation: null, comment: 'not now' });
    overlay.parentElement?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    expect(s.root.querySelector('.overlay')).toBeNull();
    await click(s.root, 'Pending approvals: 2');
    await click(s.root.querySelector('.overlay') as HTMLElement, 'Close');
    expect(s.root.querySelector('.overlay')).toBeNull();
  });

  it('shows an empty approvals list', async () => {
    const s = await setup({ 'GET /approvals': { approvals: [] } });
    await click(s.root, 'Pending approvals: 2');
    expect(text(s.root.querySelector('.overlay') as HTMLElement)).toContain('No pending approvals.');
  });

  it('unlocks audio on the first interaction and cleans up on dispose', async () => {
    const s = await setup();
    expect(s.audio.state).toBe('suspended');
    s.root.dispatchEvent(new Event('pointerdown'));
    await settle();
    expect(s.audio.state).toBe('running');
    const subs = s.transport.subscribers;
    expect(subs).toBe(1);
    s.app.dispose();
    app = null;
    expect(s.transport.subscribers).toBe(0);
    expect(s.root.childNodes.length).toBe(0);
  });

  it('attention items show the banner and sound until acknowledged', async () => {
    const s = await setup({
      'GET /attention': { items: [{ id: 'att1', kind: { kind: 'critical_alarm', alarm_id: 'a1' }, severity: 'critical', created_at: NOW, acknowledged_by: null, acknowledged_at: null }] },
    });
    s.root.dispatchEvent(new Event('keydown'));
    await settle();
    const banner = s.root.querySelector('.attention') as HTMLElement | null;
    expect(banner).not.toBeNull();
    expect(s.audio.started).toBeGreaterThan(0);
    await click(s.root, 'Dismiss notification');
    expect(s.transport.callsTo('POST', '/attention/att1/ack')).toHaveLength(1);
  });
});

describe('local Ubuntu network recovery', () => {
  const label = 'Restore Ubuntu networking';
  const endpoint = '/network/deactivate-restore';
  const backups = { captures: [
    { id: 'original', captured_at: NOW - 1000, reason: 'pre-activation', files: [] },
    // A clock correction must not change the default.
    { id: 'later', captured_at: NOW - 2000, reason: 'pre-change', files: [] },
  ] };
  const running: Operation = {
    id: 'op-x', kind: 'network.deactivate-restore', state: 'running', progress_pct: 50,
    steps: [{ name: 'restore host network', state: 'running', message: null, started_at: NOW, ended_at: null }],
    message: null, cancellable: false, requested_at: NOW, requested_by: null, domain: 'network',
    started_at: NOW, ended_at: null, rollback: null,
  };

  it('offers the original from the header, independent of config, and tracks the helper across tabs without SSE', async () => {
    vi.useFakeTimers();
    const s = await setup({
      'GET /network/host-captures': backups,
      'GET /config': new Error('no applied revision'),
      'GET /state': snapshot({ state: 'configuration_required' }),
      'GET /operations/op-x': running,
    });
    s.transport.status('reconnecting');
    const header = s.root.querySelector('header')!;
    await click(header, label);
    const dialog = openDialog()!;
    const select = dialog.querySelector('select')!;
    expect(select.value).toBe('original');
    expect(select.options[0]?.textContent).toContain(fmtTs(NOW - 1000));
    expect(text(dialog)).toContain('Original backup');
    expect(text(dialog)).toContain('cables');
    expect(text(dialog)).toContain('telemetry');
    expect(text(dialog)).toContain('scripts/ops/deactivate.sh');
    expect(button(dialog, 'Deactivate and restore').disabled).toBe(true);
    await answerDialog({ confirmation: 'deactivate' });
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(0);
    await answerDialog({ confirmation: 'DEACTIVATE' });
    expect(s.transport.callsTo('POST', endpoint).map((c) => c.body)).toEqual([{ capture_id: 'original', confirmation: 'DEACTIVATE' }]);
    expect(button(header, label).disabled).toBe(true);
    expect(text(s.app.notify.el)).toContain('restore host network');
    expect(text(s.app.notify.el)).toContain('50%');
    expect(text(s.app.notify.el)).not.toContain('settings restored');
    s.app.navigate({ tab: 'configuration', view: 'deactivate' });
    await settle();
    expect(button(s.root, 'Restore original backup').disabled).toBe(true);
    s.transport.responses['GET /state'] = snapshot({ reason: 'deactivated' });
    s.transport.responses['GET /operations/op-x'] = {
      ...running, state: 'succeeded', progress_pct: 100,
      steps: [{ name: 'restore host network', state: 'done', message: 'Check the uplink cable', started_at: NOW, ended_at: NOW }],
    };
    await vi.advanceTimersByTimeAsync(2000);
    expect(text(s.app.notify.el)).toContain('Ubuntu network settings restored');
    expect(text(s.app.notify.el)).toContain('Check the uplink cable');
    expect(text(s.root.querySelector('.status-bar')!)).toContain('deactivated');
    expect(button(header, label).disabled).toBe(false);
    await vi.advanceTimersByTimeAsync(2000);
    expect(s.transport.callsTo('GET', '/operations/op-x')).toHaveLength(2);
    await click(s.app.notify.el, 'Dismiss');
    expect(s.root.querySelector('.restore-result')).toBeNull();
  });

  it('allows cancelling or choosing a later backup and reports an incomplete restore', async () => {
    const s = await setup({
      'GET /network/host-captures': backups,
      'GET /operations/op-x': { ...running, state: 'failed', message: 'Capture missing', steps: [] },
    });
    await click(s.root, label);
    await answerDialog({}, false);
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(0);
    await click(s.root, label);
    const dialog = openDialog()!;
    const phrase = dialog.querySelector<HTMLInputElement>('input[name="confirmation"]')!;
    phrase.value = 'DEACTIVATE';
    phrase.dispatchEvent(new Event('input'));
    const choice = dialog.querySelector('select')!;
    choice.value = 'later';
    choice.dispatchEvent(new Event('change'));
    expect(text(dialog)).toContain('Backup ID later');
    expect(button(dialog, 'Deactivate and restore').disabled).toBe(true);
    await answerDialog({ confirmation: 'DEACTIVATE' });
    expect(s.transport.callsTo('POST', endpoint)[0]?.body).toEqual({ capture_id: 'later', confirmation: 'DEACTIVATE' });
    expect(text(s.app.notify.el)).toContain('restore incomplete');
    expect(text(s.app.notify.el)).toContain('Capture missing');
  });

  it('resumes progress when the GUI reopens during a restore', async () => {
    const s = await setup({
      'GET /operations': { operations: [running] },
      'GET /operations/op-x': running,
    });
    expect(text(s.app.notify.el)).toContain('Restoring Ubuntu networking');
    expect(button(s.root, label).disabled).toBe(true);
    expect(s.transport.callsTo('GET', '/operations/op-x')).toHaveLength(1);
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(0);
  });

  it.each(['running', 'succeeded'])('rejects stale confirmation if another restore is already %s', async (state) => {
    const s = await setup({ 'GET /operations/op-x': { ...running, state } });
    await click(s.root, label);
    s.transport.emit({ type: 'operation', data: {
      operation_id: 'op-x', kind: running.kind, state: 'running', step: null, message: null, ts: NOW, progress_pct: 50,
    } });
    await answerDialog({ confirmation: 'DEACTIVATE' });
    expect(button(s.root, label).disabled).toBe(state === 'running');
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(0);
  });

  it('recovers from an unavailable operations list and completes even when the stream misses the final update', async () => {
    vi.useFakeTimers();
    const s = await setup({
      'GET /operations': new ApiError(503, null),
      'GET /operations/op-x': running,
    });
    s.transport.responses['GET /operations'] = { operations: [running] };
    await vi.advanceTimersByTimeAsync(2000);
    expect(button(s.root, label).disabled).toBe(true);
    expect(text(s.root.querySelector('.status-bar')!)).toContain('1 running');
    s.transport.responses['GET /operations/op-x'] = new ApiError(0, null, 'connection reset');
    await vi.advanceTimersByTimeAsync(2000);
    expect(text(s.app.notify.el)).toContain('Operation status unavailable');
    expect(text(s.app.notify.el)).toContain('Last reported');
    expect(text(s.app.notify.el)).toContain('connection reset');
    expect(button(s.root, label).disabled).toBe(true);
    s.transport.responses['GET /operations/op-x'] = { ...running, state: 'succeeded', steps: [], progress_pct: 100 };
    await vi.advanceTimersByTimeAsync(2000);
    expect(text(s.app.notify.el)).toContain('Ubuntu network settings restored');
    expect(text(s.app.notify.el)).not.toContain('Last reported');
    expect(s.root.querySelector('.status-bar .ops')).toBeNull();
    expect(button(s.root, label).disabled).toBe(false);
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(0);
  });

  it('starts monitoring without waiting for preferences and never treats the wrong operation as a success', async () => {
    vi.useFakeTimers();
    const s = await setup({
      'GET /attention/preferences': () => new Promise(() => undefined),
      'GET /operations': { operations: [running] },
      'GET /operations/op-x': { ...running, state: 'succeeded', kind: 'setup.activate' },
    });
    expect(text(s.app.notify.el)).toContain('unexpected operation status');
    expect(text(s.app.notify.el)).not.toContain('settings restored');
    expect(button(s.root, label).disabled).toBe(true);
    await click(s.app.notify.el, 'Stop checking');
    expect(button(s.root, label).disabled).toBe(false);
    expect(s.root.querySelector('.restore-result')).toBeNull();
    await vi.advanceTimersByTimeAsync(4000);
    expect(s.transport.callsTo('GET', '/operations/op-x')).toHaveLength(1);
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(0);
  });

  it('coalesces progress events and keeps all controls locked when the stream beats the acceptance reply', async () => {
    vi.useFakeTimers();
    let accepted!: (value: { operation_id: string }) => void;
    const s = await setup({
      'GET /network/host-captures': backups,
      'POST /network/deactivate-restore': () => new Promise((resolve) => { accepted = resolve; }),
      'GET /operations/op-x': running,
    }, '#/configuration/deactivate');
    await click(s.root, 'Restore this backup');
    expect(button(s.root, label).disabled).toBe(true);
    await answerDialog({ confirmation: 'DEACTIVATE' });
    s.transport.emit({ type: 'operation', data: {
      operation_id: 'op-x', kind: running.kind, state: 'running', step: null, message: null, ts: NOW, progress_pct: 50,
    } });
    await settle();
    accepted({ operation_id: 'op-x' });
    await settle();
    expect(button(s.root, label).disabled).toBe(true);
    expect(button(s.root, 'Restore this backup').disabled).toBe(true);
    expect(s.transport.callsTo('GET', '/operations/op-x')).toHaveLength(1);
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(1);
  });

  it('checks status when a restore response omits the operation ID and never treats it as success', async () => {
    const s = await setup({ 'POST /network/deactivate-restore': { operation_id: ' ' } });
    await click(s.root, label);
    s.transport.responses['GET /operations'] = { operations: [running] };
    s.transport.responses['GET /operations/op-x'] = running;
    await answerDialog({ confirmation: 'DEACTIVATE' });
    expect(text(s.app.notify.el)).toContain('Missing operation ID');
    expect(button(s.root, label).disabled).toBe(true);
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(1);
  });

  it('checks the chosen backup after confirmation and refuses a missing selection', async () => {
    const s = await setup({ 'GET /network/host-captures': backups });
    await click(s.root, label);
    const choice = openDialog()!.querySelector('select')!;
    choice.replaceChildren();
    await answerDialog({ confirmation: 'DEACTIVATE' });
    expect(text(s.app.notify.el)).toContain('Select a listed Ubuntu network backup');
    expect(button(s.root, label).disabled).toBe(false);
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(0);
  });

  it('does not open a pending backup selection if a restore starts in the meantime', async () => {
    let finish!: (v: typeof backups) => void;
    const s = await setup({
      'GET /network/host-captures': () => new Promise(resolve => { finish = resolve; }),
      'GET /operations/op-x': running,
    });
    await click(s.root, label);
    s.transport.emit({ type: 'operation', data: {
      operation_id: 'op-x', kind: running.kind, state: 'running', step: null, message: null, ts: NOW, progress_pct: 50,
    } });
    await settle();
    finish(backups);
    await settle();
    expect(openDialog()).toBeNull();
    expect(button(s.root, label).disabled).toBe(true);
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(0);
  });

  it('checks for an active restore after losing the acceptance reply without resending the mutation', async () => {
    vi.useFakeTimers();
    const s = await setup({
      'POST /network/deactivate-restore': new ApiError(0, null, 'controller connection lost'),
      'GET /operations/op-x': running,
    });
    await click(s.root, label);
    s.transport.responses['GET /operations'] = { operations: [running] };
    await answerDialog({ confirmation: 'DEACTIVATE' });
    expect(text(s.app.notify.el)).toContain('did not confirm');
    expect(text(s.app.notify.el)).toContain('Restoring Ubuntu networking');
    expect(button(s.root, label).disabled).toBe(true);
    await vi.advanceTimersByTimeAsync(5000);
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(1);
  });

  it('never submits without an available backup', async () => {
    const s = await setup({ 'GET /network/host-captures': { captures: [] } });
    await click(s.root, label);
    expect(text(s.app.notify.el)).toContain('No Ubuntu network backup');
    s.transport.responses['GET /network/host-captures'] = { captures: [{ id: '', files: [] }] };
    await click(s.root, label);
    expect(text(s.app.notify.el)).toContain('backup list is incomplete');
    s.transport.responses['GET /network/host-captures'] = new Error('controller unavailable');
    await click(s.root, label);
    expect(text(s.app.notify.el)).toContain('systemctl status vopnsensed');
    s.transport.responses['GET /network/host-captures'] = new ApiError(503, null);
    s.transport.responses['GET /setup/status'] = new Error('setup status unavailable');
    await click(s.root, label);
    expect(text(s.app.notify.el)).toContain('Cannot list Ubuntu network backups');
    s.transport.responses['GET /setup/status'] = { setup_mode: true };
    await click(s.root, label);
    expect(text(s.app.notify.el)).toContain('Setup mode has no Ubuntu network backups');
    expect(openDialog()).toBeNull();
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(0);
  });

  it('reports a blocking activation, retries its status and never automatically submits again', async () => {
    const s = await setup({
      'POST /network/deactivate-restore': new ApiError(409, {
        code: 'operation_in_progress', operation_id: 'op-active', message: 'Activation in progress', request_id: null, issues: [], conflict: null,
      }),
      'GET /operations/op-active': new Error('socket error'),
    });
    await click(s.root, label);
    await answerDialog({ confirmation: 'DEACTIVATE' });
    expect(text(s.app.notify.el)).toContain('socket error');
    s.transport.responses['GET /operations/op-active'] = { ...running, id: 'op-active', kind: 'setup.activate' };
    await click(s.app.notify.el, 'Check again');
    expect(text(s.app.notify.el)).toContain('Restore has not started');
    expect(text(s.app.notify.el)).toContain('50%');
    s.transport.responses['GET /operations/op-active'] = { ...running, id: 'op-active', kind: 'setup.activate', state: 'failed', steps: [] };
    s.app.store.invalidate('operations');
    await settle();
    expect(text(s.app.notify.el)).toContain('Select Restore Ubuntu networking again');
    expect(s.transport.callsTo('POST', endpoint)).toHaveLength(1);
  });
});

describe('status helpers', () => {
  it('lists degraded enabled services and detects policies in force', () => {
    const s = snapshot({ capabilities: [cap('firewall'), cap('proxy', 'failed'), { ...cap('cache', 'disabled'), enabled: true }, { ...cap('dns', 'failed'), enabled: false }] });
    expect(degradedServices(s)).toHaveLength(1);
    expect(policyActive(s)).toBe(false);
    expect(policyActive(snapshot({ state: 'fail_open' }))).toBe(true);
    expect(policyActive(snapshot({ state: 'fail_closed' }))).toBe(true);
  });
});
