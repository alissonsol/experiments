// Requirements: GUI-001, GUI-002, APP-006, FAIL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421c30b2-ae13-4d45-9df7-881d6075eeca
// Application shell: header status bar (state, distinct failure-policy
// badges, availability, degraded services, alarms, approvals, operation
// progress, stream freshness), the four tabs in fixed order with ARIA
// roles, hash routing that never awaits loads, SSE resync, approvals
// overlay with typed confirmation, audio unlock on first interaction.
import { afterEach, describe, expect, it } from 'vitest';
import { mountApp, type AppHandle } from '../src/app';
import { WebAudioEngine, type AudioContextLike } from '../src/audio/engine';
import { APPROVE_PHRASE } from '../src/components/approvals';
import { degradedServices, policyActive } from '../src/components/statusBar';
import { AppStore } from '../src/store/store';
import { TABS } from '../src/tabs/index';
import type { TabModule } from '../src/view';
import { cap, FakeAudioContext, FakeTransport, NOW, snapshot, type Responder } from './fixtures';
import { answerDialog, click, settle, text } from './harness';

let app: AppHandle | null = null;
afterEach(() => {
  app?.dispose();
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
    await click(s.root, 'Acknowledge');
    expect(s.transport.callsTo('POST', '/attention/att1/ack')).toHaveLength(1);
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
