// Requirements: CFG-001, CFG-002, NET-010, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b9de82-980f-42fc-8dc3-49de6a85d0fc
// Configuration tab: every page shows current vs proposed values with
// Validate / Plan / Apply / Discard and the revision history; validation
// issues map to fields by path; disruptive plans need a typed
// confirmation; a 409 conflict shows the three-way diff and is never
// resolved silently; the setup wizard runs while unconfigured; operational
// panels (CA, updates, backups, VM, failure policy, diagnostics,
// deactivate) send the right requests with typed confirmations.
import { afterEach, describe, expect, it } from 'vitest';
import { ApiClient } from '../src/api/client';
import { ACKNOWLEDGE_NOTE, activationAdvisories, advisoryList } from '../src/components/advisories';
import type { ApprovalList, AvLimitsReport, CapacityReport, ConflictBody, HostAdvisory, HostInventory, Operation, PrerequisiteReport, SessionInfo, StateSnapshot } from '../src/generated/index';
import { routeDef } from '../src/routes';
import { AppStore } from '../src/store/store';
import { configurationTab } from '../src/tabs/configuration/index';
import { newNet } from '../src/tabs/configuration/net-forms';
import { confirmPlan, planView } from '../src/tabs/configuration/page';
import { nicLabel, unusableReason } from '../src/tabs/configuration/nic-roles';
import { managedBy, PHRASES, SECTIONS, sectionView } from '../src/tabs/configuration/sections';
import { APPLY_PHRASE, ConfigSession, isDisruptive } from '../src/tabs/configuration/session';
import { ACTIVATE_PHRASE, SETUP_MODE_STEPS, WIZARD_STEPS, wizardSteps } from '../src/tabs/configuration/setup';
import { ApiError } from '../src/transport/Transport';
import { liveDraft } from './backend';
import { DESIRED, defaultResponses, draftView, FakeTransport, NOW, plan, snapshot } from './fixtures';
import { answerDialog, button, click, makeCtx, mountView, openDialog, settle, text, type Mounted } from './harness';

const ADVISED_PREREQUISITES: PrerequisiteReport = {
  items: [{ package: 'qemu-kvm', installed: null, candidate: '1:9', satisfied: false }],
  conditions: ['KVM missing'],
  advisories: [
    { id: 'firewall.ufw', level: 'warning', req: 'PRE-001, NET-009', subject: 'ufw.service', message: 'ufw drops input on the host', remedy: 'allow input on vop-mgmt', ack_required: true },
    { id: 'service.networkd', level: 'note', req: 'PRE-002', subject: null, message: 'systemd-networkd is not active', remedy: null, ack_required: false },
  ],
  notes: ['live ruleset not readable'],
};

/** Prerequisites as evaluated for a draft whose WAN NIC carries the session. */
const ACCESS_PREREQUISITES: PrerequisiteReport = {
  items: [],
  conditions: [],
  advisories: [
    { id: 'access.role_nic_session', level: 'warning', req: 'NET-010', subject: 'enp4s0', message: 'this session reaches the host over enp4s0', remedy: 'activate from the local console', ack_required: true },
    { id: 'firewall.ufw', level: 'warning', req: 'PRE-001, NET-009', subject: 'ufw', message: 'ufw drops input on the host', remedy: 'sudo ufw allow in on vopmgmt0', ack_required: false },
    { id: 'firewall.ufw_forward', level: 'warning', req: 'NET-009', subject: 'ufw', message: 'ufw forward policy DROP', remedy: null, ack_required: false },
    { id: 'service.networkd', level: 'note', req: 'PRE-002', subject: null, message: 'systemd-networkd is not active', remedy: null, ack_required: false },
  ],
  notes: [],
};

const ROUTE_LOSS: HostAdvisory = {
  id: 'access.role_nic_default_route', level: 'warning', req: 'NET-010', subject: 'enp5s0',
  message: 'the host loses its default route', remedy: 'configure an independent uplink', ack_required: false,
};

let m: Mounted | null = null;
afterEach(() => {
  m?.dispose();
  m = null;
  document.body.innerHTML = '';
});

const conflict: ConflictBody = {
  base_revision: 3,
  current_revision: 4,
  diff: [
    { path: 'dns.mode', base: '"recursive"', ours: '"forward"', theirs: '"recursive"' },
    { path: 'dns.local_domain', base: '"lan"', ours: '"lan"', theirs: '"home"' },
    { path: 'wan.mtu', base: '1500', ours: null, theirs: '1500' },
  ],
};
const conflictError = (): ApiError =>
  new ApiError(409, { code: 'conflict', message: 'revision conflict', request_id: null, issues: [], conflict, operation_id: null });

const staleDraft = (code: 'invalid_state' | 'conflict' = 'conflict'): ApiError =>
  new ApiError(409, { code, message: 'revision r17 is not an editable draft', request_id: null, issues: [], conflict: null, operation_id: null });

const changedElsewhere = () => ({
  'PATCH /config/drafts/10': staleDraft(),
  'GET /config/drafts/10': { ...draftView(10), status: 'discarded', replaced_by: 11 },
  'GET /config/drafts/11': { ...draftView(11), status: 'discarded', replaced_by: 13 },
  'GET /config/drafts/13': draftView(13, { dns: { ...DESIRED.dns, local_domain: 'elsewhere' } }),
  'PATCH /config/drafts/13': draftView(14),
});

function operationResult(state: Operation['state'], kind = 'setup.activate'): Operation {
  const { operations } = defaultResponses()['GET /operations'] as { operations: Operation[] };
  return { ...operations[0]!, id: 'op-x', kind, state, progress_pct: 100, steps: [] };
}

describe('configuration session', () => {
  it('keeps the last good snapshot and discloses malformed and failed reads, including a non-Error rejection', async () => {
    m = await mountView('configuration', 'network');
    const cs = m.ctx.config;
    m.transport.responses['GET /config'] = () => Promise.reject(null);
    m.transport.responses['GET /config/revisions'] = new Error('history offline');
    await cs.load();
    expect(cs.applied.peek()).toMatchObject({ status: 'stale', value: { revision: 3 } });
    expect(cs.revisions.peek()).toMatchObject({ status: 'stale', error: 'history offline' });
    expect(text(m.el)).toContain('Showing the last known applied settings');
    expect(text(m.el)).toContain('history offline');
    m.transport.responses['GET /config'] = { config: null, revision: 'broken' };
    m.transport.responses['GET /config/revisions'] = { revisions: [null] };
    await cs.load();
    expect(cs.applied.peek().error).toContain('Invalid configuration');
    expect(cs.revisions.peek().error).toContain('Invalid revision');
    expect(cs.proposed()).toEqual(DESIRED);
    Object.assign(m.transport.responses, defaultResponses());
    await cs.load();
    expect(cs.applied.peek().status).toBe('fresh');
    expect(cs.revisions.peek().error).toBeUndefined();
  });

  it('holds a submitted proposal through incorrect operation IDs, invalid states, failed reads and delayed commit', async () => {
    const proposed = draftView(10, { dns: { ...DESIRED.dns, local_domain: 'pending' } });
    const { ctx: { config: cs }, transport: t } = makeCtx({ 'POST /config/drafts': proposed });
    await cs.load();
    await cs.apply(async () => null);
    const final = operationResult('succeeded', 'config.apply');
    for (const op of [{ state: 'succeeded' }, { ...final, id: 'different' }, { ...final, state: 'unknown' },
      { ...final, kind: 'setup.activate' }, { ...final, progress_pct: 101 }]) {
      t.responses['GET /operations/op-x'] = op;
      await expect(cs.refreshSubmission()).rejects.toThrow('verify');
      expect(cs.submitted.peek()?.id).toBe('op-x');
    }
    t.responses['GET /operations/op-x'] = operationResult('succeeded', 'config.apply');
    await expect(cs.refreshSubmission()).rejects.toThrow('confirm');
    t.responses['GET /config'] = new Error('disconnected');
    await expect(cs.validate()).rejects.toThrow('confirm');
    expect(cs.proposed()?.dns.local_domain).toBe('pending');
    t.responses['GET /config'] = { revision: 10, config: proposed.config, applied_at: NOW };
    await cs.refreshSubmission();
    expect(cs.submitted.peek()).toBeNull();
    expect(cs.applied.peek().value?.revision).toBe(10);
    expect(t.callsTo('POST', '/config/drafts/10/apply')).toHaveLength(1);
    expect(t.calls.filter(c => c.method === 'POST' && c.path === '/config/drafts')).toHaveLength(1);
  });

  it('ignores a late configuration response when another refresh won the race', async () => {
    let finish!: (value: unknown) => void;
    const old = new Promise(resolve => { finish = resolve; });
    const { ctx: { config: cs }, transport: t } = makeCtx({ 'GET /config': () => old });
    const first = cs.load();
    t.responses['GET /config'] = { revision: 12, config: DESIRED, applied_at: NOW };
    await cs.load();
    finish({ revision: 5, config: DESIRED, applied_at: NOW });
    await first;
    expect(cs.applied.peek().value?.revision).toBe(12);
  });

  it('rechecks a failed activation after an interrupted draft lookup and permits an absent retired draft', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'GET /operations/op-x': operationResult('failed'),
      'GET /config/drafts/10': new Error('connection reset'),
    });
    await cs.activate(async () => true);
    await expect(cs.refreshSubmission()).rejects.toThrow('reset');
    expect(cs.submitted.peek()?.id).toBe('op-x');
    t.responses['GET /config/drafts/10'] = new ApiError(404, null);
    await cs.refreshSubmission();
    expect(cs.retry.peek()?.id).toBe(10);
    expect(cs.submitted.peek()).toBeNull();
    expect(t.callsTo('POST', '/setup/activate')).toHaveLength(1);
  });

  it('does not replay apply or activation after a missing or malformed acknowledgement', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'POST /config/drafts/10/apply': new ApiError(0, null, 'reset'),
      'POST /setup/activate': { operation_id: ' ' },
    });
    await expect(cs.apply(async () => null)).rejects.toThrow('Operations & events');
    expect(cs.plan.peek()).toBeNull();
    expect(cs.draft.peek()?.id).toBe(10);
    await expect(cs.activate(async () => true)).rejects.toThrow('no operation ID');
    expect(cs.submitted.peek()).toBeNull();
    expect(t.callsTo('POST', '/config/drafts/10/apply')).toHaveLength(1);
    expect(t.callsTo('POST', '/setup/activate')).toHaveLength(1);
  });

  it('accepts a saved successor after a lost reply without sending another PATCH', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      ...changedElsewhere(),
      'PATCH /config/drafts/10': new Error('lost reply'),
    });
    await expect(cs.edit('dns.local_domain', 'elsewhere')).rejects.toThrow('lost reply');
    t.responses['GET /config/drafts/10'] = new Error('still down');
    await expect(cs.resolveEdit(true)).rejects.toThrow('still down');
    expect(cs.saveFailed.peek()).toBe(true);
    Object.assign(t.responses, changedElsewhere());
    await cs.resolveEdit(true);
    expect(cs.saveFailed.peek()).toBe(false);
    expect(cs.draft.peek()?.id).toBe(13);
    expect(t.calls.filter(c => c.method === 'PATCH')).toHaveLength(1);
    await cs.resolveEdit(true);
  });

  it('preserves queued input and requires a decision when a failed save overlaps a later change', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      ...changedElsewhere(),
      'PATCH /config/drafts/10': new Error('lost reply'),
    });
    const results = await Promise.allSettled([cs.edit('dns.local_domain', 'mine'), cs.edit('dns.dot', true)]);
    expect(results.map(r => r.status)).toEqual(['rejected', 'rejected']);
    await expect(cs.resolveEdit(true)).rejects.toThrow('Review both');
    await expect(cs.validate()).rejects.toThrow('conflicting settings');
    expect(cs.saveFailed.peek()).toBe(false);
    expect(cs.editConflict.peek()?.[0]?.path).toBe('dns.local_domain');
    await cs.resolveEdit(false);
    expect(t.callsTo('PATCH', '/config/drafts/13')[0]?.body).toMatchObject({ patch: { dns: { dot: true } } });
  });

  it('a refused value is dropped with its reason; edits queued behind it are saved', async () => {
    const live = liveDraft(DESIRED);
    m = await mountView('configuration', 'network', live.responders);
    const cs = m.ctx.config;
    const results = await Promise.allSettled([cs.edit('dns.upstreams', ['9.9.9']), cs.edit('dns.dot', true), cs.edit('dns.local_domain', 'home.arpa')]);
    expect(results.map((r) => r.status)).toEqual(['rejected', 'fulfilled', 'fulfilled']);
    expect(live.cfg().dns).toMatchObject({ upstreams: [], dot: true, local_domain: 'home.arpa' });
    expect(cs.saveFailed.peek()).toBe(false);
    expect(text(m.el.querySelector('.refused-edit') as HTMLElement)).toContain('dns.upstreams[0]: "9.9.9"');
    expect(text(m.el)).not.toContain('Edit not saved');
    expect((m.el.querySelector('.edit-fields') as HTMLFieldSetElement).disabled).toBe(false);
    // Nothing is pending: validation and later edits work, and answer the message.
    await expect(cs.validate()).resolves.toBe(true);
    await cs.edit('dns.upstreams', ['9.9.9.9']);
    expect(m.el.querySelector('.refused-edit')).toBeNull();
    expect(live.cfg().dns.upstreams).toEqual(['9.9.9.9']);
    await expect(cs.edit('dns.upstreams', ['x'])).rejects.toThrow('invalid configuration patch');
    await cs.discard();
    expect(cs.refused.peek()).toBeNull();
  });

  it('only a refusal of the values drops an edit: timeouts and server errors keep it', async () => {
    for (const [status, kept] of [[400, false], [422, false], [408, true], [500, true], [503, true], [0, true]] as const) {
      const { ctx: { config: cs } } = makeCtx({ 'PATCH /config/drafts/10': new ApiError(status, null) });
      await expect(cs.edit('dns.dot', true)).rejects.toThrow();
      expect([status, cs.saveFailed.peek(), cs.refused.peek() === null]).toEqual([status, kept, kept]);
    }
  });

  it('Retry save after a lost connection drops only the value the controller refuses', async () => {
    const live = liveDraft(DESIRED);
    const patch = live.responders['PATCH /config/drafts/:id'] as (c: { body?: unknown }) => unknown;
    let down = true;
    const { ctx: { config: cs } } = makeCtx({
      ...live.responders,
      'PATCH /config/drafts/:id': (c: { body?: unknown }) => {
        if (down) throw new ApiError(0, null, 'connection lost');
        return patch(c);
      },
    });
    await Promise.allSettled([cs.edit('dns.dot', true), cs.edit('dns.upstreams', ['bad']), cs.edit('dns.local_domain', 'home.arpa')]);
    expect(cs.saveFailed.peek()).toBe(true);
    down = false;
    await expect(cs.resolveEdit(true)).rejects.toThrow('dns.upstreams[0]');
    expect(live.cfg().dns).toMatchObject({ dot: true, upstreams: [], local_domain: 'home.arpa' });
    expect(cs.saveFailed.peek()).toBe(false);
    expect(cs.refused.peek()).toContain('dns.upstreams[0]');
    // Without a bad value they are saved together, in one request.
    down = true;
    await Promise.allSettled([cs.edit('dns.dot', false), cs.edit('dns.local_domain', 'lan')]);
    down = false;
    await cs.resolveEdit(true);
    expect(live.cfg().dns).toMatchObject({ dot: false, local_domain: 'lan' });
    expect(cs.refused.peek()).toBeNull();
  });

  it('guards against mismatched, cyclic and malformed draft responses', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'GET /config/drafts/10': draftView(99),
      'GET /config/drafts/12': { ...draftView(12), status: 'discarded', replaced_by: 12 },
      'PATCH /config/drafts/10': { id: 13 },
    });
    await expect(cs.resume(10)).rejects.toThrow('verify');
    await expect(cs.resume(12)).rejects.toThrow('follow');
    expect(t.callsTo('GET', '/config/drafts/12')).toHaveLength(1);
    await expect(cs.edit('dns.local_domain', 'mine')).rejects.toThrow('verify');
    expect(cs.draft.peek()?.id).toBe(10);
    await cs.resolveEdit(false);
    expect(cs.saveFailed.peek()).toBe(false);
    expect(cs.proposed()?.dns.local_domain).toBe('lan');
  });

  it('merges two fast edits made in different cells of the same table row', async () => {
    const row = { id: 4, net: { name: 'Work', v4: '10.4.0.0/24', gw4: '10.4.0.1', v6: null, dhcp4: null, dns_servers: [], reservations: [], static_routes: [], managed_network: false } };
    const first = { ...row, net: { ...row.net, name: 'Office' } };
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'GET /config/drafts/10': { ...draftView(10), config: { ...DESIRED, vlans: [row] } },
      'PATCH /config/drafts/10': { ...draftView(11), config: { ...DESIRED, vlans: [first] } },
      'PATCH /config/drafts/11': draftView(12),
    });
    await cs.resume(10);
    await Promise.all([cs.edit('vlans', [first]), cs.edit('vlans', [{ ...row, id: 9 }])]);
    expect(t.callsTo('PATCH', '/config/drafts/11')[0]?.body).toMatchObject({ patch: { vlans: [{ ...first, id: 9 }] } });
  });

  it('stops after another editor supersedes two successive plan or save attempts', async () => {
    for (const action of ['plan', 'edit']) {
      const { ctx: { config: cs }, transport: t } = makeCtx({
        ...changedElsewhere(),
        'POST /config/drafts/10/plan': staleDraft(),
        'POST /config/drafts/13/plan': () => {
          t.responses['GET /config/drafts/13'] = { ...draftView(13), status: 'discarded', replaced_by: 14 };
          return staleDraft();
        },
        'PATCH /config/drafts/13': () => {
          t.responses['GET /config/drafts/13'] = { ...draftView(13), status: 'discarded', replaced_by: 14 };
          return staleDraft();
        },
      });
      if (action === 'plan') await expect(cs.makePlan()).rejects.toThrow('changed again');
      else await expect(cs.edit('dns.dot', true)).rejects.toThrow('Review both');
      expect(cs.draft.peek()?.id).toBe(14);
      expect(cs.plan.peek()).toBeNull();
      expect(t.calls.filter(c => c.method !== 'GET')).toHaveLength(3);
    }
  });

  it('keeps a successful rebase visible if retiring the old draft fails', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'POST /config/drafts/10/apply': conflictError(),
      'POST /config/drafts/10/discard': new Error('disconnected'),
    });
    await expect(cs.apply(async () => null)).rejects.toThrow('revision conflict');
    t.responses['POST /config/drafts'] = draftView(12);
    t.responses['PATCH /config/drafts/12'] = draftView(13);
    await expect(cs.rebase()).rejects.toThrow('saved as r13');
    expect(cs.draft.peek()?.id).toBe(13);
    expect(cs.conflict.peek()).toBeNull();
    expect(t.callsTo('PATCH', '/config/drafts/12')).toHaveLength(1);
  });

  it('refuses an incomplete validation result or an unverifiable plan before asking for approval', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'POST /config/drafts/10/validate': { valid: true, issues: [null] },
    });
    await expect(cs.validate()).rejects.toThrow('validation report');
    let asked = false;
    for (const invalid of [{ draft: 11 }, { base: 2 }, { plan_hash: '' }, { requires_approval: null }, { host_access: 'unknown' }, { host_access: [null] },
      { diff: [null] }, { steps: null }, { diff: null }, { steps: [{ name: 'bad', description: 'unknown', impact: '???' }] }]) {
      t.responses['POST /config/drafts/10/plan'] = { ...plan(), ...invalid };
      await expect(cs.apply(async () => { asked = true; return APPLY_PHRASE; })).rejects.toThrow('verify the plan');
      expect(cs.plan.peek()).toBeNull();
    }
    expect(asked).toBe(false);
    expect(t.callsTo('POST', '/config/drafts/10/approve')).toHaveLength(0);
    expect(t.callsTo('POST', '/config/drafts/10/apply')).toHaveLength(0);
  });

  it('refreshes a frozen proposal, and leaves an in-flight or unconfirmed revision untouched', async () => {
    for (const status of ['approved', 'applying', 'draft', 'discarded']) {
      const { ctx: { config: cs }, transport: t } = makeCtx({
        'PATCH /config/drafts/10': staleDraft(),
        'POST /config/drafts': draftView(15),
        'PATCH /config/drafts/15': draftView(16),
      });
      await cs.load();
      await cs.resume(10);
      t.responses['GET /config/drafts/10'] = { ...draftView(10), status };
      if (status === 'applying' || status === 'draft') {
        await expect(cs.edit('dns.dot', true)).rejects.toThrow(status === 'applying' ? 'being applied' : 'could not confirm');
        expect(cs.saveFailed.peek()).toBe(true);
        expect(t.callsTo('PATCH', '/config/drafts/15')).toHaveLength(0);
      } else {
        await cs.edit('dns.dot', true);
        expect(cs.draft.peek()?.id).toBe(16);
        expect(t.callsTo('POST', '/config/drafts')[0]?.body).toMatchObject({ config: status === 'approved' ? DESIRED : null });
      }
    }
  });

  it('handles a second failed preview, a failed replacement save and an already saved edit', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      ...changedElsewhere(),
      'POST /config/drafts/10/validate': staleDraft(),
      'POST /config/drafts/13/validate': new Error('offline'),
    });
    await expect(cs.validate()).rejects.toThrow('offline');
    expect(cs.draft.peek()?.id).toBe(13);
    await cs.discard();
    t.responses['PATCH /config/drafts/13'] = new Error('offline');
    await expect(cs.edit('dns.dot', true)).rejects.toThrow('offline');
    expect(cs.saveFailed.peek()).toBe(true);
    await cs.discard();
    await cs.edit('dns.local_domain', 'elsewhere');
    expect(cs.draft.peek()?.id).toBe(13);
    expect(t.callsTo('PATCH', '/config/drafts/13')).toHaveLength(1);
  });

  it('cancels a failed first edit and only dismisses a stale discard when the revision really closed', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'POST /config/drafts': new Error('offline'),
      'POST /config/drafts/10/discard': staleDraft(),
    });
    await expect(cs.edit('dns.local_domain', 'mine')).rejects.toThrow('offline');
    expect(await cs.resume(10)).toBeNull();
    await cs.resolveEdit(false);
    expect(cs.applied.peek().value?.revision).toBe(3);
    await cs.resume(10);
    await expect(cs.discard()).rejects.toThrow('draft is still saved');
    expect(cs.draft.peek()?.id).toBe(10);
    t.responses['GET /config/drafts/10'] = { ...draftView(10), status: 'discarded' };
    await cs.discard();
    expect(cs.draft.peek()).toBeNull();
    expect(await cs.refreshSubmission()).toBeUndefined();
  });

  it('keeps editing locked during a lost progress reply and resumes polling on a new event', async () => {
    let finish!: (op: Operation) => void;
    m = await mountView('configuration', 'network', {
      'GET /operations/op-x': () => new Promise(resolve => { finish = resolve; }),
    });
    const cs = m.ctx.config;
    await cs.activate(async () => true);
    await settle();
    m.store.invalidate('operations');
    expect(m.transport.callsTo('GET', '/operations/op-x')).toHaveLength(1);
    finish({ ...operationResult('running'), progress_pct: 29, message: 'checking links' });
    await settle();
    expect(text(m.el)).toContain('29% checking links');
    m.transport.responses['GET /operations/op-x'] = new Error('offline');
    m.store.invalidate('operations');
    await settle();
    expect(text(m.el)).toContain('Waiting for the local controller');
    expect(m.el.querySelector<HTMLFieldSetElement>('.edit-fields')?.disabled).toBe(true);
    m.transport.responses['GET /operations/op-x'] = operationResult('failed');
    m.store.invalidate('operations');
    await settle();
    expect(text(m.el)).toContain('Your proposed settings are here for review');
    expect(m.el.querySelector<HTMLFieldSetElement>('.edit-fields')?.disabled).toBe(false);
    expect(m.transport.callsTo('POST', '/setup/activate')).toHaveLength(1);
  });

  it('ignores a late failed status when another window refresh already confirmed success', async () => {
    let finish!: (op: Operation) => void;
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'GET /operations/op-x': () => new Promise(resolve => { finish = resolve; }),
      'GET /config': { revision: 10, config: DESIRED, applied_at: NOW },
    });
    await cs.apply(async () => null);
    const earlier = cs.refreshSubmission();
    t.responses['GET /operations/op-x'] = operationResult('succeeded', 'config.apply');
    await cs.refreshSubmission();
    finish(operationResult('failed', 'config.apply'));
    await earlier;
    expect(cs.submitted.peek()).toBeNull();
    expect(cs.retry.peek()).toBeNull();
    expect(t.callsTo('GET', '/config/drafts/10')).toHaveLength(0);
  });

  it('does not apply a stale retry when a refreshed snapshot arrived during the draft lookup', async () => {
    let finish!: (draft: unknown) => void;
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'GET /operations/op-x': operationResult('failed'),
      'GET /config/drafts/10': () => new Promise(resolve => { finish = resolve; }),
    });
    await cs.activate(async () => true);
    const earlier = cs.refreshSubmission();
    await settle();
    t.responses['GET /config'] = { revision: 10, config: DESIRED, applied_at: NOW };
    await cs.load();
    finish(draftView(10));
    await expect(earlier).rejects.toThrow('Checking the result again');
    await cs.refreshSubmission();
    expect(cs.retry.peek()).toBeNull();
    expect(cs.submitted.peek()).toBeNull();
    expect(t.callsTo('POST', '/setup/activate')).toHaveLength(1);
  });

  it('cancelling a pending retry prevents an edit from being replayed after reconnection', async () => {
    let finish!: (draft: unknown) => void;
    m = await mountView('configuration', 'network', {
      'PATCH /config/drafts/10': new Error('lost reply'),
      'GET /config/drafts/10': () => new Promise(resolve => { finish = resolve; }),
    });
    const cs = m.ctx.config;
    await expect(cs.edit('dns.local_domain', 'mine')).rejects.toThrow('lost reply');
    const earlier = cs.resolveEdit(true);
    await click(m.el, 'Cancel unsaved edit');
    finish(draftView(10));
    await earlier;
    expect(cs.saveFailed.peek()).toBe(false);
    expect(m.transport.callsTo('PATCH', '/config/drafts/10')).toHaveLength(1);
    expect(cs.proposed()?.dns.local_domain).toBe('lan');
  });

  it('serializes edits, validation, plan and approval against the returned revision each time', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'PATCH /config/drafts/10': draftView(11),
      'PATCH /config/drafts/11': draftView(12),
      'POST /config/drafts/12/plan': { ...plan(true), draft: 12 },
    });
    await cs.load();
    await Promise.all([
      cs.edit('dns.mode', 'forward'),
      cs.patch({}, { 'secret:pppoe': 'value' }),
      cs.validate(), cs.makePlan(), cs.apply(async () => APPLY_PHRASE),
    ]);
    expect(t.calls.filter(c => c.method !== 'GET').map(c => c.path)).toEqual([
      '/config/drafts', '/config/drafts/10', '/config/drafts/11', '/config/drafts/12/validate',
      '/config/drafts/12/plan', '/config/drafts/12/approve', '/config/drafts/12/apply',
    ]);
    expect(cs.plan.peek()).toBeNull();
    expect(cs.saving.peek()).toBe(0);
    t.responses['GET /config'] = { revision: 12, config: DESIRED, applied_at: NOW };
    t.responses['POST /config/drafts'] = { ...draftView(15), base: 12 };
    await cs.edit('dns.mode', 'recursive');
    expect(t.callsTo('POST', '/config/drafts').at(-1)?.body).toEqual({ base: 12, config: null });
    expect(t.callsTo('PATCH', '/config/drafts/15')).toHaveLength(1);
  });

  it('follows only the edited draft and saves a disjoint field on its newest replacement', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx(changedElsewhere());
    await cs.resume(10);
    await cs.edit('dns.mode', 'forward');
    expect(t.callsTo('PATCH', '/config/drafts/13')[0]?.body).toEqual({ expected: 13, patch: { dns: { mode: 'forward' } } });
    expect(cs.draft.peek()?.id).toBe(14);
    expect(cs.editConflict.peek()).toBeNull();
    expect(t.callsTo('GET', '/config/drafts/12')).toHaveLength(0);
  });

  it('re-plans a superseded draft, but never transfers an approval to its successor', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      ...changedElsewhere(),
      'POST /config/drafts/10/plan': staleDraft('invalid_state'),
      'POST /config/drafts/13/plan': { ...plan(true), draft: 13 },
      'POST /config/drafts/13/approve': staleDraft(),
    });
    expect((await cs.makePlan()).draft).toBe(13);
    t.responses['GET /config/drafts/13'] = { ...draftView(13), status: 'discarded', replaced_by: 14 };
    await expect(cs.apply(async () => APPLY_PHRASE)).rejects.toThrow('changed during review');
    expect(cs.draft.peek()?.id).toBe(14);
    expect(cs.plan.peek()).toBeNull();
    expect(t.callsTo('POST', '/config/drafts/14/approve')).toHaveLength(0);
    expect(t.calls.some(c => c.path.endsWith('/apply'))).toBe(false);
  });

  it.each([true, false])('offers both values before resolving a concurrent field edit (keep local = %s)', async (mine) => {
    m = await mountView('configuration', 'network', changedElsewhere());
    const cs = m.ctx.config;
    await expect(cs.edit('dns.local_domain', 'mine')).rejects.toThrow('Review both');
    expect(text(m.el)).toContain('mine');
    expect(text(m.el)).toContain('elsewhere');
    expect(m.transport.callsTo('PATCH', '/config/drafts/13')).toHaveLength(0);
    await expect(cs.makePlan()).rejects.toThrow('Choose which');
    await click(m.el, mine ? 'Keep my edit' : 'Use newer settings');
    expect(cs.editConflict.peek()).toBeNull();
    const calls = m.transport.callsTo('PATCH', '/config/drafts/13');
    expect(calls).toHaveLength(mine ? 1 : 0);
    if (mine) expect(calls[0]?.body).toEqual({ expected: 13, patch: { dns: { local_domain: 'mine' } } });
    else expect(cs.proposed()?.dns.local_domain).toBe('elsewhere');
  });

  it('requires a decision for write-only changes without exposing the value', async () => {
    m = await mountView('configuration', 'setup', changedElsewhere());
    const cs = m.ctx.config;
    await expect(cs.patch({}, { 'secret:pppoe': 'private-input' })).rejects.toThrow('Review both');
    expect(text(m.el)).toContain('Passwords are never shown');
    expect(text(m.el)).not.toContain('private-input');
    await click(m.el, 'Keep my edit');
    expect(m.transport.callsTo('PATCH', '/config/drafts/13')[0]?.body).toMatchObject({ secrets: { 'secret:pppoe': 'private-input' } });
  });

  it('keeps the proposed config after an unsuccessful activation and starts a fresh draft on retry', async () => {
    const proposed = draftView(10, { dns: { ...DESIRED.dns, local_domain: 'kept' } });
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'POST /config/drafts': proposed,
      'GET /operations/op-x': operationResult('running'),
    });
    await cs.activate(async () => true);
    await expect(cs.validate()).rejects.toThrow('Wait for');
    t.responses['GET /operations/op-x'] = operationResult('failed');
    await cs.refreshSubmission();
    expect(cs.proposed()?.dns.local_domain).toBe('kept');
    t.responses['POST /config/drafts'] = draftView(15);
    await cs.validate();
    expect(t.calls.filter(c => c.method === 'POST' && c.path === '/config/drafts').at(-1)?.body).toEqual({ base: 3, config: proposed.config });
    expect(t.callsTo('POST', '/config/drafts/15/validate')).toHaveLength(1);
    expect(t.callsTo('POST', '/setup/activate')).toHaveLength(1);
  });

  it('does not plan a stale draft after a save error and lets the operator retry without typing again', async () => {
    m = await mountView('configuration', 'network', { 'PATCH /config/drafts/10': new Error('disconnected') });
    const cs = m.ctx.config;
    const results = await Promise.allSettled([cs.edit('dns.local_domain', 'pending'), cs.makePlan()]);
    expect(results.map(r => r.status)).toEqual(['rejected', 'rejected']);
    expect(m.transport.calls.some(c => c.path.endsWith('/plan'))).toBe(false);
    expect(text(m.el)).toContain('Edit not saved');
    m.transport.responses['PATCH /config/drafts/10'] = draftView(11);
    await click(m.el, 'Retry save');
    expect(m.transport.callsTo('PATCH', '/config/drafts/10').at(-1)?.body).toEqual({ expected: 10, patch: { dns: { local_domain: 'pending' } } });
    expect(cs.draft.peek()?.id).toBe(11);
    expect(text(m.el)).toContain('Draft saved');
  });

  it.each(['failed', 'rolled_back'] as const)('edits the linked replacement after %s provisioning without creating a second retry draft', async status => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'GET /operations/op-x': operationResult('rolled_back'),
      'GET /config/drafts/10': { ...draftView(10), status, replaced_by: 11 },
      'GET /config/drafts/11': draftView(11),
      'PATCH /config/drafts/11': draftView(12),
    });
    await cs.activate(async () => true);
    await cs.refreshSubmission();
    expect(cs.draft.peek()?.id).toBe(11);
    await cs.edit('dns.mode', 'forward');
    expect(t.calls.filter(c => c.method === 'POST' && c.path === '/config/drafts')).toHaveLength(1);
    expect(t.callsTo('PATCH', '/config/drafts/11')).toHaveLength(1);
    expect(cs.retry.peek()).toBeNull();
  });

  it('checks a stale first edit against the new applied revision and pauses on overlap', async () => {
    const current = draftView(16, { dns: { ...DESIRED.dns, local_domain: 'elsewhere' } });
    let creations = 0;
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'POST /config/drafts': () => ++creations === 1 ? conflictError() : { ...current, base: 4 },
    });
    await cs.load();
    t.responses['GET /config'] = { revision: 4, config: current.config, applied_at: NOW };
    await expect(cs.edit('dns.local_domain', 'mine')).rejects.toThrow('Review both');
    expect(t.callsTo('PATCH', '/config/drafts/16')).toHaveLength(0);
    await cs.resolveEdit(true);
    expect(t.callsTo('PATCH', '/config/drafts/16')[0]?.body).toEqual({ expected: 16, patch: { dns: { local_domain: 'mine' } } });
  });

  it('will not resume an approved proposal or patch it directly', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'GET /config/drafts/17': { ...draftView(17), status: 'approved' },
    });
    expect(await cs.resume(17)).toBeNull();
    await cs.edit('dns.mode', 'forward');
    expect(t.callsTo('PATCH', '/config/drafts/17')).toHaveLength(0);
    expect(t.callsTo('PATCH', '/config/drafts/10')).toHaveLength(1);
  });

  it('fills the read-only runtime root only for legacy proposals missing the installed path', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      'GET /config/drafts/17': draftView(17, { storage: { runtime_root: null } }),
      'PATCH /config/drafts/17': draftView(18),
    });
    expect((await cs.resume(17, '/srv/vopnsense'))?.id).toBe(18);
    expect(t.callsTo('PATCH', '/config/drafts/17')[0]?.body).toEqual({
      expected: 17, patch: { storage: { runtime_root: '/srv/vopnsense' } },
    });
  });

  it('compares input with the value seen at focus when a different save discovers an external change mid-typing', async () => {
    m = await mountView('configuration', 'network', {
      ...changedElsewhere(),
      'PATCH /config/drafts/13': draftView(14, { dns: { ...DESIRED.dns, local_domain: 'elsewhere', mode: 'forward' } }),
    });
    const cs = m.ctx.config;
    const input = m.el.querySelector<HTMLInputElement>('input[data-path="dns.local_domain"]')!;
    input.focus();
    input.value = 'still.typing';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await cs.edit('dns.mode', 'forward');
    expect(document.activeElement).toBe(input);
    input.dispatchEvent(new Event('change', { bubbles: true }));
    input.blur();
    await settle();
    expect(m.transport.callsTo('PATCH', '/config/drafts/14')).toHaveLength(0);
    expect(text(m.el)).toContain('still.typing');
    expect(text(m.el)).toContain('elsewhere');
    await click(m.el, 'Keep my edit');
    expect(m.transport.callsTo('PATCH', '/config/drafts/14')[0]?.body).toMatchObject({ patch: { dns: { local_domain: 'still.typing' } } });
  });

  it('checks queued edits against changes discovered while saving the first one', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx({
      ...changedElsewhere(),
      'PATCH /config/drafts/13': draftView(14, { dns: { ...DESIRED.dns, local_domain: 'elsewhere', mode: 'forward' } }),
    });
    await cs.load();
    const results = await Promise.allSettled([cs.edit('dns.mode', 'forward'), cs.edit('dns.local_domain', 'local')]);
    expect(results.map(r => r.status)).toEqual(['fulfilled', 'rejected']);
    expect(t.callsTo('PATCH', '/config/drafts/14')).toHaveLength(0);
    expect(cs.editConflict.peek()?.[0]?.path).toBe('dns.local_domain');
    await cs.resolveEdit(false);
    expect(cs.proposed()?.dns.local_domain).toBe('elsewhere');
  });

  it('reviews and restores a whole WAN mode when a concurrent edit removed the field being typed', async () => {
    const wan = { ...DESIRED.wan, mode4: { kind: 'dhcp4' as const, client_id: null } };
    m = await mountView('configuration', 'network', {
      ...changedElsewhere(),
      'GET /config/drafts/13': draftView(13, { wan }),
      'PATCH /config/drafts/13': draftView(14, { wan }),
    });
    const field = m.el.querySelector<HTMLInputElement>('input[data-path="wan.mode4.user"]')!;
    field.focus();
    field.value = 'new-user';
    field.dispatchEvent(new Event('input', { bubbles: true }));
    await m.ctx.config.edit('dns.mode', 'forward');
    field.blur();
    await settle();
    expect(m.transport.callsTo('PATCH', '/config/drafts/14')).toHaveLength(0);
    expect(text(m.el)).toContain('new-user');
    await click(m.el, 'Keep my edit');
    expect(m.transport.callsTo('PATCH', '/config/drafts/14')[0]?.body).toMatchObject({
      patch: { wan: { mode4: { kind: 'pppoe', user: 'new-user', secret: 'secret:pppoe', client_id: null } } },
    });
  });

  it('keeps unrelated pending input when choosing the newer value for a conflict', async () => {
    const { ctx: { config: cs }, transport: t } = makeCtx(changedElsewhere());
    await cs.load();
    await Promise.allSettled([cs.edit('dns.local_domain', 'local'), cs.edit('dns.dot', true)]);
    await cs.resolveEdit(false);
    expect(t.callsTo('PATCH', '/config/drafts/13')[0]?.body).toEqual({ expected: 13, patch: { dns: { dot: true } } });
  });

  it('creates a draft from the applied revision, patches, validates, plans and applies', async () => {
    const t = new FakeTransport();
    const cs = new ConfigSession(new ApiClient(t), new AppStore({ now: () => NOW }));
    await cs.load();
    expect(cs.applied.peek().value?.revision).toBe(3);
    expect(cs.revisions.peek().value?.revisions).toHaveLength(1);
    await cs.edit('dns.mode', 'forward');
    expect(t.callsTo('POST', '/config/drafts')[0]?.body).toEqual({ base: 3, config: null });
    expect(t.callsTo('PATCH', '/config/drafts/10')[0]?.body).toEqual({ expected: 10, patch: { dns: { mode: 'forward' } } });
    await cs.patch({}, { 'secret:pppoe': 'pw' });
    expect(t.callsTo('PATCH', '/config/drafts/10')[1]?.body).toEqual({ expected: 10, patch: {}, secrets: { 'secret:pppoe': 'pw' } });
    expect(await cs.validate()).toBe(false);
    expect(cs.issues.peek()).toHaveLength(2);
    const asked: boolean[] = [];
    const accepted = await cs.apply(async (_p, disruptive) => {
      asked.push(disruptive);
      return null;
    });
    expect(accepted).toEqual({ operation_id: 'op-x' });
    expect(asked).toEqual([false]);
    // Not disruptive and no approval required: no approve call.
    expect(t.callsTo('POST', '/config/drafts/10/approve')).toHaveLength(0);
    expect(cs.draft.peek()).toBeNull();
  });

  it('disruptive plans are approved with the typed phrase; cancel applies nothing', async () => {
    const t = new FakeTransport({ 'POST /config/drafts/:id/plan': plan(true) });
    const cs = new ConfigSession(new ApiClient(t), new AppStore({ now: () => NOW }));
    expect(isDisruptive(plan(true))).toBe(true);
    expect(await cs.apply(async () => false)).toBeNull();
    expect(t.callsTo('POST', '/config/drafts/10/apply')).toHaveLength(0);
    await cs.apply(async () => APPLY_PHRASE);
    expect(t.callsTo('POST', '/config/drafts/10/approve')[0]?.body).toEqual({ plan_hash: 'ph', confirmation: APPLY_PHRASE });
    expect(t.callsTo('POST', '/config/drafts/10/apply')[0]?.body).toEqual({ plan_hash: 'ph' });
  });

  it('captures a 409 conflict and rebases only on request', async () => {
    const t = new FakeTransport({ 'POST /config/drafts/:id/apply': conflictError() });
    const cs = new ConfigSession(new ApiClient(t), new AppStore({ now: () => NOW }));
    await cs.load();
    await cs.edit('dns.mode', 'forward');
    await expect(cs.apply(async () => null)).rejects.toThrow('revision conflict');
    expect(cs.conflict.peek()).toEqual(conflict);
    // Draft kept; nothing overwritten.
    expect(cs.draft.peek()?.id).toBe(10);
    t.responses['POST /config/drafts'] = draftView(12);
    t.responses['PATCH /config/drafts/:id'] = draftView(12);
    const d = await cs.rebase();
    expect(d.id).toBe(12);
    expect(t.callsTo('POST', '/config/drafts/10/discard')).toHaveLength(1);
    expect(t.calls.filter((c) => c.method === 'POST' && c.path === '/config/drafts').at(-1)?.body).toEqual({ base: 4, config: null });
    // Only our changed paths are re-applied.
    expect(t.callsTo('PATCH', '/config/drafts/12').at(-1)?.body).toEqual({ expected: 12, patch: { dns: { mode: 'forward' }, wan: { mtu: null } } });
    expect(cs.conflict.peek()).toBeNull();
    await expect(cs.rebase()).rejects.toThrow('no conflict');
  });

  it('captures validation issues from a failed plan and handles load failure', async () => {
    const t = new FakeTransport({
      'POST /config/drafts/:id/plan': new ApiError(422, { code: 'validation_failed', message: 'invalid', request_id: null, issues: [{ path: 'dns.mode', severity: 'error', message: 'bad', req: 'NET-008' }], conflict: null, operation_id: null }),
      'GET /config': new Error('down'),
    });
    const cs = new ConfigSession(new ApiClient(t), new AppStore({ now: () => NOW }));
    await cs.load();
    expect(cs.applied.peek().error).toBe('down');
    await expect(cs.makePlan()).rejects.toThrow('invalid');
    expect(cs.issues.peek()[0]?.path).toBe('dns.mode');
    await cs.discard();
    expect(t.callsTo('POST', '/config/drafts/10/discard')).toHaveLength(1);
    await cs.discard();
    const resumed = await cs.resume(7);
    expect(resumed?.id).toBe(7);
    await cs.importConfig({ format: 'toml', content: 'settings' });
    expect(cs.draft.peek()?.id).toBe(11);
  });
});

describe('configuration pages', () => {
  it('has a view for every route, setup first', () => {
    expect(Object.keys(configurationTab.views)).toEqual(routeDef('configuration').views.map((v) => v.id));
    expect(routeDef('configuration').views[0]?.id).toBe('setup');
    expect(sectionView('nope')(makeCtx().ctx).textContent).toContain('Unknown section');
  });

  it('network page: current vs proposed, field edit, issues by path, validate, plan, apply, discard, history', async () => {
    m = await mountView('configuration', 'network');
    let t = text(m.el);
    expect(t).toContain('Current');
    expect(t).toContain('Proposed');
    expect(t).toContain('Revision history');
    expect(t).toContain('dns');
    const mode = m.el.querySelector('select[data-path="dns.mode"]') as HTMLSelectElement;
    mode.value = 'forward';
    mode.dispatchEvent(new Event('change'));
    await settle();
    expect(m.transport.callsTo('PATCH', '/config/drafts/10')[0]?.body).toEqual({ expected: 10, patch: { dns: { mode: 'forward' } } });
    expect(text(m.el)).toContain('Draft saved.');
    await click(m.el, 'Validate');
    const upstreams = m.el.querySelector('textarea[data-path="dns.upstreams"]') as HTMLElement;
    expect(upstreams.getAttribute('aria-invalid')).toBe('true');
    expect(text(upstreams.parentElement as HTMLElement)).toContain('bad address');
    // Unmapped issue listed separately.
    expect(text(m.el)).toContain('zzz: other');
    expect(text(m.ctx.notify.el)).toContain('Validation found issues.');
    await click(m.el, 'Plan');
    t = text(m.el);
    expect(t).toContain('Plan and impact');
    expect(t).toContain('render unbound');
    await click(m.el, 'Apply');
    expect(openDialog()?.querySelector('input[name="confirmation"]')).toBeNull();
    await answerDialog();
    expect(m.transport.callsTo('POST', '/config/drafts/10/apply')).toHaveLength(1);
    expect(text(m.ctx.notify.el)).toContain('accepted as operation op-x');
    await click(m.el, 'Discard');
    await answerDialog();
    // No draft left after apply: discard sends nothing.
    expect(m.transport.callsTo('POST', '/config/drafts/10/discard')).toHaveLength(0);
  });

  it('validation success is reported', async () => {
    m = await mountView('configuration', 'storage', { 'POST /config/drafts/:id/validate': { valid: true, issues: [] } });
    await click(m.el, 'Validate');
    expect(text(m.ctx.notify.el)).toContain('Validation passed.');
    // runtime root is read-only.
    expect((m.el.querySelector('input[data-path="storage.runtime_root"]') as HTMLInputElement).disabled).toBe(true);
  });

  it('disruptive apply requires typing APPLY', async () => {
    m = await mountView('configuration', 'vm', { 'POST /config/drafts/:id/plan': plan(true) });
    await click(m.el, 'Apply');
    const form = openDialog() as HTMLFormElement;
    expect(text(form)).toContain('Apply disruptive change');
    expect((button(form, 'Apply')).disabled).toBe(true);
    await answerDialog({ confirmation: 'APPL' });
    expect(openDialog()).not.toBeNull();
    await answerDialog({ confirmation: APPLY_PHRASE });
    expect(m.transport.callsTo('POST', '/config/drafts/10/approve')[0]?.body).toEqual({ plan_hash: 'ph', confirmation: 'APPLY' });
  });

  it('a 409 conflict shows the three-way diff with rebase and discard choices', async () => {
    m = await mountView('configuration', 'network', { 'POST /config/drafts/:id/apply': conflictError() });
    await click(m.el, 'Apply');
    await answerDialog();
    const box = m.el.querySelector('.conflict') as HTMLElement;
    expect(box).not.toBeNull();
    expect(text(box)).toContain('revision 4 is now applied. Nothing was overwritten.');
    expect(text(box)).toContain('dns.local_domain');
    m.transport.responses['POST /config/drafts'] = draftView(12);
    await click(box, 'Rebase my draft on the current revision');
    expect(m.el.querySelector('.conflict')).toBeNull();
    expect(m.transport.calls.filter((c) => c.method === 'POST' && c.path === '/config/drafts').at(-1)?.body).toEqual({ base: 4, config: null });
  });

  it('conflict discard drops the draft', async () => {
    m = await mountView('configuration', 'network', { 'POST /config/drafts/:id/apply': conflictError() });
    await m.ctx.config.edit('dns.mode', 'forward');
    await click(m.el, 'Apply');
    await answerDialog();
    await click(m.el.querySelector('.conflict') as HTMLElement, 'Discard my draft');
    expect(m.transport.callsTo('POST', '/config/drafts/10/discard')).toHaveLength(1);
    expect(m.el.querySelector('.conflict')).toBeNull();
  });

  it('field edit errors are reported', async () => {
    m = await mountView('configuration', 'firewall', { 'POST /config/drafts': new Error('no draft') });
    const ta = m.el.querySelector('textarea[data-path="firewall.port_forwards"]') as HTMLTextAreaElement;
    ta.value = '[]';
    ta.dispatchEvent(new Event('change'));
    await settle();
    expect(text(m.ctx.notify.el)).toContain('no draft');
  });

  it('every section renders with fixtures and with a failing API', async () => {
    for (const id of Object.keys(SECTIONS)) {
      const x = await mountView('configuration', id);
      expect(x.el.querySelector('h1')?.textContent).toBe(SECTIONS[id]?.title);
      x.dispose();
    }
    const fail = new Error('down');
    for (const id of Object.keys(SECTIONS)) {
      const x = await mountView('configuration', id, {
        'GET /config': fail,
        'GET /config/revisions': fail,
        'GET /network/interfaces': fail,
        'GET /host/inventory': fail,
        'GET /network/mgmt-proposal': fail,
        'GET /proxy/exclusions': fail,
        'GET /ca/download-page': fail,
        'GET /ca': fail,
        'GET /cache/capacity': fail,
        'GET /av/limits': fail,
        'GET /updates': fail,
        'GET /advisories': fail,
        'GET /backups': fail,
        'GET /vm': fail,
        'GET /vm/foreign': fail,
        'GET /vm/console-tail': fail,
        'GET /failure': fail,
        'GET /failure/events': fail,
        'GET /network/host-captures': fail,
        'GET /versions': fail,
        'GET /images': fail,
        'GET /host/prerequisites': fail,
        'GET /approvals': fail,
      });
      // Diagnostics loads nothing; every other page shows "—" for what failed.
      if (id !== 'diagnostics') expect(x.el.querySelector('span.unknown'), id).not.toBeNull();
      x.dispose();
    }
  });

  it('network page: role lists and section forms above the DNS fields; rediscover, PPPoE secret, management suggestion', async () => {
    m = await mountView('configuration', 'network');
    expect(text(m.el)).toContain('enp3s0');
    // No JSON text boxes for the network sections.
    expect(m.el.querySelector('textarea[data-path^="wan"], textarea[data-path^="lan"], textarea[data-path^="vlans"], textarea[data-path^="mgmt"]')).toBeNull();
    const order = ['Choose the WAN and LAN ports', 'WAN', 'LAN and VLANs', 'Management network', 'Discovery'].map((t) => Array.from(m?.el.querySelectorAll('section.panel > h2') ?? []).findIndex((e) => e.textContent === t));
    expect(order.every((x, i) => x >= 0 && (i === 0 || x > (order[i - 1] as number)))).toBe(true);
    expect(text(m.el)).toContain('Skipped (in use on this host): 10.0.0.0/30');
    await click(m.el, 'Rediscover host');
    expect(m.transport.callsTo('POST', '/host/rediscover')).toHaveLength(1);
    await click(m.el, 'Set PPPoE password');
    await answerDialog({ pw: 'hunter2' });
    expect(m.transport.callsTo('PATCH', '/config/drafts/10')[0]?.body).toEqual({ expected: 10, patch: {}, secrets: { 'secret:pppoe': 'hunter2' } });
    await click(m.el, 'Set PPPoE password');
    await answerDialog({}, false);
    await click(m.el, 'Use suggestion');
    expect(m.transport.callsTo('PATCH', '/config/drafts/10').at(-1)?.body).toMatchObject({ patch: { mgmt: DESIRED.mgmt } });
  });

  it('host NICs show their master and the network manager that configures them', async () => {
    const inv = defaultResponses()['GET /host/inventory'] as HostInventory;
    const nic = inv.nics[0];
    if (!nic) throw new Error('fixture NIC');
    m = await mountView('configuration', 'network', {
      'GET /host/inventory': {
        ...inv,
        nics: [
          nic,
          { ...nic, identity: { ...nic.identity, name: 'enp4s0' }, master: 'br0', nm_state: 'connected', nm_connection: 'netplan-enp4s0', networkd_file: '/run/systemd/network/10-netplan-enp4s0.network' },
        ],
      } satisfies HostInventory,
    });
    const table = Array.from(m.el.querySelectorAll('table')).find((t) => text(t).includes('enp4s0')) as HTMLTableElement;
    const headers = Array.from(table.querySelectorAll('th')).map((th) => th.textContent);
    expect(headers).toContain('Master');
    expect(headers).toContain('Managed by');
    const rows = Array.from(table.querySelectorAll('tbody tr')).map((tr) => Array.from(tr.querySelectorAll('td')).map((td) => td.textContent));
    const col = (name: string): number => headers.indexOf(name);
    expect(rows[0]?.[col('Master')]).toBe('(none)');
    expect(rows[0]?.[col('Managed by')]).toBe('(none)');
    expect(rows[1]?.[col('Master')]).toBe('br0');
    expect(rows[1]?.[col('Managed by')]).toBe('NetworkManager: connected (netplan-enp4s0); networkd: 10-netplan-enp4s0.network');
    expect(managedBy({ nm_state: 'unmanaged', nm_connection: null, networkd_file: null })).toBe('NetworkManager: unmanaged');
    expect(managedBy({ nm_state: null, nm_connection: null, networkd_file: '00-lan.network' })).toBe('networkd: 00-lan.network');
  });

  it('WAN and LAN ports are chosen from lists of the discovered NICs (NET-002)', async () => {
    const inv = defaultResponses()['GET /host/inventory'] as HostInventory;
    const base = inv.nics[0];
    if (!base) throw new Error('fixture NIC');
    const lanId = { pci_path: '0000:03:00.0', perm_mac: '38:05:25:36:a6:85', name: 'enp3s0', kind: 'ethernet' } as const;
    const wanId = { pci_path: '0000:04:00.0', perm_mac: '38:05:25:36:a6:86', name: 'enp4s0', kind: 'ethernet' } as const;
    const nics: HostInventory['nics'] = [
      { ...base, identity: lanId, driver: 'r8169', carrier: true, speed_mbps: 1000, addresses: ['169.254.24.226/16', 'fe80::1/64'] },
      { ...base, identity: wanId, driver: 'igc', carrier: true, speed_mbps: 2500, addresses: ['192.168.7.204/24', 'fe80::2/64'], default_route: true },
      { ...base, identity: { pci_path: '0000:06:00.0', perm_mac: '90:7a:be:e7:b6:03', name: 'wlp6s0', kind: 'wireless' }, driver: 'mt7925e', carrier: false },
    ];
    const inventory = { ...inv, nics, qualification_profile: { 'nic.pci:0000:04:00.0+38:05:25:36:a6:86.model': 'Intel I226-V' } } satisfies HostInventory;
    m = await mountView('configuration', 'setup', {
      'GET /setup/status': { step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft: 10, activation: null, setup_mode: false, os_supported: true },
      'GET /host/inventory': inventory,
      'PATCH /config/drafts/:id': (c: { body?: unknown }) => {
        const patch = (c.body as { patch: { interfaces?: { wan?: unknown } } }).patch;
        return draftView(10, { interfaces: { wan: (patch.interfaces?.wan ?? null) as typeof wanId | null, lan: null } });
      },
    });
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'Interfaces & roles');
    // No JSON to type: one list per role, with what each port is.
    expect(m.el.querySelector('textarea[data-path^="interfaces"]')).toBeNull();
    const wan = m.el.querySelector('#nic-role-wan') as HTMLSelectElement;
    const opts = (s: HTMLSelectElement): string[] => Array.from(s.options).map((o) => o.text);
    expect(opts(wan)).toEqual([
      '(choose a port)',
      'enp3s0 · r8169 · 38:05:25:36:a6:85 · link up at 1 Gbit/s',
      "enp4s0 · Intel I226-V · 38:05:25:36:a6:86 · link up at 2.5 Gbit/s · 192.168.7.204/24 · carries the host's default route",
      'wlp6s0 · mt7925e · 90:7a:be:e7:b6:03 · no link (Wi-Fi cannot be used (NET-002))',
    ]);
    expect(Array.from(wan.options).map((o) => o.disabled)).toEqual([false, false, false, true]);
    expect(text(m.el)).toContain('Ports found on this host');
    // Choosing stores the stable identity, and the other role cannot take the same port.
    wan.value = '1';
    wan.dispatchEvent(new Event('change'));
    await settle();
    expect(m.transport.callsTo('PATCH', '/config/drafts/10').at(-1)?.body).toMatchObject({ patch: { interfaces: { wan: wanId } } });
    const lan2 = m.el.querySelector('#nic-role-lan') as HTMLSelectElement;
    expect(lan2.options[2]?.text).toContain('(already the WAN port)');
    expect(lan2.options[2]?.disabled).toBe(true);
    expect((m.el.querySelector('#nic-role-wan') as HTMLSelectElement).value).toBe('1');
    // Back to no choice clears the role.
    const wan2 = m.el.querySelector('#nic-role-wan') as HTMLSelectElement;
    wan2.value = '';
    wan2.dispatchEvent(new Event('change'));
    await settle();
    expect(m.transport.callsTo('PATCH', '/config/drafts/10').at(-1)?.body).toMatchObject({ patch: { interfaces: { wan: null } } });
  });

  it('role lists explain unusable ports and show the validation of the roles', async () => {
    const base = (defaultResponses()['GET /host/inventory'] as HostInventory).nics[0];
    if (!base) throw new Error('fixture NIC');
    const virt = { ...base, identity: { ...base.identity, name: 'veth0', kind: 'virtual' as const } };
    expect(unusableReason(virt)).toBe('not a physical Ethernet port (NET-002)');
    expect(nicLabel(base, null)).toBe('enp3s0 · igc · 00:11:22:33:44:55 · link unknown');
    expect(nicLabel({ ...base, carrier: true }, 'X')).toBe('enp3s0 · X · 00:11:22:33:44:55 · link up');
    m = await mountView('configuration', 'setup', {
      'GET /setup/status': { step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft: 10, activation: null, setup_mode: false, os_supported: true },
      'POST /config/drafts/:id/validate': {
        valid: false,
        issues: [
          { path: 'interfaces.wan', severity: 'error', message: 'WAN and LAN must be distinct', req: 'NET-002' },
          { path: 'interfaces.lan.name', severity: 'warning', message: 'renamed', req: 'NET-002' },
          { path: 'interfaces', severity: 'warning', message: 'NIC facts incomplete', req: 'NET-002' },
        ],
      },
    });
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'Review plan & activate');
    await click(m.el, 'Validate');
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'Interfaces & roles');
    expect(m.el.querySelector('#nic-role-wan')?.getAttribute('aria-invalid')).toBe('true');
    expect(text(m.el.querySelector('#nic-role-wan-err') as HTMLElement)).toBe('WAN and LAN must be distinct (NET-002)');
    expect(text(m.el.querySelector('#nic-role-lan-err') as HTMLElement)).toBe('renamed (NET-002)');
    expect(text(m.el.querySelector('.nic-roles .issues') as HTMLElement)).toBe('NIC facts incomplete (NET-002)');
    await click(m.el, 'Rediscover host');
    expect(m.transport.callsTo('POST', '/host/rediscover')).toHaveLength(1);
  });

  it('a configured port that discovery no longer finds stays selected as missing, never replaced', async () => {
    const gone = { pci_path: '0000:09:00.0', perm_mac: '00:00:00:00:00:09', name: 'enp9s0', kind: 'ethernet' } as const;
    m = await mountView('configuration', 'network', {
      'GET /config': { revision: 3, config: { ...DESIRED, interfaces: { wan: gone, lan: null } }, applied_at: NOW - 1000 },
    });
    const wan = m.el.querySelector('#nic-role-wan') as HTMLSelectElement;
    expect(wan.selectedOptions[0]?.text).toBe('enp9s0 · 00:00:00:00:00:09 · configured, but not found on this host');
    expect(wan.selectedOptions[0]?.disabled).toBe(true);
    // The network page no longer offers JSON fields for the roles.
    expect(m.el.querySelector('[data-path="interfaces.wan"]')?.tagName).toBe('SELECT');
    // Selecting the missing entry again changes nothing.
    wan.value = 'missing';
    wan.dispatchEvent(new Event('change'));
    await settle();
    expect(m.transport.callsTo('PATCH', '/config/drafts/10').filter((c) => JSON.stringify(c.body).includes('interfaces'))).toHaveLength(0);
  });

  it('the discovery panel shows the inventory advisories, which the prerequisites view does not carry', async () => {
    const inv = defaultResponses()['GET /host/inventory'] as HostInventory;
    m = await mountView('configuration', 'network', {
      'GET /host/inventory': {
        ...inv,
        advisories: [
          { id: 'nic.vlan_filter_fixed', level: 'warning', req: 'NET-004', subject: 'enp5s0f0np0', message: 'rx-vlan-filter is on [fixed]', remedy: 'probe each VLAN', ack_required: false },
          { id: 'storage.runtime_root_shared', level: 'note', req: 'CACHE-005', subject: '/srv/vopnsense', message: 'shares its filesystem with /home', remedy: null, ack_required: false },
        ],
      } satisfies HostInventory,
    });
    const list = m.el.querySelector('ul.advisories');
    expect(list).not.toBeNull();
    const items = Array.from(list?.querySelectorAll('li') ?? []);
    expect(items.map((li) => li.className)).toEqual(['warning', 'note']);
    expect(items[0]?.dataset['advisory']).toBe('nic.vlan_filter_fixed');
    expect(text(items[0] as HTMLElement)).toContain('enp5s0f0np0: rx-vlan-filter is on [fixed]; probe each VLAN');
    m.dispose();
    // none: no list
    m = await mountView('configuration', 'network');
    expect(m.el.querySelector('ul.advisories')).toBeNull();
  });

  it('the PPPoE password is offered only in PPPoE mode', async () => {
    m = await mountView('configuration', 'network', { 'GET /config': { revision: 3, config: { ...DESIRED, wan: { ...DESIRED.wan, mode4: { kind: 'dhcp4', client_id: null } } }, applied_at: NOW - 1000 } });
    expect(Array.from(m.el.querySelectorAll('button')).some((b) => b.textContent === 'Set PPPoE password')).toBe(false);
    expect(text(m.el)).toContain('DHCP client ID');
  });

  it('inspection and clients extras', async () => {
    m = await mountView('configuration', 'inspection');
    expect(text(m.el)).toContain('bank.example');
    expect(text(m.el)).toContain('Filtering › Rules');
    m.dispose();
    m = await mountView('configuration', 'clients');
    expect(text(m.el)).toContain('http://192.168.1.1:8080/');
  });

  it('approving exclusions stages the approved catalogue in the draft, which Apply submits', async () => {
    const live = liveDraft(DESIRED);
    m = await mountView('configuration', 'inspection', live.responders);
    const box = (): HTMLElement => (m as Mounted).el.querySelector('section[aria-label="Exclusions approval"]') as HTMLElement;
    expect(text(box())).toContain('not approved');
    await click(m.el, 'Approve exclusions');
    expect(m.transport.callsTo('PUT', '/proxy/exclusions')).toHaveLength(0);
    expect(live.cfg().exclusions).toMatchObject({ version: '1', approved_at: NOW, approved_by: 'op' });
    expect(live.cfg().exclusions.entries.map((e) => e.category)).toEqual(['banking_finance', 'custom']);
    expect(text(box())).toContain('Approved in the draft only. Use Plan and Apply');
    expect(text(m.ctx.notify.el)).toContain('Exclusions approved in the draft');
    // One draft holds the approval and the other edits, and is applied.
    await m.ctx.config.edit('ids.mode', 'ips');
    expect(live.cfg()).toMatchObject({ ids: { mode: 'ips' }, exclusions: { approved_by: 'op' } });
    await click(m.el, 'Apply');
    await answerDialog();
    const sent = m.transport.calls.filter((c) => c.method === 'POST' && c.path.endsWith('/apply'));
    expect(sent.map((c) => c.path)).toEqual(['/config/drafts/12/apply']);
  });

  it('approves the entries edited in the draft, and refuses domains the controller would refuse', async () => {
    const entry = (name: string) => ({ category: 'custom' as const, target: { kind: 'domain' as const, name }, reason: 'r' });
    const live = liveDraft({ ...DESIRED, exclusions: { version: '', entries: [entry('localhost')], approved_at: null, approved_by: null } });
    m = await mountView('configuration', 'inspection', live.responders);
    await click(m.el, 'Approve exclusions');
    expect(text(m.ctx.notify.el)).toContain('Correct these domains before approving: localhost');
    expect(live.cfg().exclusions.approved_at).toBeNull();
    await m.ctx.config.edit('exclusions.entries', [entry('*.bank.example')]);
    m.ctx.store.session.set({ ...(m.transport.responses['GET /session'] as SessionInfo), user: 'alex' });
    await click(m.el, 'Approve exclusions');
    expect(live.cfg().exclusions).toEqual({ version: '1', entries: [entry('*.bank.example')], approved_at: NOW, approved_by: 'alex' });
  });

  it('the download page is switched in the draft for chosen networks', async () => {
    const lan = newNet('LAN', '192.168.1.0/24', { kind: 'none' }, 0);
    const vlan = { id: 10, net: newNet('IoT', '10.0.10.0/24', { kind: 'none' }, 0) };
    const live = liveDraft({ ...DESIRED, lan: { untagged: lan, preserve_existing: false }, vlans: [vlan] });
    m = await mountView('configuration', 'clients', live.responders);
    expect(text(m.el)).toContain('(none: disabled)');
    await click(m.el, 'Enable download page');
    await answerDialog({});
    expect(text(openDialog() as HTMLElement)).toContain('Select at least one network.');
    await answerDialog({ net1: true });
    expect(openDialog()).toBeNull();
    expect(live.cfg().enroll_page.enabled_networks).toEqual(['IoT']);
    expect(text(m.el)).toContain('Changed in the draft only. Use Plan and Apply');
    await click(m.el, 'Disable download page');
    expect(live.cfg().enroll_page.enabled_networks).toEqual([]);
    await click(m.el, 'Enable download page');
    await answerDialog({}, false);
    expect(live.cfg().enroll_page.enabled_networks).toEqual([]);
    expect(m.transport.callsTo('PUT', '/ca/download-page')).toHaveLength(0);
  });

  it('the download page needs a network, and explains an automatic disable', async () => {
    m = await mountView('configuration', 'clients', liveDraft(DESIRED).responders);
    await click(m.el, 'Enable download page');
    expect(openDialog()).toBeNull();
    expect(text(m.ctx.notify.el)).toContain('Add a network before enabling the download page');
    m.dispose();
    const on = { ...DESIRED, enroll_page: { ...DESIRED.enroll_page, enabled_networks: ['LAN'] } };
    m = await mountView('configuration', 'clients', {
      ...liveDraft(on).responders,
      'GET /ca/download-page': { enabled: false, networks: ['LAN'], port: 8080, urls: [], disable_at: null, downloads: 0 },
    });
    expect(text(m.el)).toContain('for example after the automatic disable');
  });

  it('CA: package export, rotation and compromise with typed confirmation', async () => {
    m = await mountView('configuration', 'ca');
    expect(text(m.el)).toContain('CN=vOPNsense CA 1');
    expect(text(m.el)).toContain('Serial');
    expect(text(m.el)).toContain('5f3a9c01');
    expect(text(m.el)).toContain('Rotation in progress (operation op-rot)');
    expect(text(m.el)).toContain('-ExpectedSha256');
    await click(m.el, 'Export enrollment package');
    expect(m.transport.downloads).toEqual(['/ca/package']);
    expect(m.saved[0]?.name).toBe('vopnsense-enrollment.zip');
    await click(m.el, 'Start rotation');
    await answerDialog();
    await click(m.el, 'Commit rotation');
    await answerDialog();
    await click(m.el, 'Abort rotation');
    expect(m.transport.callsTo('POST', '/ca/rotate')).toHaveLength(1);
    expect(m.transport.callsTo('POST', '/ca/rotation/commit')).toHaveLength(1);
    expect(m.transport.callsTo('POST', '/ca/rotation/abort')).toHaveLength(1);
    await click(m.el, 'Mark compromised');
    await answerDialog({ generation: '1', confirmation: PHRASES.compromised });
    expect(m.transport.callsTo('POST', '/ca/compromised')[0]?.body).toEqual({ generation: 1, confirmation: 'COMPROMISED' });
    await click(m.el, 'Mark compromised');
    await answerDialog({}, false);
    expect(m.transport.callsTo('POST', '/ca/compromised')).toHaveLength(1);
  });

  it('saves the caching requirement separately from disk cache enablement', async () => {
    const live = liveDraft(DESIRED);
    m = await mountView('configuration', 'proxy-cache', live.responders);
    const box = (field: string) => m!.el.querySelector<HTMLInputElement>(`input[data-path="cache.${field}"]`)!;
    expect(text(m.el)).toContain('Require caching');
    expect(text(m.el)).toContain('Proxy inspection continues');
    expect(box('mandatory').checked).toBe(true);
    for (const required of [false, true]) {
      box('mandatory').checked = required;
      box('mandatory').dispatchEvent(new Event('change'));
      await settle();
      expect(live.cfg().cache).toEqual({ ...DESIRED.cache, mandatory: required });
      expect(box('mandatory').checked).toBe(required);
      expect(box('enabled').checked).toBe(true);
    }
  });

  it('offers the safe whole GiB maximum as a disk-only draft edit and rejects stale offers', async () => {
    const live = liveDraft(DESIRED);
    const capacity = { ...(defaultResponses()['GET /cache/capacity'] as CapacityReport), cache_disk: 128.75 * 2 ** 30 };
    m = await mountView('configuration', 'proxy-cache', { ...live.responders, 'GET /cache/capacity': capacity });
    const label = 'Use safe maximum (128 GiB)';
    const stale = button(m.el, label);
    m.transport.responses['GET /cache/capacity'] = new Error('offline');
    m.store.invalidate('cache');
    await settle();
    expect(text(m.el)).not.toContain(label);
    stale.click();
    await settle();
    expect(m.transport.callsTo('POST', '/config/drafts')).toHaveLength(0);
    m.transport.responses['GET /cache/capacity'] = capacity;
    m.store.invalidate('cache');
    await settle();
    const replaced = button(m.el, label);
    await m.ctx.config.edit('cache.mandatory', false);
    replaced.click();
    await settle();
    expect(live.cfg().resources).toEqual(DESIRED.resources);
    await click(m.el, label);
    expect(live.cfg().resources).toEqual({ ...DESIRED.resources, cache_disk: 128 * 2 ** 30 });
    expect(live.cfg().cache).toEqual({ ...DESIRED.cache, mandatory: false });
    expect(text(m.el)).not.toContain('Use safe maximum');
    expect(text(m.el)).toContain('After restart, set Cache ceiling');
    expect(m.transport.calls.filter(c => c.path.endsWith('/apply') || c.path.includes('/vm/'))).toHaveLength(0);
  });

  it('does not offer an applied capacity estimate for changed draft storage limits', async () => {
    const live = liveDraft({ ...DESIRED, resources: { ...DESIRED.resources, cache_disk: 0 } });
    m = await mountView('configuration', 'proxy-cache', live.responders);
    expect(text(m.el)).toContain('Use safe maximum (100 GiB)');
    const ceiling = m.el.querySelector<HTMLInputElement>('input[data-path="cache.ceiling"]')!;
    ceiling.value = '80';
    ceiling.dispatchEvent(new Event('change'));
    await settle();
    expect(live.cfg().cache.ceiling).toBe(80 * 2 ** 30);
    expect(text(m.el)).not.toContain('Use safe maximum');
    expect(text(m.el)).toContain('changed storage limits');
  });

  it('proxy & cache purge and antivirus verification', async () => {
    m = await mountView('configuration', 'proxy-cache');
    expect(text(m.el)).toContain('Below twice max object');
    await click(m.el, 'Purge cache');
    await answerDialog({ confirmation: PHRASES.purge });
    expect(m.transport.callsTo('POST', '/cache/purge')[0]?.body).toEqual({ confirmation: 'PURGE' });
    m.dispose();
    m = await mountView('configuration', 'antivirus');
    expect(m.el.querySelectorAll('span.unknown[title="not verified"]').length).toBe(7);
    expect(text(m.el)).toContain('max_scan_size differs');
    // Provenance per limit and supported formats (AV-002).
    const t = text(m.el);
    expect(t).toContain('probed 2026-12-14');
    expect(t).toContain('configured (not probed)');
    expect(t).toContain('zip, pdf');
    await click(m.el, 'Verify limits');
    expect(m.transport.callsTo('POST', '/av/limits/verify')).toHaveLength(1);
  });

  it('antivirus effective limits are shown once verified', async () => {
    const lim = { stream_max_length: 1, max_scan_size: 1, max_file_size: 1, max_recursion: 1, max_files: 1, max_embedded_pe: 1, max_scan_time_ms: 1 };
    m = await mountView('configuration', 'antivirus', { 'GET /av/limits': { configured: lim, effective: lim, verified_at: NOW, mismatches: [], budget: null, provenance: null, supported_formats: [] } });
    expect(m.el.querySelectorAll('span.unknown[title="not verified"]').length).toBe(0);
    expect(m.el.querySelectorAll('span.unknown[title="no provenance reported"]').length).toBe(7);
    expect(m.el.querySelectorAll('span.unknown[title="not reported by the scanner"]').length).toBe(1);
  });

  it('updates: select, confirm disruptive with UPDATE, advisories', async () => {
    m = await mountView('configuration', 'updates');
    expect(text(m.el)).toContain('FreeBSD-SA-26:01');
    await click(m.el, 'Apply selected');
    expect(text(m.ctx.notify.el)).toContain('select at least one update');
    const box = m.el.querySelector('input[aria-label="Select squid"]') as HTMLInputElement;
    box.checked = true;
    box.dispatchEvent(new Event('change'));
    await click(m.el, 'Apply selected');
    await answerDialog({ confirmation: PHRASES.update });
    expect(m.transport.callsTo('POST', '/updates/apply')[0]?.body).toEqual({ items: ['u1'], confirmation: 'UPDATE' });
    await click(m.el, 'Apply selected');
    await answerDialog({}, false);
    box.checked = false;
    box.dispatchEvent(new Event('change'));
    await click(m.el, 'Check now');
    expect(m.transport.callsTo('POST', '/updates/check')).toHaveLength(1);
  });

  it('backups: create, restore with RESTORE, export, protected export and import', async () => {
    m = await mountView('configuration', 'backups');
    await click(m.el, 'Create backup');
    await answerDialog({ passphrase: '', note: 'before update' });
    expect(m.transport.callsTo('POST', '/backups')[0]?.body).toEqual({ passphrase: null, note: 'before update' });
    await click(m.el, 'Create backup');
    await answerDialog({ passphrase: 'too short' });
    expect(openDialog()).not.toBeNull();
    await answerDialog({}, false);
    expect(m.transport.callsTo('POST', '/backups')).toHaveLength(1);
    await click(m.el, 'Restore');
    await answerDialog({ passphrase: 'pw', confirmation: PHRASES.restore });
    expect(m.transport.callsTo('POST', '/backups/b1/restore')[0]?.body).toEqual({ passphrase: 'pw', confirmation: 'RESTORE' });
    await click(m.el, 'Restore');
    await answerDialog({}, false);
    await click(m.el, 'Export TOML (secret-free)');
    expect(m.transport.downloads).toEqual(['/config/export?format=toml']);
    expect(m.saved[0]?.name).toBe('vopnsense-config.toml');
    await click(m.el, 'Protected export (with secrets)');
    // Shorter than MIN_PASSPHRASE_LEN: the dialog refuses to submit.
    await answerDialog({ passphrase: 'short' });
    expect(openDialog()).not.toBeNull();
    expect(m.transport.calls.filter((c) => c.method === 'POST' && c.path === '/config/export')).toHaveLength(0);
    await answerDialog({ passphrase: 'long passphrase' });
    expect(m.transport.calls.find((c) => c.method === 'POST' && c.path === '/config/export')?.body).toEqual({ format: 'toml', passphrase: 'long passphrase' });
    await click(m.el, 'Protected export (with secrets)');
    await answerDialog({}, false);
    await click(m.el, 'Import');
    await answerDialog({ format: 'json', content: '{}' });
    expect(m.transport.callsTo('POST', '/config/import')[0]?.body).toEqual({ content: '{}', format: 'json' });
    expect(m.ctx.config.draft.peek()?.id).toBe(11);
    expect(m.navigations).toEqual([{ tab: 'configuration', view: 'network' }]);
    await click(m.el, 'Import');
    await answerDialog({}, false);
  });

  it('updates: virtualization items are flagged; firmware apply may rely on the snapshot alone', async () => {
    const t = Date.now();
    m = await mountView('configuration', 'updates', {
      'GET /updates': {
        checked_at: t,
        items: [
          { id: 'opnsense:firmware', entry: { component: 'opnsense', installed: '26.7', available: '26.7.1', compatible: true, qualified: true, checked_at: t, source: 'opnsense-firmware', status: { kind: 'ok' } }, disruptive: false, expected_interruption_secs: null, requires_approval: true },
          { id: 'ubuntu:qemu-system-x86', entry: { component: 'qemu-system-x86', installed: '10.0', available: '10.1', compatible: true, qualified: true, checked_at: t, source: 'apt', status: { kind: 'ok' } }, disruptive: false, expected_interruption_secs: null, requires_approval: false },
        ],
        virtualization: ['ubuntu:qemu-system-x86'],
      },
    });
    expect(m.el.querySelectorAll('.badge-virtualization').length).toBe(1);
    expect(text(m.el)).toContain('after VM restart');
    const select = (name: string): void => {
      const box = m?.el.querySelector(`input[aria-label="Select ${name}"]`) as HTMLInputElement;
      box.checked = true;
      box.dispatchEvent(new Event('change'));
    };
    select('opnsense');
    await click(m.el, 'Apply selected');
    expect(openDialog()?.querySelector('[name="confirmation"]')).toBeNull();
    await answerDialog({ snapshot_only: true });
    const first = m.transport.callsTo('POST', '/updates/apply')[0];
    expect(first?.path).toBe('/updates/apply?snapshot_only=true');
    expect(first?.body).toEqual({ items: ['opnsense:firmware'], confirmation: null });
    select('qemu-system-x86');
    await click(m.el, 'Apply selected');
    expect(openDialog()?.textContent).toContain('take effect only after the next VM restart');
    await answerDialog({ snapshot_only: false });
    expect(m.transport.callsTo('POST', '/updates/apply')[1]?.path).toBe('/updates/apply');
  });

  it('updates: a non-firmware selection offers no snapshot option and no virtualization flag', async () => {
    m = await mountView('configuration', 'updates');
    expect(m.el.querySelector('.badge-virtualization')).toBeNull();
    const box = m.el.querySelector('input[aria-label="Select squid"]') as HTMLInputElement;
    box.checked = true;
    box.dispatchEvent(new Event('change'));
    await click(m.el, 'Apply selected');
    expect(openDialog()?.querySelector('[name="snapshot_only"]')).toBeNull();
    await answerDialog({}, false);
  });

  it('backups: restore keeping the CA, and restore with a CA identity change', async () => {
    m = await mountView('configuration', 'backups');
    const rows = [...m.el.querySelectorAll('table[aria-label="Backups"] tbody tr')];
    expect(rows).toHaveLength(3);
    // Only the backup whose CA (with key) differs from the active one offers the CA change.
    expect(rows.map((r) => r.textContent?.includes('Restore with its CA'))).toEqual([true, false, false]);
    expect(rows[0]?.textContent).toContain('before upgrade');
    expect(rows[0]?.textContent).toContain('with key');
    expect(rows[0]?.querySelector('.badge-ca-change')?.textContent).toBe('differs from active');
    expect(rows[0]?.querySelector('code')?.getAttribute('title')).toBe('ab'.repeat(32));
    expect(rows[1]?.textContent).toContain('certificate only');
    expect(rows[1]?.querySelector('.badge-ca-change')).toBeNull();
    expect(rows[2]?.textContent).toContain('none');
    await click(rows[0] as HTMLElement, 'Restore');
    expect(openDialog()?.textContent).toContain('This restore keeps the active CA');
    await answerDialog({ confirmation: PHRASES.restore });
    const keep = m.transport.callsTo('POST', '/backups/b1/restore')[0];
    expect(keep?.path).toBe('/backups/b1/restore?keep_ca=true');
    expect(keep?.body).toEqual({ passphrase: null, confirmation: 'RESTORE' });
    await click(rows[1] as HTMLElement, 'Restore');
    expect(openDialog()?.textContent).not.toContain('keeps the active CA');
    await answerDialog({ confirmation: PHRASES.restore });
    expect(m.transport.callsTo('POST', '/backups/b2/restore')[0]?.path).toBe('/backups/b2/restore');
    await click(m.el, 'Restore with its CA');
    expect(openDialog()?.textContent).toContain('must trust the restored CA again');
    // The plain RESTORE phrase does not unlock the CA identity change.
    await answerDialog({ passphrase: 'pw', confirmation: PHRASES.restore });
    expect(openDialog()).not.toBeNull();
    await answerDialog({ confirmation: 'RESTORE AND CHANGE CA IDENTITY' });
    const change = m.transport.callsTo('POST', '/backups/b1/restore')[1];
    expect(change?.path).toBe('/backups/b1/restore');
    expect(change?.body).toEqual({ passphrase: 'pw', confirmation: 'RESTORE AND CHANGE CA IDENTITY' });
    await click(m.el, 'Restore with its CA');
    await answerDialog({}, false);
    expect(m.transport.callsTo('POST', '/backups/b1/restore')).toHaveLength(2);
  });

  it('backups: a CA restore the controller would refuse is not offered', async () => {
    const reason = 'restoring a CA identity is not supported on this installation yet';
    m = await mountView('configuration', 'backups', {
      'GET /backups': {
        backups: [{ id: 'b1', created_at: NOW - 1000, size: 1000, revision: null, encrypted: true, reason: 'manual', note: null, path: '/b1.vopbak', ca_fingerprint: 'ab'.repeat(32), includes_ca_key: true, ca_change: true, ca_restore_blocked: reason }],
      },
    });
    expect(text(m.el)).not.toContain('Restore with its CA');
    const blocked = m.el.querySelector('.ca-restore-blocked');
    expect(blocked?.textContent).toBe('CA restore unavailable');
    expect(blocked?.getAttribute('title')).toBe(reason);
    await click(m.el, 'Restore');
    expect(openDialog()?.textContent).toContain(`adopting the CA of the backup is unavailable: ${reason}`);
    await answerDialog({}, false);
  });

  it('backups: the protected export is downloaded once by its operation id', async () => {
    m = await mountView('configuration', 'backups', { 'POST /config/export': { operation_id: 'op-exp' } });
    await click(m.el, 'Protected export (with secrets)');
    await answerDialog({ passphrase: 'long passphrase' });
    await click(m.el, 'Download protected export');
    expect((openDialog()?.querySelector('[name="operation"]') as HTMLInputElement).value).toBe('op-exp');
    await answerDialog();
    expect(m.transport.downloads).toEqual(['/config/exports/op-exp']);
    expect(m.saved[0]?.name).toBe('vopnsense-config-op-exp.vopx');
    // The id is forgotten after the one-time download; another id can be typed.
    await click(m.el, 'Download protected export');
    expect((openDialog()?.querySelector('[name="operation"]') as HTMLInputElement).value).toBe('');
    await answerDialog({ operation: ' op 2 ' });
    expect(m.transport.downloads[1]).toBe('/config/exports/op%202');
    await click(m.el, 'Download protected export');
    await answerDialog({}, false);
    expect(m.transport.downloads).toHaveLength(2);
    // A cancelled protected export remembers nothing.
    await click(m.el, 'Protected export (with secrets)');
    await answerDialog({}, false);
    await click(m.el, 'Download protected export');
    expect((openDialog()?.querySelector('[name="operation"]') as HTMLInputElement).value).toBe('');
    await answerDialog({}, false);
  });

  it('VM lifecycle: start directly, stop confirms, force stop needs FORCE STOP', async () => {
    m = await mountView('configuration', 'vm');
    expect(text(m.el)).toContain('login:');
    expect(text(m.el)).toContain('Truncated.');
    expect(m.el.querySelector('.badge-conflict')).not.toBeNull();
    await click(m.el, 'Start');
    expect(m.transport.callsTo('POST', '/vm/start')[0]?.body).toEqual({ confirmation: null });
    await click(m.el, 'Stop');
    await answerDialog();
    expect(m.transport.callsTo('POST', '/vm/stop')[0]?.body).toEqual({ confirmation: null });
    await click(m.el, 'Restart');
    await answerDialog({}, false);
    expect(m.transport.callsTo('POST', '/vm/restart')).toHaveLength(0);
    await click(m.el, 'Update cache agent and restart');
    await answerDialog({ confirmation: PHRASES.update });
    expect(m.transport.callsTo('POST', '/vm/restart')[0]?.body).toEqual({ confirmation: 'UPDATE', update_cache_agent: true });
    await click(m.el, 'Force stop');
    await answerDialog({ confirmation: PHRASES.forceStop });
    expect(m.transport.callsTo('POST', '/vm/force-stop')[0]?.body).toEqual({ confirmation: 'FORCE STOP' });
  });

  it('startup toggles autostart', async () => {
    m = await mountView('configuration', 'startup');
    await click(m.el, 'Enable');
    await click(m.el, 'Disable');
    expect(m.transport.callsTo('PUT', '/startup').map((c) => c.body)).toEqual([{ autostart: true }, { autostart: false }]);
  });

  it('failure policy: fail-closed directly, fail-open needs every disclosure and FAIL OPEN', async () => {
    m = await mountView('configuration', 'failure');
    expect(text(m.el)).toContain('Vm: VM down');
    await click(m.el, 'Select fail-closed');
    expect(m.transport.callsTo('PUT', '/failure/policy')[0]?.body).toEqual({ policy: 'fail_closed', acknowledged: [] });
    await click(m.el, 'Select fail-open');
    await answerDialog({ absent_protections: true, confirmation: PHRASES.failOpen });
    expect(text(m.ctx.notify.el)).toContain('every disclosure must be acknowledged');
    await click(m.el, 'Select fail-open');
    await answerDialog({ absent_protections: true, explicit_proxy_unavailable: true, confirmation: PHRASES.failOpen });
    expect(m.transport.callsTo('PUT', '/failure/policy')[1]?.body).toEqual({ policy: 'fail_open', acknowledged: ['absent_protections', 'explicit_proxy_unavailable'] });
    await click(m.el, 'Select fail-open');
    await answerDialog({}, false);
  });

  it('diagnostics and deactivate', async () => {
    m = await mountView('configuration', 'diagnostics');
    await click(m.el, 'Collect');
    await answerDialog({ config: false, note: '' });
    expect(m.transport.callsTo('POST', '/diagnostics')[0]?.body).toEqual({ console_tail: true, privileged_journal: true, config: false, events_since: null, note: null });
    await click(m.el, 'Collect');
    await answerDialog({}, false);
    m.dispose();
    m = await mountView('configuration', 'deactivate', {
      'GET /network/host-captures': { captures: [
        { id: 'cap1', captured_at: NOW - 100, reason: 'pre-activation', files: [] },
        { id: 'cap2', captured_at: NOW, reason: 'pre-change', files: [] },
      ] },
    });
    await click(m.el, 'Restore original backup');
    expect(text(openDialog()!)).toContain('Original backup');
    await answerDialog({ confirmation: PHRASES.deactivate });
    await click(m.el, 'Restore this backup');
    expect(text(openDialog()!)).toContain('cap2');
    expect(text(openDialog()!)).not.toContain('cap1');
    await answerDialog({ confirmation: PHRASES.deactivate });
    expect(m.transport.callsTo('POST', '/network/deactivate-restore').map((c) => c.body)).toEqual([
      { capture_id: 'cap1', confirmation: 'DEACTIVATE' },
      { capture_id: 'cap2', confirmation: 'DEACTIVATE' },
    ]);
    m.transport.responses['GET /network/host-captures'] = { captures: [] };
    await click(m.el, 'Refresh backups');
    expect(text(m.el)).toContain('No Ubuntu network backup');
  });

  it('components: versions, prerequisites install and approvals', async () => {
    m = await mountView('configuration', 'components', {
      'GET /versions': {
        inventory: [{ component: 'squid', installed: '6', available: null, compatible: true, qualified: true, checked_at: NOW, source: 'opnsense-firmware', status: { kind: 'check_failed', error: 'timeout' } }],
        qualification: { status: 'qualified', opnsense: '26.7', freebsd: '15.0' },
      },
    });
    const t = text(m.el);
    expect(t).toContain('check failed: timeout');
    expect(t).toContain('opnsense-firmware');
    expect(t).toContain('26.7');
    expect(m.el.querySelector('.badge-missing')).not.toBeNull();
    expect(t).toContain('KVM missing');
    expect(t).toContain('Apply revision 4');
    expect(t).toContain('OPNsense images (retention)');
    expect(m.transport.callsTo('GET', '/images')).toHaveLength(1);
    await click(m.el, 'Install missing prerequisites');
    await answerDialog();
    expect(m.transport.callsTo('POST', '/host/prerequisites/install')).toHaveLength(1);
  });

  it('lists host advisories and notes apart from blocking conditions', async () => {
    m = await mountView('configuration', 'components', { 'GET /host/prerequisites': ADVISED_PREREQUISITES });
    const warnings = Array.from(m.el.querySelectorAll('ul.warnings li')).map((li) => li.textContent);
    expect(warnings).toEqual(['KVM missing']);
    const adv = m.el.querySelector('ul.advisories') as HTMLUListElement;
    expect(adv).not.toBeNull();
    const items = Array.from(adv.querySelectorAll('li'));
    expect(items.map((li) => li.className)).toEqual(['warning', 'note', 'note']);
    expect(items[0]?.textContent).toBe('Warning: ufw.service: ufw drops input on the host; allow input on vop-mgmt (separate approval required during activation)');
    expect(items[0]?.getAttribute('title')).toBe('firewall.ufw (PRE-001, NET-009)');
    expect(items[1]?.textContent).toBe('Note: systemd-networkd is not active');
    expect(items[2]?.textContent).toBe('Not checked: live ruleset not readable');
    // Advisories never hide or replace the install action.
    expect(text(m.el)).toContain('Install missing prerequisites');
    expect(advisoryList([], [])).toBeNull();
    expect(advisoryList(undefined)).toBeNull();
  });

  it('plan view and confirmation helpers', async () => {
    const el = planView(plan(true));
    expect(text(el)).toContain('Host network');
    expect(el.querySelector('span.unknown[title="none stated"]')).not.toBeNull();
    const p = confirmPlan({ ...plan(false), steps: [] }, false);
    await settle();
    expect(text(openDialog() as HTMLFormElement)).toContain('No interruption expected.');
    await answerDialog({}, false);
    expect(await p).toBe(false);
  });
});

describe('setup wizard', () => {
  const unconfigured = (x: { store: AppStore }): void => {
    const s: Partial<StateSnapshot> = { state: 'configuration_required' };
    x.store.setSnapshot({ ...(x.store.snapshot.peek().value ?? ({} as StateSnapshot)), ...s } as StateSnapshot);
  };

  const activating = { step: 'activate', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft: null, activation: 'op-x', setup_mode: false, os_supported: true };
  const waiting: Operation = {
    ...operationResult('running'), progress_pct: 12, pending_approval_id: 'ap1', message: 'Check management access',
    steps: [{ name: 'host administration path', state: 'running', message: null, started_at: NOW, ended_at: null }],
  };
  const expired: Operation = {
    ...operationResult('rolled_back'), message: 'The approval expired.',
    steps: [{ name: 'host administration path', state: 'failed', message: 'No decision received', started_at: NOW, ended_at: NOW + 60_000 }],
  };

  it('shows the controller resource proposal and saves fractional GiB as exact bytes', async () => {
    const resources = { ...DESIRED.resources, vcpus: 12, memory: 22.5 * 2 ** 30, system_disk: 40 * 2 ** 30, cache_disk: 0 };
    const config = { ...DESIRED, resources };
    const live = liveDraft(config);
    m = await mountView('configuration', 'setup', {
      ...live.responders,
      'GET /config': { revision: null, applied_at: null, config },
    }, unconfigured);
    await click(m.el, 'Resources');
    const input = (field: string) => m!.el.querySelector<HTMLInputElement>(`input[data-path="resources.${field}"]`)!;
    expect(input('vcpus').value).toBe('12');
    expect(input('memory').value).toBe('22.5');
    expect(input('system_disk').value).toBe('40');
    expect(input('cache_disk').value).toBe('0');
    expect(text(m.el)).toContain('Memory (GiB)');
    expect(text(m.el)).toContain('22.5 GiB (24159191040 B)');
    expect(m.transport.calls.some(c => c.method !== 'GET')).toBe(false);
    for (const gib of [16, 22.5]) {
      input('memory').value = String(gib);
      input('memory').dispatchEvent(new Event('change'));
      await settle();
      expect(live.cfg().resources).toEqual({ ...resources, memory: gib * 2 ** 30 });
    }
  });

  it('resumes the unapproved proposal after Ubuntu networking was restored without replacing applied settings', async () => {
    const draft = draftView(24, {
      resources: { ...DESIRED.resources, vcpus: 9, memory: 14.5 * 2 ** 30 },
      lan: { untagged: newNet('LAN', '10.10.10.0/24', DESIRED.wan.v6, 0), preserve_existing: false },
    });
    m = await mountView('configuration', 'setup', {
      'GET /setup/status': { ...activating, activation: null, draft: draft.id },
      'GET /config/drafts/24': draft,
    }, unconfigured);
    await click(m.el, 'Resources');
    expect(m.el.querySelector<HTMLInputElement>('input[data-path="resources.vcpus"]')?.value).toBe('9');
    expect(m.el.querySelector<HTMLInputElement>('input[data-path="resources.memory"]')?.value).toBe('14.5');
    expect(m.ctx.config.applied.peek().value?.config.resources).toEqual(DESIRED.resources);
    await click(m.el, 'LAN/VLANs');
    expect(m.el.querySelector<HTMLInputElement>('input[data-path="lan.untagged.v4"]')?.value).toBe('10.10.10.0/24');
    expect(m.ctx.config.draft.peek()?.id).toBe(24);
    expect(m.transport.calls.some(c => c.method !== 'GET')).toBe(false);
  });

  it('shows only the linked approval outside the disabled editor and requires a separate APPROVE', async () => {
    m = await mountView('configuration', 'setup', { 'GET /operations/op-x': waiting }, unconfigured);
    await click(m.el, 'Review plan & activate');
    await click(m.el, 'Activate');
    await answerDialog({ confirmation: ACTIVATE_PHRASE });
    expect(m.el.querySelector<HTMLFieldSetElement>('.edit-fields')?.disabled).toBe(true);
    const approve = button(m.el, 'Approve');
    expect(approve.closest('fieldset[disabled]')).toBeNull();
    expect(text(m.el)).toContain('Waiting for approval');
    expect(text(m.el)).toContain('1:00 remaining');
    expect(text(m.el)).toContain('WAN interruption');
    expect(text(m.el)).not.toContain('Update squid');
    m.store.clock.set(NOW + 1000);
    expect(text(m.el)).toContain('0:59 remaining');
    m.transport.responses['GET /operations/op-x'] = { ...waiting, progress_pct: 13 };
    m.store.invalidate('operations');
    await settle();
    expect(button(m.el, 'Approve')).toBe(approve);
    await click(m.el, 'Approve');
    await answerDialog({ confirmation: 'ACTIVATE' });
    expect(m.transport.callsTo('POST', '/approvals/ap1/approve')).toHaveLength(0);
    m.transport.responses['GET /operations/op-x'] = { ...waiting, pending_approval_id: undefined };
    await answerDialog({ confirmation: 'APPROVE' });
    expect(m.transport.callsTo('POST', '/approvals/ap1/approve').map(c => c.body)).toEqual([{ confirmation: 'APPROVE', comment: null }]);
    expect(m.transport.callsTo('POST', '/setup/activate')).toHaveLength(1);
    expect(m.el.querySelector('.activation-approval')).toBeNull();
  });

  it('reconnects to an active setup and cancels or denies only its request', async () => {
    m = await mountView('configuration', 'setup', { 'GET /setup/status': activating, 'GET /operations/op-x': waiting }, unconfigured);
    await click(m.el, 'Review plan & activate');
    expect(m.el.querySelector<HTMLFieldSetElement>('.edit-fields')?.disabled).toBe(true);
    await click(m.el, 'Deny');
    await answerDialog({}, false);
    expect(m.transport.callsTo('POST', '/approvals/ap1/deny')).toHaveLength(0);
    await click(m.el, 'Deny');
    await answerDialog({ comment: 'need console access' });
    expect(m.transport.callsTo('POST', '/approvals/ap1/deny').map(c => c.body)).toEqual([{ confirmation: null, comment: 'need console access' }]);
    expect(m.transport.callsTo('POST', '/setup/activate')).toHaveLength(0);
  });

  it('withholds decisions for the wrong operation, missing links and expired requests, even across a dialog', async () => {
    const { approvals } = defaultResponses()['GET /approvals'] as ApprovalList;
    m = await mountView('configuration', 'setup', {
      'GET /setup/status': activating,
      'GET /approvals': { approvals: [{ ...approvals[0], expires_at: NOW + 2000 }] },
      'GET /operations/op-x': { ...waiting, id: 'other' },
    }, unconfigured);
    for (const op of [{ ...waiting, kind: 'config.apply' }, { ...waiting, pending_approval_id: undefined }, { ...waiting, pending_approval_id: 'another' }]) {
      expect(m.el.querySelector('.approval-actions')).toBeNull();
      m.transport.responses['GET /operations/op-x'] = op;
      m.store.invalidate('operations');
      await settle();
    }
    expect(m.el.querySelector('.approval-actions')).toBeNull();
    m.transport.responses['GET /operations/op-x'] = waiting;
    m.store.invalidate('operations');
    await settle();
    await click(m.el, 'Approve');
    m.store.clock.set(NOW + 2000);
    expect(text(m.el)).toContain('Approval expired');
    expect(m.el.querySelector<HTMLFieldSetElement>('.approval-actions')?.disabled).toBe(true);
    await answerDialog({ confirmation: 'APPROVE' });
    expect(m.transport.callsTo('POST', '/approvals/ap1/approve')).toHaveLength(0);
  });

  it('recovers a delayed successor and keeps the failed step, reason and retry directions on reload', async () => {
    m = await mountView('configuration', 'setup', { 'GET /operations/op-x': waiting }, unconfigured);
    await click(m.el, 'Review plan & activate');
    await click(m.el, 'Activate');
    await answerDialog({ confirmation: ACTIVATE_PHRASE });
    m.transport.responses['GET /operations/op-x'] = expired;
    m.transport.responses['GET /config/drafts/10'] = { ...draftView(10), status: 'failed' };
    m.store.invalidate('operations');
    await settle();
    expect(m.ctx.config.submitted.peek()?.id).toBe('op-x');
    expect(m.el.querySelector('.activation-approval')).toBeNull();
    const recovered = {
      'GET /setup/status': { ...activating, draft: 11 },
      'GET /operations/op-x': expired,
      'GET /config/drafts/10': { ...draftView(10), status: 'failed', replaced_by: 11 },
    };
    Object.assign(m.transport.responses, recovered);
    m.store.invalidate('operations');
    await settle();
    expect(m.ctx.config.submitted.peek()).toBeNull();
    expect(m.ctx.config.draft.peek()?.id).toBe(11);
    expect(text(m.el)).toContain('Activation rolled back');
    expect(text(m.el)).toContain('The approval expired.');
    expect(m.el.querySelector<HTMLFieldSetElement>('.edit-fields')?.disabled).toBe(false);
    m.dispose();
    m = await mountView('configuration', 'setup', recovered, unconfigured);
    expect(m.ctx.config.draft.peek()?.id).toBe(11);
    expect(text(m.el)).toContain('host administration path');
    expect(text(m.el)).toContain('No decision received');
    expect(text(m.el)).toContain('The approval expired.');
    expect(text(m.el)).toContain('Validate, Plan, then Activate');
    expect(m.transport.calls.some(c => c.method === 'POST')).toBe(false);
  });

  it('recovers after a reconnected activation stops before the replacement is saved', async () => {
    m = await mountView('configuration', 'setup', { 'GET /setup/status': activating, 'GET /operations/op-x': waiting }, unconfigured);
    m.transport.responses['GET /operations/op-x'] = expired;
    m.store.invalidate('operations');
    await settle();
    expect(m.ctx.config.draft.peek()).toBeNull();
    m.transport.responses['GET /setup/status'] = { ...activating, draft: 15 };
    m.store.invalidate('config');
    await settle();
    expect(m.ctx.config.draft.peek()?.id).toBe(15);
    expect(text(m.el)).toContain('The approval expired.');
  });

  it('previews management and default route loss for the planned roles, retaining independent firewall warnings', async () => {
    const management = { ...ROUTE_LOSS, id: 'access.no_admin_path', message: 'only console access remains', ack_required: true };
    const exact = { ...plan(), host_access: [management, ROUTE_LOSS] };
    expect(activationAdvisories([ROUTE_LOSS])).toEqual([ROUTE_LOSS]);
    expect(text(planView(exact, []))).toContain('the host loses its default route');
    expect(text(planView(exact))).not.toContain('Host access');
    const moved = { ...exact, diff: [{ path: 'interfaces.wan.perm_mac', before: 'old', after: 'new' }] };
    expect(text(planView(moved))).toContain('After Apply, open Pending approvals');
    const confirm = confirmPlan(moved, true);
    await settle();
    expect(text(openDialog() as HTMLFormElement)).toContain('the host loses its default route');
    await answerDialog({}, false);
    expect(await confirm).toBe(false);
    expect(text(planView({ ...plan(), host_access: [] }, ACCESS_PREREQUISITES.advisories))).not.toContain('enp4s0');
    m = await mountView('configuration', 'setup', {
      'GET /host/prerequisites': ACCESS_PREREQUISITES,
      'POST /config/drafts/10/plan': exact,
    }, unconfigured);
    await click(m.el, 'Review plan & activate');
    await click(m.el, 'Plan');
    await click(m.el, 'Activate');
    for (const box of [m.el, openDialog() as HTMLFormElement]) {
      expect(text(box)).toContain('only console access remains');
      expect(text(box)).toContain('the host loses its default route');
      expect(text(box)).toContain('ufw drops input');
      expect(text(box)).toContain(ACKNOWLEDGE_NOTE);
      expect(text(box)).not.toContain('enp4s0');
    }
    await answerDialog({}, false);
  });

  it('walks every step in the fixed order and activates with ACTIVATE', async () => {
    m = await mountView('configuration', 'setup', { 'GET /setup/status': { step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: false, draft: 10, activation: null, setup_mode: false, os_supported: true } }, unconfigured);
    expect(WIZARD_STEPS.map((s) => s.label)).toEqual([
      'Runtime root',
      'Prerequisites',
      'Interfaces & roles',
      'WAN',
      'LAN/VLANs',
      'Management',
      'Resources',
      'DNS',
      'Firewall/port-forwards',
      'Failure policy',
      'IDS inventory approval',
      'Exclusions approval',
      'CA creation',
      'Cache/AV',
      'Telemetry',
      'Startup',
      'Review plan & activate',
    ]);
    // Opening setup reads the draft without advancing the revision.
    expect(m.transport.callsTo('GET', '/config/drafts/10')).toHaveLength(1);
    expect(m.transport.callsTo('PATCH', '/config/drafts')).toHaveLength(0);
    expect(text(m.el)).toContain('Step 1 of 17: Runtime root');
    expect((button(m.el, 'Back')).disabled).toBe(true);
    const root = m.el.querySelector('#runtime-root') as HTMLInputElement;
    expect(root.value).toBe('/srv/vopnsense');
    root.value = ' /data/vop ';
    await click(m.el, 'Create runtime root');
    expect(m.transport.callsTo('POST', '/setup/runtime-root')[0]?.body).toEqual({ path: '/data/vop' });
    await click(m.el, 'Next');
    expect(text(m.el)).toContain('qemu-kvm');
    await click(m.el, 'Install missing prerequisites');
    expect(m.transport.callsTo('POST', '/host/prerequisites/install')).toHaveLength(1);
    for (let i = 2; i < WIZARD_STEPS.length; i += 1) {
      await click(m.el, 'Next');
      expect(text(m.el)).toContain(`Step ${i + 1} of 17: ${WIZARD_STEPS[i]?.label}`);
      if (WIZARD_STEPS[i]?.id === 'failure') expect(text(m.el)).toContain('without IDS/IPS');
      if (WIZARD_STEPS[i]?.id === 'ids') {
        await click(m.el, 'Approve inventory as listed');
        expect(m.transport.callsTo('POST', '/ids/rules/review')[0]?.body).toEqual({ version: 'v1', decisions: [{ sid: 2001, action: 'alert' }] });
      }
      if (WIZARD_STEPS[i]?.id === 'exclusions') {
        await click(m.el, 'Approve exclusions');
        expect(m.transport.callsTo('PATCH', '/config/drafts').at(-1)?.body).toMatchObject({ patch: { exclusions: { version: '1', approved_at: NOW, approved_by: 'op' } } });
      }
    }
    expect((button(m.el, 'Next')).disabled).toBe(true);
    expect(text(m.el)).toContain('Create the plan to see the impact before activation.');
    await click(m.el, 'Validate');
    expect(text(m.el)).toContain('dns.upstreams[0]: bad address');
    await click(m.el, 'Plan');
    expect(text(m.el)).toContain('render unbound');
    await click(m.el, 'Activate');
    await answerDialog({}, false);
    expect(m.transport.callsTo('POST', '/setup/activate')).toHaveLength(0);
    await click(m.el, 'Activate');
    await answerDialog({ confirmation: ACTIVATE_PHRASE });
    expect(m.transport.callsTo('POST', '/setup/activate')[0]?.body).toEqual({ draft: 10, plan_hash: 'ph', confirmation: 'ACTIVATE' });
    await click(m.el, 'Back');
    expect(text(m.el)).toContain('Step 16 of 17');
    // Jump directly to a step.
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'WAN');
    expect(text(m.el)).toContain('Step 4 of 17: WAN');
  });

  it('shows omitted services before activation and offers explicit approvals sized to the current draft', async () => {
    const live = liveDraft(DESIRED);
    m = await mountView('configuration', 'setup', {
      'GET /setup/status': { step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft: null, activation: null, setup_mode: false, os_supported: true },
      'GET /av/limits': () => ({
        ...(defaultResponses()['GET /av/limits'] as AvLimitsReport),
        proposal_memory: live.cfg().resources.memory,
      }),
      ...live.responders,
    }, unconfigured);
    const step = (label: string): Promise<void> => click((m as Mounted).el.querySelector('.wizard-steps') as HTMLElement, label);
    await step('Cache/AV');
    expect(m.el.querySelector<HTMLInputElement>('input[data-path="cache.mandatory"]')?.checked).toBe(true);
    expect(m.transport.callsTo('GET', '/av/limits').at(-1)?.path).toBe('/av/limits?setup=true');
    expect(live.cfg().av.approved_limits).toBeNull();
    await step('Review plan & activate');
    expect(text(m.el)).toContain('skips Squid');
    expect(text(m.el)).toContain('skips ClamAV and c-icap');
    await click(m.el, 'Activate');
    expect(text(openDialog() as HTMLFormElement)).toContain('Inspection setup is incomplete');
    await answerDialog({}, false);
    await step('Exclusions approval');
    await click(m.el, 'Approve exclusions');
    await step('Cache/AV');
    expect(m.transport.callsTo('GET', '/av/limits').at(-1)?.path).toBe('/av/limits?draft=11');
    await m.ctx.config.edit('resources.memory', 22.5 * 2 ** 30);
    await settle();
    expect(m.transport.callsTo('GET', '/av/limits').at(-1)?.path).toBe('/av/limits?draft=12');
    await click(m.el, 'Approve recommended limits');
    expect(live.cfg().av.approved_limits?.max_scan_size).toBe(2 ** 30);
    expect(text(m.el)).toContain('The recommended limits are approved');
    await step('Review plan & activate');
    expect(text(m.el)).not.toContain('Inspection setup is incomplete');
    expect(m.transport.callsTo('POST', '/setup/activate')).toHaveLength(0);
  });

  it('rejects a live report from a controller that ignores the preview query', async () => {
    m = await mountView('configuration', 'setup', {}, unconfigured);
    await click(m.el, 'Cache/AV');
    expect(text(m.el)).toContain('could not confirm the proposed VM memory');
    expect(text(m.el)).not.toContain('Approve recommended limits');
  });

  it('does not offer to approve a malformed antivirus proposal', async () => {
    m = await mountView('configuration', 'setup', { 'GET /av/limits': { configured: {} } }, unconfigured);
    await click(m.el, 'Cache/AV');
    expect(text(m.el)).toContain('did not return a complete antivirus proposal');
    expect(text(m.el)).not.toContain('Approve recommended limits');
  });

  it('fail-open needs the disclosures and the typed phrase; the exclusions are approved in the same draft', async () => {
    const live = liveDraft(DESIRED);
    m = await mountView('configuration', 'setup', { 'GET /setup/status': { step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft: null, activation: null, setup_mode: false, os_supported: true }, ...live.responders }, unconfigured);
    const step = (label: string): Promise<void> => click((m as Mounted).el.querySelector('.wizard-steps') as HTMLElement, label);
    await step('Failure policy');
    // The policy itself cannot be picked without the acknowledgement.
    expect((m.el.querySelector('select[data-path="failure.policy"]') as HTMLSelectElement | null)?.disabled ?? true).toBe(true);
    await click(m.el, 'Select fail-open');
    await answerDialog({}, false);
    await click(m.el, 'Select fail-open');
    await answerDialog({ absent_protections: true, explicit_proxy_unavailable: true, confirmation: 'fail open' });
    expect(openDialog()).not.toBeNull();
    await answerDialog({}, false);
    await click(m.el, 'Select fail-open');
    await answerDialog({ absent_protections: true, confirmation: PHRASES.failOpen });
    expect(text(m.ctx.notify.el)).toContain('every disclosure must be acknowledged');
    expect(live.cfg().failure.policy).toBe('fail_closed');
    await click(m.el, 'Select fail-open');
    await answerDialog({ absent_protections: true, explicit_proxy_unavailable: true, confirmation: PHRASES.failOpen });
    expect(live.cfg().failure).toEqual({ policy: 'fail_open', disclosures_acknowledged: ['absent_protections', 'explicit_proxy_unavailable'], acknowledged_at: NOW, acknowledged_by: 'op' });
    await step('Exclusions approval');
    await click(m.el, 'Approve exclusions');
    expect(text(m.el)).toContain('Approved in the draft only. Activate at the end of the setup');
    expect(live.cfg()).toMatchObject({ failure: { policy: 'fail_open' }, exclusions: { approved_at: NOW } });
    await step('Failure policy');
    await click(m.el, 'Select fail-closed');
    expect(live.cfg().failure).toEqual({ policy: 'fail_closed', disclosures_acknowledged: [] });
    expect(m.transport.calls.some((c) => c.method === 'PUT')).toBe(false);
  });

  it('offers no IDS approval before there is an inventory', async () => {
    m = await mountView(
      'configuration',
      'setup',
      {
        'GET /setup/status': { step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft: null, activation: null, setup_mode: false, os_supported: true },
        'GET /ids/inventory': { mode: 'ids', version: '', rules: [], pending_review: 0 },
      },
      unconfigured,
    );
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'IDS inventory approval');
    expect(text(m.el)).toContain('There is nothing to approve yet.');
    expect([...m.el.querySelectorAll('button')].some((b) => b.textContent === 'Approve inventory as listed')).toBe(false);
  });

  it('in setup mode only chooses the runtime root, checks the OS and installs the service', async () => {
    const st = { step: 'prerequisites', runtime_root: '/srv/vopnsense', prerequisites_ok: false, draft: 7, activation: null as string | null, setup_mode: true, os_supported: false };
    const finalMessage = 'system service installed and starting; this setup-mode controller stops now. Reopen the GUI (./run.sh)';
    m = await mountView(
      'configuration',
      'setup',
      {
        'GET /setup/status': () => ({ ...st }),
        'GET /operations/:id': (c: { path: string }): Operation => ({
          id: c.path.split('/').pop() ?? '',
          kind: 'setup.handover',
          domain: 'network',
          state: 'succeeded',
          steps: [],
          progress_pct: 100,
          cancellable: false,
          requested_at: NOW - 2000,
          started_at: NOW - 2000,
          ended_at: NOW - 1000,
          message: finalMessage,
          rollback: null,
          requested_by: null,
        }),
      },
      unconfigured,
    );
    expect(wizardSteps(null)).toBe(WIZARD_STEPS);
    expect(SETUP_MODE_STEPS.map((s) => s.kind)).toEqual(['runtime-root', 'os-check', 'install-service']);
    // Setup-mode drafts are not carried over: nothing is resumed.
    expect(m.transport.callsTo('PATCH', '/config/drafts/7')).toHaveLength(0);
    expect(text(m.el)).toContain('Step 1 of 3: Runtime root');
    expect(text(m.el)).toContain('setup mode');
    const labels = Array.from(m.el.querySelectorAll('.wizard-steps li')).map((li) => li.textContent);
    expect(labels).toEqual(['Runtime root', 'Operating-system check', 'Install the service & hand over']);
    // No configuration step and no prerequisite installation in setup mode.
    for (const absent of ['WAN', 'IDS inventory approval', 'Exclusions approval', 'Review plan & activate']) expect(labels).not.toContain(absent);
    await click(m.el, 'Next');
    expect(text(m.el)).toContain('Step 2 of 3: Operating-system check');
    expect(text(m.el)).toContain('not supported');
    expect(text(m.el)).toContain('qemu-kvm');
    expect(text(m.el)).toContain('KVM missing');
    expect(m.el.textContent).not.toContain('Install missing prerequisites');
    st.os_supported = true;
    const before = m.transport.callsTo('GET', '/setup/status').length;
    await click(m.el, 'Check again');
    expect(m.transport.callsTo('GET', '/setup/status').length).toBeGreaterThan(before);
    expect(text(m.el)).toContain('supported');
    expect(m.transport.callsTo('POST', '/host/prerequisites/install')).toHaveLength(0);
    await click(m.el, 'Next');
    expect(text(m.el)).toContain('Step 3 of 3: Install the service & hand over');
    expect((button(m.el, 'Next')).disabled).toBe(true);
    expect(text(m.el)).toContain('install-service.sh');
    await click(m.el, 'Activate');
    await answerDialog({}, false);
    expect(m.transport.callsTo('POST', '/setup/activate')).toHaveLength(0);
    st.activation = 'op-x';
    st.step = 'activate';
    await click(m.el, 'Activate');
    await answerDialog({ confirmation: ACTIVATE_PHRASE });
    expect(m.transport.callsTo('POST', '/setup/activate')[0]?.body).toEqual({ draft: 7, plan_hash: '', confirmation: 'ACTIVATE' });
    await settle();
    expect(m.transport.callsTo('GET', '/operations/op-x').length).toBeGreaterThan(0);
    expect(text(m.el)).toContain(finalMessage);
    expect(m.transport.callsTo('POST', '/config/drafts/:id/plan')).toHaveLength(0);
  });

  it('review previews the host warnings activation asks about and repeats them in the Activate dialog', async () => {
    expect(activationAdvisories(ACCESS_PREREQUISITES.advisories).map((a) => a.id)).toEqual(['access.role_nic_session', 'firewall.ufw']);
    expect(activationAdvisories(undefined)).toEqual([]);
    const prerequisites = { current: ACCESS_PREREQUISITES };
    m = await mountView(
      'configuration',
      'setup',
      {
        'GET /setup/status': { step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft: 10, activation: null, setup_mode: false, os_supported: true },
        'GET /host/prerequisites': () => prerequisites.current,
      },
      unconfigured,
    );
    await click(m.el.querySelector('.wizard-steps') as HTMLElement, 'Review plan & activate');
    expect(text(m.el)).toContain('Step 17 of 17');
    const preview = m.el.querySelector('.activation-advisories') as HTMLElement;
    expect(preview).not.toBeNull();
    // Only what activation acknowledges or names on a failed bootstrap.
    expect(Array.from(preview.querySelectorAll('ul.advisories li')).map((li) => li.textContent)).toEqual([
      'Warning: enp4s0: this session reaches the host over enp4s0; activate from the local console (separate approval required during activation)',
      'Warning: ufw: ufw drops input on the host; sudo ufw allow in on vopmgmt0',
    ]);
    expect(text(preview)).toContain(ACKNOWLEDGE_NOTE);
    expect(text(m.el)).not.toContain('ufw forward policy DROP');
    await click(m.el, 'Activate');
    await settle();
    const dialog = openDialog() as HTMLFormElement;
    expect(text(dialog)).toContain('Forwarding is interrupted during activation.');
    expect(text(dialog)).toContain('this session reaches the host over enp4s0');
    expect(text(dialog)).toContain(ACKNOWLEDGE_NOTE);
    await answerDialog({}, false);
    expect(m.transport.callsTo('POST', '/setup/activate')).toHaveLength(0);
    // Without such warnings the dialog keeps its plain text and activation proceeds.
    prerequisites.current = { ...ACCESS_PREREQUISITES, advisories: [] };
    await click(m.el, 'Activate');
    await settle();
    expect(text(openDialog() as HTMLFormElement)).not.toContain('Host access during activation');
    await answerDialog({ confirmation: ACTIVATE_PHRASE });
    expect(m.transport.callsTo('POST', '/setup/activate')).toHaveLength(1);
  });

  it('shows host advisories on the prerequisites and OS-check steps', async () => {
    m = await mountView(
      'configuration',
      'setup',
      { 'GET /setup/status': { step: 'configure', runtime_root: '/srv/vopnsense', prerequisites_ok: true, draft: 10, activation: null, setup_mode: false, os_supported: true }, 'GET /host/prerequisites': ADVISED_PREREQUISITES },
      unconfigured,
    );
    await click(m.el, 'Next');
    expect(text(m.el)).toContain('Step 2 of 17: Prerequisites');
    expect(m.el.querySelectorAll('ul.advisories li.warning')).toHaveLength(1);
    expect(m.el.querySelectorAll('ul.advisories li.note')).toHaveLength(2);
    m.dispose();
    m = await mountView(
      'configuration',
      'setup',
      { 'GET /setup/status': { step: 'prerequisites', runtime_root: '/srv/vopnsense', prerequisites_ok: false, draft: 7, activation: null, setup_mode: true, os_supported: true }, 'GET /host/prerequisites': ADVISED_PREREQUISITES },
      unconfigured,
    );
    await click(m.el, 'Next');
    expect(text(m.el)).toContain('Step 2 of 3: Operating-system check');
    expect(text(m.el)).toContain('ufw drops input on the host');
    expect(m.el.querySelectorAll('ul.advisories li')).toHaveLength(3);
  });

  it('distinguishes setup completion from live forwarding and inspection health', async () => {
    m = await mountView('configuration', 'setup', { 'GET /setup/status': { step: 'complete', runtime_root: '/srv', prerequisites_ok: true, draft: null, activation: null, setup_mode: false, os_supported: true } });
    expect(text(m.el)).toContain('Setup complete');
    expect(text(m.el)).toContain('status are unavailable');
    expect(m.el.querySelector('a[href="#/monitoring/overview"]')).not.toBeNull();
    m.store.setSnapshot(snapshot({ state: 'fail_closed', forwarding: 'reduced', protection: 'unavailable', reason: 'Squid is down' }));
    await settle();
    expect(text(m.el)).toContain('Fail closed. Forwarding is reduced. Protection is unavailable. Squid is down');
    m.store.setSnapshot(snapshot({ protection: 'available' }));
    await settle();
    expect(text(m.el)).toContain('Operational. Forwarding is available. Protection is available.');
    expect(text(m.el)).not.toContain('Squid is down');
  });

  it('reports resume failures and unavailable status', async () => {
    m = await mountView('configuration', 'setup', {
      'GET /setup/status': { step: 'configure', runtime_root: null, prerequisites_ok: false, draft: 5, activation: null, setup_mode: false, os_supported: true },
      'GET /config/drafts/:id': new Error('draft gone'),
    });
    expect(text(m.ctx.notify.el)).toContain('draft gone');
    m.dispose();
    m = await mountView('configuration', 'setup', { 'GET /setup/status': new Error('down') });
    expect(m.el.querySelector('span.unknown')).not.toBeNull();
  });
});
