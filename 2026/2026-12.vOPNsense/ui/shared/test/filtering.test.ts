// Requirements: FLT-001, FLT-002, SEC-002, SEC-005, LOG-002, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4248960f-49fd-42f3-a3c6-9484aa73a994
// Filtering tab: events with every FLT-001 field and distinct labels
// (terminated with delivered bytes, never "blocked" for an alert), server
// side filters, live events, export through the API; statistics per
// treatment with unavailable fallback counters; coverage; rules review and
// mode switch; exceptions.
import { afterEach, describe, expect, it } from 'vitest';
import type { PlanStep, SecurityEvent } from '../src/generated/index';
import { routeDef } from '../src/routes';
import { filteringTab, parseScope } from '../src/tabs/filtering/index';
import { ApiError } from '../src/transport/Transport';
import { NOW, secEvent } from './fixtures';
import { answerDialog, click, mountView, openDialog, settle, text, type Mounted } from './harness';

let m: Mounted | null = null;
afterEach(() => {
  m?.dispose();
  m = null;
});

describe('filtering tab', () => {
  it('has a view for every route', () => {
    expect(Object.keys(filteringTab.views)).toEqual(routeDef('filtering').views.map((v) => v.id));
  });

  it('events show every field and honest action labels, with live additions', async () => {
    m = await mountView('filtering', 'events');
    let t = text(m.el);
    for (const s of ['192.168.1.10:51000', '203.0.113.5:443', 'TCP', 'vtnet1 / VLAN 20', '2001:3', 'ET test signature', 'c1']) expect(t).toContain(s);
    expect(t).toContain('Loaded 1 events of 1');
    // A terminated flow shows the delivered bytes, never just "blocked".
    expect(t).toContain('terminated (4.00 KiB delivered)');
    const alert: SecurityEvent = { ...secEvent, id: 'e2', category: 'payload_ids', action: 'alerted', outcome: { kind: 'clean' }, bytes_before_action: null, source_ts: NOW, iface: null, vlan: null, rule: null, treatment: null };
    m.store.apply({ type: 'security_event', data: alert });
    await settle();
    t = text(m.el);
    const rows = [...m.el.querySelectorAll('tbody tr')];
    expect(rows.length).toBe(2);
    expect(rows[0]?.className).toContain('cat-payload_ids');
    expect(rows[0]?.querySelector('.badge-action-alerted')?.textContent).not.toMatch(/block/i);
  });

  it('events filters query the API', async () => {
    m = await mountView('filtering', 'events');
    const search = m.el.querySelector('input[aria-label="Search events"]') as HTMLInputElement;
    search.value = 'trojan';
    search.dispatchEvent(new Event('change'));
    const addr = m.el.querySelector('input[aria-label="Address"]') as HTMLInputElement;
    addr.value = '10.0.0.1';
    addr.dispatchEvent(new Event('change'));
    for (const id of ['flt-component', 'flt-severity', 'flt-action']) {
      const sel = m.el.querySelector(`#${id}`) as HTMLSelectElement;
      sel.value = (sel.options[1] as HTMLOptionElement).value;
      sel.dispatchEvent(new Event('change'));
    }
    const times = m.el.querySelectorAll<HTMLInputElement>('input[type="datetime-local"]');
    (times[0] as HTMLInputElement).value = '2026-12-14T10:00';
    times[0]?.dispatchEvent(new Event('change'));
    (times[1] as HTMLInputElement).value = '';
    times[1]?.dispatchEvent(new Event('change'));
    await settle();
    const last = m.transport.callsTo('GET', '/filtering/events').at(-1)?.path ?? '';
    expect(last).toContain('q=trojan');
    expect(last).toContain('addr=10.0.0.1');
    expect(last).toContain('component=network_suricata');
    expect(last).toContain('severity=info');
    expect(last).toContain('action=alerted');
    expect(last).toContain(`from=${Date.UTC(2026, 11, 14, 10)}`);
  });

  it('events export goes through the API and downloads the file', async () => {
    m = await mountView('filtering', 'events');
    await click(m.el, 'Export CSV');
    expect(m.transport.callsTo('POST', '/telemetry/export')[0]?.body).toMatchObject({ dataset: 'security_events', format: 'csv' });
    expect(m.saved[0]?.name).toBe('security_events.csv');
  });

  it('events export carries the From/To filter of the view', async () => {
    m = await mountView('filtering', 'events');
    const inputs = [...m.el.querySelectorAll('input[type="datetime-local"]')] as HTMLInputElement[];
    expect(inputs).toHaveLength(2);
    (inputs[0] as HTMLInputElement).value = '2026-12-14T10:00';
    (inputs[0] as HTMLInputElement).dispatchEvent(new Event('change'));
    (inputs[1] as HTMLInputElement).value = '2026-12-14T11:30';
    (inputs[1] as HTMLInputElement).dispatchEvent(new Event('change'));
    await settle();
    const q = m.transport.callsTo('GET', '/filtering/events').at(-1)?.path ?? '';
    expect(q).toContain(`from=${Date.UTC(2026, 11, 14, 10, 0)}`);
    await click(m.el, 'Export JSON');
    expect(m.transport.callsTo('POST', '/telemetry/export')[0]?.body).toEqual({
      dataset: 'security_events',
      format: 'jsonl',
      from: Date.UTC(2026, 11, 14, 10, 0),
      to: Date.UTC(2026, 11, 14, 11, 30),
    });
    // Clearing a bound (or an unparsable value) removes it.
    (inputs[1] as HTMLInputElement).value = '';
    (inputs[1] as HTMLInputElement).dispatchEvent(new Event('change'));
    await click(m.el, 'Export CSV');
    expect(m.transport.callsTo('POST', '/telemetry/export')[1]?.body).toMatchObject({ from: Date.UTC(2026, 11, 14, 10, 0), to: null });
  });

  it('statistics separate treatments including failure fallback counters', async () => {
    m = await mountView('filtering', 'statistics');
    const t = text(m.el);
    expect(t).toContain('No alerts do not establish the absence of threats');
    expect(t).toContain('Actual blocks (events)');
    const bytes = [...m.el.querySelectorAll('tr')].find((r) => r.firstElementChild?.textContent === 'Bytes');
    expect(bytes?.querySelectorAll('td').length).toBe(5);
    // Failure-fallback traffic is its own column (FLT-002), never merged.
    expect(bytes?.querySelectorAll('td')[4]?.textContent).toBe('2.93 KiB');
    expect(t).toContain('Blocked by the failure policy (flows)');
    expect(t).toMatch(/Blocked by the failure policy \(flows\)\s*6/);
    expect(t).toContain('Top rules');
    expect(t).toContain('2001');
  });

  it('coverage lists scope and gaps', async () => {
    m = await mountView('filtering', 'coverage');
    expect(text(m.el)).toContain('QUIC when not blocked');
    m.dispose();
    m = await mountView('filtering', 'coverage', { 'GET /filtering/coverage': { scope: [], gaps: [], generated_at: NOW } });
    expect(text(m.el)).toContain('No known gap reported.');
  });

  it('rules review submits decisions and the mode switch confirms', async () => {
    m = await mountView('filtering', 'rules');
    expect(text(m.el)).toContain('IDS (alert only)');
    const sel = m.el.querySelector('select[aria-label="Action for 2002"]') as HTMLSelectElement;
    sel.value = 'disable';
    sel.dispatchEvent(new Event('change'));
    await click(m.el, 'Submit review');
    expect(m.transport.callsTo('POST', '/ids/rules/review')[0]?.body).toEqual({
      version: 'v1',
      decisions: [
        { sid: 2001, action: 'alert' },
        { sid: 2002, action: 'disable' },
      ],
    });
    await click(m.el, 'Switch to IPS (blocking)');
    expect(openDialog()?.textContent).toContain('Matching traffic will be dropped');
    await answerDialog();
    expect(m.transport.callsTo('PUT', '/ids/mode')[0]?.body).toEqual({ mode: 'ips' });
  });

  const step = (name: string, impact: PlanStep['impact'], ms: number | null): PlanStep => ({ name, description: `${name} step`, impact, expected_interruption_ms: ms, privileged: false });
  const needsApply = (hash: string, steps: PlanStep[]): ApiError =>
    new ApiError(409, {
      code: 'conflict',
      message: 'this IDS mode change interrupts forwarding; review the plan and confirm it',
      request_id: null,
      issues: [],
      conflict: null,
      operation_id: null,
      confirmation_required: { phrase: 'APPLY', plan_hash: hash, steps },
    });

  it('a disruptive mode switch shows the plan and is resent with APPLY and its plan hash', async () => {
    // The controller refuses a disruptive switch with 409 carrying the plan
    // (steps, impact, hash), changes nothing and leaves no draft; APPLY with
    // that hash approves exactly that plan.
    m = await mountView('filtering', 'rules', { 'PUT /ids/mode': needsApply('h1', [step('wan', 'forwarding_interruption', 3000), step('ids', 'brief_interruption', null)]) });
    await click(m.el, 'Switch to IPS (blocking)');
    await answerDialog();
    const dlg = openDialog();
    expect(dlg?.textContent).toContain('interrupts forwarding');
    expect(dlg?.textContent).toContain('Nothing was changed');
    expect(dlg?.textContent).toContain('wan step');
    expect(dlg?.querySelector('tr.impact-forwarding_interruption')).not.toBeNull();
    expect(dlg?.querySelector('[title="none stated"]')).not.toBeNull();
    expect(dlg?.querySelector('[name="confirmation"]')).not.toBeNull();
    // Declining leaves everything as is.
    await answerDialog({}, false);
    expect(m.transport.callsTo('PUT', '/ids/mode')).toHaveLength(1);
    expect(m.transport.callsTo('POST', '/config/drafts')).toHaveLength(0);
    // A wrong phrase keeps the dialog open; APPLY resends with the hash.
    await click(m.el, 'Switch to IPS (blocking)');
    await answerDialog();
    await answerDialog({ confirmation: 'apply' });
    expect(openDialog()).not.toBeNull();
    m.transport.responses['PUT /ids/mode'] = { operation_id: 'op-ids' };
    await answerDialog({ confirmation: 'APPLY' });
    expect(openDialog()).toBeNull();
    expect(m.transport.callsTo('PUT', '/ids/mode').map((c) => c.body)).toEqual([{ mode: 'ips' }, { mode: 'ips' }, { mode: 'ips', confirmation: 'APPLY', plan_hash: 'h1' }]);
    expect(m.transport.callsTo('POST', '/config/drafts')).toHaveLength(0);
    expect(m.navigations).toEqual([]);
  });

  it('a plan that changed before the confirmation is shown again', async () => {
    m = await mountView('filtering', 'rules', { 'PUT /ids/mode': needsApply('h1', [step('wan', 'forwarding_interruption', 3000)]) });
    await click(m.el, 'Switch to IPS (blocking)');
    await answerDialog();
    m.transport.responses['PUT /ids/mode'] = needsApply('h2', [step('lan', 'forwarding_interruption', 5000)]);
    await answerDialog({ confirmation: 'APPLY' });
    const dlg = openDialog();
    expect(dlg?.textContent).toContain('lan step');
    m.transport.responses['PUT /ids/mode'] = { operation_id: 'op-ids' };
    await answerDialog({ confirmation: 'APPLY' });
    expect(openDialog()).toBeNull();
    expect(m.transport.callsTo('PUT', '/ids/mode').map((c) => c.body)).toEqual([
      { mode: 'ips' },
      { mode: 'ips', confirmation: 'APPLY', plan_hash: 'h1' },
      { mode: 'ips', confirmation: 'APPLY', plan_hash: 'h2' },
    ]);
  });

  it('a busy 409 without a confirmation request is reported without the APPLY dialog', async () => {
    const busy = new ApiError(409, { code: 'conflict', message: 'revision 7 is being applied; wait for it to finish and re-plan', request_id: null, issues: [], conflict: null, operation_id: null });
    m = await mountView('filtering', 'rules', { 'PUT /ids/mode': busy });
    await click(m.el, 'Switch to IPS (blocking)');
    await answerDialog();
    expect(openDialog()).toBeNull();
    expect(text(m.ctx.notify.el)).toContain('is being applied');
    expect(m.transport.callsTo('PUT', '/ids/mode').map((c) => c.body)).toEqual([{ mode: 'ips' }]);
  });

  it('a revision conflict or other error of the mode switch is reported unchanged', async () => {
    const revConflict = new ApiError(409, { code: 'conflict', message: 'revision conflict', request_id: null, issues: [], conflict: { base_revision: 1, current_revision: 2, diff: [] }, operation_id: null });
    m = await mountView('filtering', 'rules', { 'PUT /ids/mode': revConflict });
    await click(m.el, 'Switch to IPS (blocking)');
    await answerDialog();
    expect(openDialog()).toBeNull();
    expect(text(m.ctx.notify.el)).toContain('revision conflict');
    m.transport.responses['PUT /ids/mode'] = new Error('boom');
    await click(m.el, 'Switch to IPS (blocking)');
    await answerDialog();
    expect(openDialog()).toBeNull();
    expect(m.transport.callsTo('PUT', '/ids/mode')).toHaveLength(2);
  });

  it('rules in IPS mode offer the switch back to IDS', async () => {
    m = await mountView('filtering', 'rules', { 'GET /ids/inventory': { mode: 'ips', version: 'v2', rules: [], pending_review: 0 } });
    await click(m.el, 'Switch to IDS (alert only)');
    await answerDialog({}, false);
    expect(m.transport.callsTo('PUT', '/ids/mode')).toHaveLength(0);
  });

  it('exceptions list, add and remove', async () => {
    m = await mountView('filtering', 'exceptions');
    expect(text(m.el)).toContain('domain bank.example');
    await click(m.el, 'Add exception');
    await answerDialog({ scope: 'network:10.0.0.0/8', control: 'ids_rule', value: '2001', expires: '2026-12-31T00:00', reason: 'false positive' });
    expect(m.transport.callsTo('POST', '/exceptions')[0]?.body).toEqual({
      scope: { kind: 'network', cidr: '10.0.0.0/8' },
      control: 'ids_rule',
      value: '2001',
      expires_at: Date.UTC(2026, 11, 31),
      reason: 'false positive',
    });
    await click(m.el, 'Add exception');
    await answerDialog({ scope: 'bogus', control: 'fw', value: '1', reason: 'r' });
    expect(text(m.ctx.notify.el)).toContain('invalid scope');
    await click(m.el, 'Add exception');
    await answerDialog({ scope: 'ip:1.2.3.4', control: 'nope', value: '1', reason: 'r' });
    expect(text(m.ctx.notify.el)).toContain('invalid control');
    await click(m.el, 'Add exception');
    await answerDialog({}, false);
    await click(m.el, 'Remove');
    await answerDialog();
    expect(m.transport.callsTo('DELETE', '/exceptions/x1')).toHaveLength(1);
  });

  it('parses exception scopes', () => {
    expect(parseScope('domain:a.example')).toEqual({ kind: 'domain', name: 'a.example' });
    expect(parseScope('ip: 1.2.3.4 ')).toEqual({ kind: 'ip', addr: '1.2.3.4' });
    expect(parseScope('client:c1')).toEqual({ kind: 'client', client_id: 'c1' });
    expect(parseScope('x')).toBeNull();
  });
});
