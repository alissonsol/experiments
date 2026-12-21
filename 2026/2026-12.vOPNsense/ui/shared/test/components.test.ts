// Requirements: FLT-001, PXY-002, CFG-001, CFG-002, GUI-002, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420489e3-e8c0-4a26-ae47-f6212ca260d2
// Components: virtualised sortable/filterable table with API export,
// typed confirmation dialog, forms with ValidationIssue.path mapping, diff
// viewers, action buttons with immediate pending state and notifications.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../src/api/client';
import { actionButton, runAction } from '../src/components/action';
import { confirmDialog, formDialog } from '../src/components/dialog';
import { compareTable, diffTable, isConflicting, threeWayDiff } from '../src/components/diff';
import { exportDataset, saveBlob } from '../src/components/exporter';
import * as Form from '../src/components/form';
import { describeError, isAccepted, Notifier } from '../src/components/notify';
import { compareCells, DataTable } from '../src/components/table';
import { ApiError } from '../src/transport/Transport';
import { FakeTransport, flush } from './fixtures';

interface Row {
  id: string;
  name: string;
  size: number | null;
}

const rows = (n: number): Row[] => Array.from({ length: n }, (_, i) => ({ id: `r${i}`, name: `name-${i % 7}`, size: i % 5 === 0 ? null : i }));

afterEach(() => {
  document.body.innerHTML = '';
  vi.useRealTimers();
});

function table(selectable = false, onSel?: (k: ReadonlySet<string>) => void, exporter?: (f: string) => Promise<unknown>): DataTable<Row> {
  return new DataTable<Row>({
    label: 'Rows',
    rowKey: (r) => r.id,
    height: 280,
    rowHeight: 28,
    selectable,
    ...(onSel ? { onSelectionChange: onSel } : {}),
    ...(exporter ? { exporter, notify: new Notifier() } : {}),
    rowClass: (r) => (r.size === null ? 'unknown-size' : undefined),
    columns: [
      { id: 'name', label: 'Name', value: (r) => r.name },
      { id: 'size', label: 'Size', value: (r) => r.size },
      { id: 'static', label: 'Static', value: () => null, sortable: false },
    ],
  });
}

describe('table', () => {
  it('sorts with nulls last, toggles direction and sets aria-sort', () => {
    const t = table();
    t.setRows(rows(20));
    t.sortBy('size');
    let sizes = t.visibleRows().map((r) => r.size);
    expect(sizes.slice(0, 3)).toEqual([1, 2, 3]);
    expect(sizes.slice(-4)).toEqual([null, null, null, null]);
    t.sortBy('size');
    sizes = t.visibleRows().map((r) => r.size);
    expect(sizes[0]).toBe(19);
    expect(sizes.at(-1)).toBeNull();
    const th = t.el.querySelector('th[data-col="size"]');
    expect(th?.getAttribute('aria-sort')).toBe('descending');
    (t.el.querySelector('th[data-col="name"] button') as HTMLButtonElement).click();
    expect(t.visibleRows()[0]?.name).toBe('name-0');
    expect(t.el.querySelector('th[data-col="static"] button')).toBeNull();
    expect(compareCells('a2', 'a10', 'asc')).toBeLessThan(0);
    expect(compareCells(null, null, 'asc')).toBe(0);
  });

  it('filters case-insensitively and renders unknown cells as "—"', () => {
    const t = table();
    t.setRows(rows(20));
    t.setFilter('NAME-3');
    expect(t.visibleRows().every((r) => r.name === 'name-3')).toBe(true);
    expect(t.el.querySelector('.table-count')?.textContent).toBe(`${t.visibleRows().length} of 20 rows`);
    const input = t.el.querySelector('input[type="search"]') as HTMLInputElement;
    input.value = 'zzz';
    input.dispatchEvent(new Event('input'));
    expect(t.visibleRows()).toHaveLength(0);
    expect(t.el.textContent).toContain('No rows.');
    t.setFilter('');
    expect(t.el.querySelector('tr.row td[data-col="static"]')?.textContent).toBe('—');
    expect(t.el.querySelector('tr.unknown-size')).not.toBeNull();
  });

  it('virtualises: only the visible window is in the DOM', () => {
    const t = table();
    t.setRows(rows(10_000));
    expect(t.renderedRowCount()).toBeLessThan(40);
    const scroller = t.el.querySelector('.table-scroll') as HTMLElement;
    scroller.scrollTop = 28 * 5000;
    scroller.dispatchEvent(new Event('scroll'));
    const idx = Number(t.el.querySelector('tr.row')?.getAttribute('aria-rowindex'));
    expect(idx).toBeGreaterThan(4900);
    expect(t.el.querySelectorAll('tr.spacer')).toHaveLength(2);
  });

  it('tracks selection and drops removed rows from it', () => {
    const sel = vi.fn();
    const t = table(true, sel);
    t.setRows(rows(3));
    const box = t.el.querySelector('tr.row input[type="checkbox"]') as HTMLInputElement;
    box.checked = true;
    box.dispatchEvent(new Event('change'));
    expect([...t.selected()]).toEqual(['r0']);
    box.checked = false;
    box.dispatchEvent(new Event('change'));
    box.checked = true;
    box.dispatchEvent(new Event('change'));
    t.setRows(rows(3).slice(1));
    expect(t.selected().size).toBe(0);
    expect(sel).toHaveBeenCalledTimes(4);
  });

  it('exports through the API exporter with a pending state', async () => {
    let resolve!: () => void;
    const exporter = vi.fn(() => new Promise<void>((r) => (resolve = r)));
    const t = table(false, undefined, exporter);
    const btn = [...t.el.querySelectorAll('button')].find((b) => b.textContent === 'Export CSV') as HTMLButtonElement;
    btn.click();
    expect(btn.getAttribute('aria-busy')).toBe('true');
    expect(exporter).toHaveBeenCalledWith('csv');
    resolve();
    await flush();
    expect(btn.getAttribute('aria-busy')).toBeNull();
  });
});

describe('dialogs', () => {
  it('typed confirmation keeps OK disabled until the phrase matches', async () => {
    const p = confirmDialog({ title: 'Purge', message: 'all', phrase: 'PURGE', danger: true });
    const input = document.querySelector('input[name="confirmation"]') as HTMLInputElement;
    const ok = document.querySelector('button[type="submit"]') as HTMLButtonElement;
    expect(ok.disabled).toBe(true);
    input.value = 'purge';
    input.dispatchEvent(new Event('input'));
    expect(ok.disabled).toBe(true);
    (document.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit'));
    expect(document.querySelector('.overlay')).not.toBeNull();
    input.value = 'PURGE';
    input.dispatchEvent(new Event('input'));
    expect(ok.disabled).toBe(false);
    (document.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit'));
    await expect(p).resolves.toBe(true);
    expect(document.querySelector('.overlay')).toBeNull();
  });

  it('cancels with the button or Escape and returns field values', async () => {
    const p1 = confirmDialog({ title: 'x' });
    (document.querySelector('button[type="button"]') as HTMLButtonElement).click();
    await expect(p1).resolves.toBe(false);
    const p2 = confirmDialog({ title: 'y' });
    (document.querySelector('form') as HTMLFormElement).dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await expect(p2).resolves.toBe(false);
    const p3 = formDialog({
      title: 'z',
      fields: [
        { name: 'a', label: 'A', required: true },
        { name: 'b', label: 'B', type: 'checkbox', value: 'true' },
        { name: 'c', label: 'C', type: 'textarea', value: 'text' },
      ],
    });
    const ok = document.querySelector('button[type="submit"]') as HTMLButtonElement;
    expect(ok.disabled).toBe(true);
    const a = document.querySelector('input[name="a"]') as HTMLInputElement;
    a.value = 'v';
    a.dispatchEvent(new Event('input'));
    expect(ok.disabled).toBe(false);
    (document.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit'));
    await expect(p3).resolves.toEqual({ a: 'v', b: 'true', c: 'text' });
  });

  it('enforces a minimum length on non-empty values and explains it', async () => {
    const p = formDialog({ title: 'pw', fields: [{ name: 'pw', label: 'Passphrase', type: 'password', minLength: 12 }] });
    const ok = document.querySelector('button[type="submit"]') as HTMLButtonElement;
    const pw = document.querySelector('input[name="pw"]') as HTMLInputElement;
    const hint = document.getElementById(pw.getAttribute('aria-describedby') ?? '') as HTMLElement;
    expect(ok.disabled).toBe(false);
    pw.value = 'short';
    pw.dispatchEvent(new Event('input'));
    expect(ok.disabled).toBe(true);
    expect(hint.textContent).toBe('At least 12 characters.');
    expect(pw.getAttribute('aria-invalid')).toBe('true');
    pw.value = 'twelve chars';
    pw.dispatchEvent(new Event('input'));
    expect(ok.disabled).toBe(false);
    expect(hint.textContent).toBe('');
    (document.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit'));
    await expect(p).resolves.toEqual({ pw: 'twelve chars' });
  });
});

describe('forms', () => {
  it('reads paths and builds merge patches', () => {
    expect(Form.splitPath('vlans[1].net.dhcp4')).toEqual(['vlans', '1', 'net', 'dhcp4']);
    expect(Form.normalizePath('a[0].b')).toBe('a.0.b');
    expect(Form.getPath({ a: [{ b: 2 }] }, 'a[0].b')).toBe(2);
    expect(Form.getPath({ a: 1 }, 'a.b')).toBeUndefined();
    expect(Form.mergePatchFor('dns.mode', 'forward')).toEqual({ dns: { mode: 'forward' } });
    expect(Form.mergePatches({ a: { b: 1, c: [1] } }, { a: { d: 2, c: [2] }, e: null })).toEqual({ a: { b: 1, d: 2, c: [2] }, e: null });
  });

  it('maps ValidationIssue.path to the most specific field', () => {
    const issues = [
      { path: 'vlans[1].net.dhcp4.pool_start', severity: 'error' as const, message: 'outside subnet', req: 'NET-006' },
      { path: 'dns.mode', severity: 'warning' as const, message: 'w', req: 'NET-008' },
      { path: 'cache', severity: 'error' as const, message: 'c', req: 'CACHE-005' },
    ];
    const m = Form.mapIssues(issues, ['vlans', 'vlans.1.net', 'dns.mode', 'dns.modes']);
    expect(m.byField.get('vlans.1.net')?.[0]?.message).toBe('outside subnet');
    expect(m.byField.get('dns.mode')).toHaveLength(1);
    expect(m.byField.has('dns.modes')).toBe(false);
    expect(m.unmapped.map((i) => i.path)).toEqual(['cache']);
  });

  it('parses and formats every field kind', () => {
    const f = (kind: Form.FieldKind): Form.FieldDef => ({ path: 'p', label: 'P', kind });
    expect(Form.parseFieldInput(f('bool'), true)).toEqual({ ok: true, value: true });
    expect(Form.parseFieldInput(f('text'), ' a ')).toEqual({ ok: true, value: 'a' });
    expect(Form.parseFieldInput(f('optional-text'), '')).toEqual({ ok: true, value: null });
    expect(Form.parseFieldInput(f('number'), '5')).toEqual({ ok: true, value: 5 });
    expect(Form.parseFieldInput(f('number'), '')).toMatchObject({ ok: false });
    expect(Form.parseFieldInput(f('optional-number'), '')).toEqual({ ok: true, value: null });
    expect(Form.parseFieldInput(f('bytes'), '1.5')).toMatchObject({ ok: false });
    const gib = { ...f('bytes'), byteUnit: 'GiB' as const };
    for (const bytes of [0, 1, 22.5 * 2 ** 30, 40 * 2 ** 30, 29_919_776 * 1024]) {
      expect(Form.parseFieldInput(gib, Form.inputText(gib, bytes))).toEqual({ ok: true, value: bytes });
    }
    expect(Form.parseFieldInput(gib, '22.1')).toMatchObject({ ok: false });
    expect(Form.parseFieldInput(f('optional-bytes'), '7')).toEqual({ ok: true, value: 7 });
    for (const kind of ['number', 'optional-number', 'bytes', 'optional-bytes'] as const) {
      for (const bad of ['1.5', '-1', 'x', '1e400', '9007199254740993']) expect(Form.parseFieldInput(f(kind), bad), `${kind} ${bad}`).toMatchObject({ ok: false });
      expect(Form.parseFieldInput(f(kind), '0')).toEqual({ ok: true, value: 0 });
    }
    expect(Form.parseFieldInput(f('list'), 'a, b\nc')).toEqual({ ok: true, value: ['a', 'b', 'c'] });
    expect(Form.parseFieldInput(f('json'), '{"a":1}')).toEqual({ ok: true, value: { a: 1 } });
    expect(Form.parseFieldInput(f('json'), '')).toEqual({ ok: true, value: null });
    expect(Form.parseFieldInput(f('json'), '{')).toMatchObject({ ok: false });
    expect(Form.formatFieldValue(f('bool'), true)).toBe('yes');
    expect(Form.formatFieldValue(f('bool'), 'x')).toBeNull();
    expect(Form.formatFieldValue(f('text'), undefined)).toBeNull();
    expect(Form.formatFieldValue(f('bytes'), 1024)).toBe('1.00 KiB (1024 B)');
    expect(Form.formatFieldValue(f('optional-bytes'), null)).toBe('not set');
    expect(Form.formatFieldValue(f('bytes'), 'x')).toBeNull();
    expect(Form.formatFieldValue(f('list'), [])).toBe('(empty)');
    expect(Form.formatFieldValue(f('list'), ['a'])).toBe('a');
    expect(Form.formatFieldValue(f('list'), 1)).toBeNull();
    expect(Form.formatFieldValue(f('json'), { a: 1 })).toBe('{"a":1}');
    expect(Form.formatFieldValue(f('optional-text'), null)).toBe('not set');
    expect(Form.inputText(f('list'), ['a', 'b'])).toBe('a\nb');
    expect(Form.inputText(f('list'), 'x')).toBe('');
    expect(Form.inputText(f('json'), [1])).toBe('[\n  1\n]');
    expect(Form.inputText(f('text'), null)).toBe('');
  });

  it('renders inputs with mapped issues and reports parsed changes', () => {
    const onChange = vi.fn();
    const issue = { path: 'p', severity: 'error' as const, message: 'bad', req: 'CFG-001' };
    const num = Form.fieldInput({ path: 'p', label: 'P', kind: 'number' }, 3, [issue], onChange);
    const input = num.querySelector('input') as HTMLInputElement;
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(num.textContent).toContain('bad (CFG-001)');
    input.value = 'x';
    input.dispatchEvent(new Event('change'));
    expect(num.textContent).toContain('a number is required');
    input.value = '4';
    input.dispatchEvent(new Event('change'));
    expect(onChange).toHaveBeenCalledWith(4);
    const bool = Form.fieldInput({ path: 'b', label: 'B', kind: 'bool' }, true, [], onChange);
    const cb = bool.querySelector('input') as HTMLInputElement;
    cb.checked = false;
    cb.dispatchEvent(new Event('change'));
    expect(onChange).toHaveBeenLastCalledWith(false);
    const sel = Form.fieldInput({ path: 's', label: 'S', kind: 'select', options: ['a', 'b'], help: 'h' }, 'b', [], onChange);
    const s = sel.querySelector('select') as HTMLSelectElement;
    s.value = 'a';
    s.dispatchEvent(new Event('change'));
    expect(onChange).toHaveBeenLastCalledWith('a');
    const ta = Form.fieldInput({ path: 'j', label: 'J', kind: 'json' }, { a: 1 }, [], onChange).querySelector('textarea') as HTMLTextAreaElement;
    ta.value = '[1]';
    ta.dispatchEvent(new Event('change'));
    expect(onChange).toHaveBeenLastCalledWith([1]);
    expect(Form.fieldInput({ path: 'l', label: 'L', kind: 'list' }, ['x'], [], onChange).querySelector('textarea')?.getAttribute('rows')).toBe('3');
    expect((Form.fieldInput({ path: 't', label: 'T', kind: 'text', readonly: true }, 'v', [], onChange).querySelector('input') as HTMLInputElement).disabled).toBe(true);
  });
});

describe('diff viewers', () => {
  it('highlights changed rows and three-way conflicts', () => {
    const c = compareTable([
      { label: 'A', path: 'a', current: '1', proposed: '2' },
      { label: 'B', path: 'b', current: null, proposed: null },
    ]);
    expect(c.querySelectorAll('tr.changed')).toHaveLength(1);
    expect(c.textContent).toContain('—');
    expect(diffTable([]).textContent).toBe('No differences.');
    expect(diffTable([{ path: 'x', before: null, after: '1' }]).querySelector('td.add')?.textContent).toBe('1');
    const both = { path: 'p', base: '1', ours: '2', theirs: '3' };
    expect(isConflicting(both)).toBe(true);
    expect(isConflicting({ path: 'p', base: '1', ours: '1', theirs: '3' })).toBe(false);
    const t = threeWayDiff([both, { path: 'q', base: null, ours: null, theirs: '1' }]);
    expect(t.querySelectorAll('tr.conflict')).toHaveLength(1);
    expect(t.textContent).toContain('Your draft');
  });
});

describe('actions and notifications', () => {
  it('sets the pending state before awaiting and reports accepted operations', async () => {
    vi.useFakeTimers();
    const notify = new Notifier(100);
    let resolve!: (v: unknown) => void;
    const btn = actionButton({ label: 'Start', notify, run: () => new Promise((r) => (resolve = r)), onDone: vi.fn() });
    btn.click();
    expect(btn.disabled).toBe(true);
    expect(btn.classList.contains('pending')).toBe(true);
    expect(btn.textContent).toBe('Start…');
    btn.click();
    resolve({ operation_id: 'op-1' });
    await flush();
    expect(btn.disabled).toBe(false);
    expect(notify.el.textContent).toContain('accepted as operation op-1');
    vi.advanceTimersByTime(200);
    expect(notify.el.textContent).toBe('');
  });

  it('handles cancelled confirmation and errors', async () => {
    const notify = new Notifier();
    const run = vi.fn(async () => {
      throw new ApiError(422, { code: 'validation_failed', message: 'invalid', request_id: null, issues: [{ path: 'a', severity: 'error', message: 'm', req: 'r' }], conflict: null, operation_id: 'op-9' });
    });
    const btn = document.createElement('button');
    await runAction(btn, { label: 'X', run, confirm: async () => false });
    expect(run).not.toHaveBeenCalled();
    await runAction(btn, { label: 'X', run, notify });
    expect(notify.el.textContent).toContain('invalid: a: m');
    expect(notify.el.textContent).toContain('op-9');
    await runAction(btn, { label: 'X', run, onError: () => true });
    await runAction(btn, { label: 'X', run: async () => { throw new Error('plain'); } });
    expect(btn.title).toBe('plain');
    expect(describeError('s')).toBe('s');
    expect(isAccepted({ operation_id: 'x' })).toBe(true);
    expect(isAccepted(null)).toBe(false);
    notify.success('ok');
    (notify.el.querySelector('button') as HTMLButtonElement).click();
  });
});

describe('export', () => {
  it('starts an export operation, polls and downloads through the transport', async () => {
    let n = 0;
    const t = new FakeTransport({
      'GET /telemetry/exports/:id': () => (++n < 2 ? { operation_id: 'op-x', ready: false, size: null, rows: null, download: null } : { operation_id: 'op-x', ready: true, size: 4, rows: 1, download: '/api/v1/telemetry/exports/op-x/file' }),
    });
    const save = vi.fn();
    const st = await exportDataset(new ApiClient(t), 'security_events', 'csv', { save, pollMs: 0, from: 1 });
    expect(st.ready).toBe(true);
    expect(t.callsTo('POST', '/telemetry/export')[0]?.body).toEqual({ dataset: 'security_events', format: 'csv', from: 1, to: null });
    expect(t.downloads).toEqual(['/telemetry/exports/op-x/file']);
    expect(save).toHaveBeenCalledWith(expect.any(Blob), 'security_events.csv');
    const never = new FakeTransport({ 'GET /telemetry/exports/:id': { operation_id: 'o', ready: false, size: null, rows: null, download: null } });
    await expect(exportDataset(new ApiClient(never), 'audit', 'jsonl', { pollMs: 0, maxPolls: 2 })).rejects.toThrow('did not complete');
  });

  it('saves a blob through a temporary link', () => {
    vi.useFakeTimers();
    const create = vi.fn(() => 'blob:x');
    const revoke = vi.fn();
    Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    saveBlob(new Blob(['a']), 'f.csv');
    vi.advanceTimersByTime(2000);
    expect(click).toHaveBeenCalled();
    expect(revoke).toHaveBeenCalledWith('blob:x');
    click.mockRestore();
  });
});
