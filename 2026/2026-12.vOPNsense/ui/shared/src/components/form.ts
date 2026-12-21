// Requirements: CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42aa397c-172f-480f-b1b0-1145d7d5ed44
// Configuration form fields bound to paths of `DesiredConfig`, RFC 7396
// merge patches built from those paths, and mapping of
// `ValidationIssue.path` (e.g. `vlans[1].net.dhcp4.pool_start`) to the field
// that displays it.
import { h } from '../dom';
import { fmtBytes } from '../format';
import type { ValidationIssue } from '../generated/index';

/** Kind of input. */
export type FieldKind = 'text' | 'optional-text' | 'number' | 'optional-number' | 'bool' | 'select' | 'bytes' | 'optional-bytes' | 'list' | 'json';

/** A configuration field. */
export interface FieldDef {
  readonly path: string;
  readonly label: string;
  readonly kind: FieldKind;
  readonly options?: readonly string[];
  readonly help?: string;
  readonly readonly?: boolean;
  /** Edit byte counts in this unit while preserving whole bytes on the wire. */
  readonly byteUnit?: 'GiB';
}

const GIB = 2 ** 30;

/** Splits a field or issue path into keys (`a[1].b` → `a`, `1`, `b`). */
export function splitPath(path: string): string[] {
  return path
    .replace(/\[(\d+)\]/g, '.$1')
    .split('.')
    .filter((p) => p !== '');
}

/** Normalised dotted path. */
export function normalizePath(path: string): string {
  return splitPath(path).join('.');
}

/** Reads the value at a path (undefined when absent). */
export function getPath(obj: unknown, path: string): unknown {
  let cur: unknown = obj;
  for (const k of splitPath(path)) {
    if (cur === null || typeof cur !== 'object') return undefined;
    cur = (cur as Record<string, unknown>)[k];
  }
  return cur;
}

/** RFC 7396 merge patch that sets `path` to `value` (arrays are replaced whole). */
export function mergePatchFor(path: string, value: unknown): Record<string, unknown> {
  const keys = splitPath(path);
  const root: Record<string, unknown> = {};
  let cur = root;
  keys.forEach((k, i) => {
    if (i === keys.length - 1) cur[k] = value;
    else {
      const next: Record<string, unknown> = {};
      cur[k] = next;
      cur = next;
    }
  });
  return root;
}

/** Deep-merges merge patches (later wins). */
export function mergePatches(a: Record<string, unknown>, b: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...a };
  for (const [k, v] of Object.entries(b)) {
    const prev = out[k];
    out[k] =
      v !== null && typeof v === 'object' && !Array.isArray(v) && prev !== null && typeof prev === 'object' && !Array.isArray(prev)
        ? mergePatches(prev as Record<string, unknown>, v as Record<string, unknown>)
        : v;
  }
  return out;
}

/** Issues grouped by the field whose path is the longest prefix of theirs. */
export interface IssueMap {
  readonly byField: ReadonlyMap<string, readonly ValidationIssue[]>;
  readonly unmapped: readonly ValidationIssue[];
}

/** Maps validation issues to fields. */
export function mapIssues(issues: readonly ValidationIssue[], fieldPaths: readonly string[]): IssueMap {
  const byField = new Map<string, ValidationIssue[]>();
  const unmapped: ValidationIssue[] = [];
  const norm = fieldPaths.map((p) => ({ p, n: normalizePath(p) }));
  for (const issue of issues) {
    const ip = normalizePath(issue.path);
    let best: { p: string; n: string } | undefined;
    for (const f of norm) {
      if ((ip === f.n || ip.startsWith(`${f.n}.`)) && (!best || f.n.length > best.n.length)) best = f;
    }
    if (best) byField.set(best.p, [...(byField.get(best.p) ?? []), issue]);
    else unmapped.push(issue);
  }
  return { byField, unmapped };
}

/** Display text of a field value (`null` = unknown/absent). */
export function formatFieldValue(def: FieldDef, v: unknown): string | null {
  if (v === undefined) return null;
  switch (def.kind) {
    case 'bool':
      return typeof v === 'boolean' ? (v ? 'yes' : 'no') : null;
    case 'bytes':
    case 'optional-bytes':
      return v === null ? 'not set' : typeof v === 'number' ? `${fmtBytes(v)} (${v} B)` : null;
    case 'list':
      return Array.isArray(v) ? (v.length ? v.join(', ') : '(empty)') : null;
    case 'json':
      return JSON.stringify(v);
    default:
      return v === null ? 'not set' : String(v);
  }
}

/** Raw input text of a value for editing. */
export function inputText(def: FieldDef, v: unknown): string {
  if (v === undefined || v === null) return '';
  if (def.byteUnit === 'GiB' && typeof v === 'number') return String(v / GIB);
  if (def.kind === 'list') return Array.isArray(v) ? v.join('\n') : '';
  if (def.kind === 'json') return JSON.stringify(v, null, 2);
  return String(v);
}

/** Result of parsing an input. */
export type Parsed = { ok: true; value: unknown } | { ok: false; error: string };

/** Parses an input into the JSON value of the field. */
export function parseFieldInput(def: FieldDef, raw: string | boolean): Parsed {
  if (def.kind === 'bool') return { ok: true, value: Boolean(raw) };
  const s = String(raw).trim();
  switch (def.kind) {
    case 'text':
    case 'select':
      return { ok: true, value: s };
    case 'optional-text':
      return { ok: true, value: s === '' ? null : s };
    case 'number':
    case 'bytes':
    case 'optional-number':
    case 'optional-bytes': {
      if (s === '' && def.kind.startsWith('optional')) return { ok: true, value: null };
      const n = Number(s) * (def.byteUnit === 'GiB' ? GIB : 1);
      if (s === '' || !Number.isFinite(n)) return { ok: false, error: 'a number is required' };
      // Every number of `DesiredConfig` is an unsigned integer.
      if (!Number.isSafeInteger(n) || n < 0) {
        if (def.byteUnit === 'GiB') return { ok: false, error: 'Use a nonnegative GiB value that converts to a whole number of bytes.' };
        return { ok: false, error: def.kind.endsWith('bytes') ? 'a whole number of bytes is required' : 'a whole number, 0 or more, is required' };
      }
      return { ok: true, value: n };
    }
    case 'list':
      return { ok: true, value: s.split(/[\n,]/).map((x) => x.trim()).filter((x) => x !== '') };
    case 'json':
      try {
        return { ok: true, value: JSON.parse(s === '' ? 'null' : s) };
      } catch (e) {
        return { ok: false, error: `invalid JSON: ${e instanceof Error ? e.message : String(e)}` };
      }
  }
}

let fieldSeq = 0;

/** Renders an editable field with its issues; `onChange` gets parsed values. */
export function fieldInput(
  def: FieldDef,
  value: unknown,
  issues: readonly ValidationIssue[],
  onChange: (value: unknown) => void,
): HTMLElement {
  const id = `f-${++fieldSeq}`;
  const errId = `${id}-err`;
  const error = h('div', { class: 'field-error', id: errId, role: 'alert' });
  const showIssues = (local?: string): void => {
    error.textContent = '';
    if (local) error.appendChild(h('div', null, local));
    for (const i of issues) error.appendChild(h('div', { class: `issue issue-${i.severity}` }, `${i.message} (${i.req})`));
  };
  const commit = (raw: string | boolean): void => {
    const p = parseFieldInput(def, raw);
    if (p.ok) {
      showIssues();
      onChange(p.value);
    } else showIssues(p.error);
  };
  const common = {
    id,
    disabled: def.readonly === true,
    'aria-invalid': issues.some((i) => i.severity === 'error') ? 'true' : undefined,
    'aria-describedby': errId,
    dataset: { path: def.path },
  };
  let input: HTMLElement;
  if (def.kind === 'bool') {
    input = h('input', { ...common, type: 'checkbox', checked: value === true, onchange: (e: Event) => commit((e.target as HTMLInputElement).checked) });
  } else if (def.kind === 'select') {
    const sel = h(
      'select',
      { ...common, onchange: (e: Event) => commit((e.target as HTMLSelectElement).value) },
      (def.options ?? []).map((o) => h('option', { value: o, selected: o === value }, o)),
    );
    input = sel;
  } else if (def.kind === 'json' || def.kind === 'list') {
    const ta = h('textarea', { ...common, rows: def.kind === 'json' ? 6 : 3, onchange: (e: Event) => commit((e.target as HTMLTextAreaElement).value) });
    ta.value = inputText(def, value);
    input = ta;
  } else {
    const inp = h('input', {
      ...common,
      type: def.kind.includes('number') || def.kind.includes('bytes') ? 'number' : 'text',
      step: def.byteUnit === 'GiB' ? 'any' : undefined,
      onchange: (e: Event) => commit((e.target as HTMLInputElement).value),
    });
    inp.value = inputText(def, value);
    input = inp;
  }
  showIssues();
  return h(
    'div',
    { class: `field${issues.length ? ' has-issues' : ''}` },
    h('label', { for: id }, def.byteUnit ? `${def.label} (${def.byteUnit})` : def.label),
    input,
    def.help ? h('div', { class: 'help' }, def.help) : null,
    error,
  );
}
