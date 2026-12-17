// Requirements: CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428bc09f-b0a5-409f-8ca1-947a71ef5f35
// Diff viewers: current vs proposed values, the plan diff, and the
// three-way diff shown on a 409 conflict so that nothing is silently
// overwritten.
import { h } from '../dom';
import type { ConfigDiff, DiffEntry } from '../generated/index';
import { val } from './value';

/** One row of a current-vs-proposed table. */
export interface CompareRow {
  readonly label: string;
  readonly path: string;
  readonly current: string | null;
  readonly proposed: string | null;
}

function text(v: string | null): HTMLElement {
  return v === null ? val(null, 'absent') : h('code', null, v);
}

/** Current vs proposed (changed rows are highlighted). */
export function compareTable(rows: readonly CompareRow[]): HTMLTableElement {
  return h(
    'table',
    { class: 'compare' },
    h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Setting'), h('th', { scope: 'col' }, 'Current'), h('th', { scope: 'col' }, 'Proposed'))),
    h(
      'tbody',
      null,
      rows.map((r) =>
        h(
          'tr',
          { class: r.current !== r.proposed ? 'changed' : undefined, dataset: { path: r.path } },
          h('th', { scope: 'row' }, r.label),
          h('td', null, text(r.current)),
          h('td', null, text(r.proposed)),
        ),
      ),
    ),
  );
}

/** Two-way diff of a plan. */
export function diffTable(entries: readonly ConfigDiff[]): HTMLElement {
  if (entries.length === 0) return h('p', { class: 'muted' }, 'No differences.');
  return h(
    'table',
    { class: 'diff' },
    h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Path'), h('th', { scope: 'col' }, 'Before'), h('th', { scope: 'col' }, 'After'))),
    h(
      'tbody',
      null,
      entries.map((e) =>
        h('tr', null, h('td', null, h('code', null, e.path)), h('td', { class: 'del' }, text(e.before)), h('td', { class: 'add' }, text(e.after))),
      ),
    ),
  );
}

/** True when the draft and the applied revision changed the same field differently. */
export function isConflicting(e: DiffEntry): boolean {
  return e.ours !== e.theirs && e.ours !== e.base && e.theirs !== e.base;
}

/** Three-way diff (base / your draft / currently applied). */
export function threeWayDiff(entries: readonly DiffEntry[], current = 'Currently applied'): HTMLElement {
  return h(
    'table',
    { class: 'diff three-way' },
    h(
      'thead',
      null,
      h(
        'tr',
        null,
        h('th', { scope: 'col' }, 'Path'),
        h('th', { scope: 'col' }, 'Base'),
        h('th', { scope: 'col' }, 'Your draft'),
        h('th', { scope: 'col' }, current),
      ),
    ),
    h(
      'tbody',
      null,
      entries.map((e) =>
        h(
          'tr',
          { class: isConflicting(e) ? 'conflict' : undefined },
          h('td', null, h('code', null, e.path)),
          h('td', null, text(e.base)),
          h('td', null, text(e.ours)),
          h('td', null, text(e.theirs)),
        ),
      ),
    ),
  );
}
