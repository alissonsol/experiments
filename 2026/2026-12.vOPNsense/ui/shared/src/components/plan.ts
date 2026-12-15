// Requirements: CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42080302-ad29-4c97-ab68-c43a9cecf7dd
// Plan steps with their impact, expected interruption and privilege, shown
// before a change is applied (CFG-001: the expected operational impact is
// presented before applying).
import { val } from './value';
import { h } from '../dom';
import { fmtDuration, humanize } from '../format';
import type { PlanStep } from '../generated/index';

/** A table of plan steps (one row per step, classed by impact). */
export function planStepsTable(steps: readonly PlanStep[]): HTMLElement {
  return h(
    'table',
    { class: 'data' },
    h(
      'thead',
      null,
      h('tr', null, ['Step', 'Description', 'Impact', 'Expected interruption', 'Privileged'].map((c) => h('th', { scope: 'col' }, c))),
    ),
    h(
      'tbody',
      null,
      steps.map((s) =>
        h(
          'tr',
          { class: `impact-${s.impact}` },
          h('td', null, s.name),
          h('td', null, s.description),
          h('td', null, h('span', { class: `badge badge-impact-${s.impact}` }, humanize(s.impact))),
          h('td', null, val(s.expected_interruption_ms === null ? null : fmtDuration(s.expected_interruption_ms), 'none stated')),
          h('td', null, s.privileged ? 'yes' : 'no'),
        ),
      ),
    ),
  );
}
