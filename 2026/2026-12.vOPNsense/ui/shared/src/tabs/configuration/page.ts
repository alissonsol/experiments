// Requirements: CFG-001, CFG-002
// A configuration page: current vs proposed values, editable fields with
// validation issues mapped from `ValidationIssue.path`, Validate / Plan
// (impact) / Apply / Discard, the 409 three-way conflict, and the
// revision history.
import { actionButton } from '../../components/action';
import { confirmDialog } from '../../components/dialog';
import { compareTable, diffTable, threeWayDiff } from '../../components/diff';
import { fieldInput, formatFieldValue, getPath, mapIssues, type FieldDef } from '../../components/form';
import { val } from '../../components/value';
import { h, type Child } from '../../dom';
import { fmtDuration, fmtTs, humanize } from '../../format';
import type { Plan } from '../../generated/index';
import { panel, reactive, toolbar, type ViewContext } from '../../view';
import { APPLY_PHRASE } from './session';

/** Plan steps with impact (CFG-001: impact before apply). */
export function planView(plan: Plan): HTMLElement {
  return h(
    'div',
    { class: 'plan' },
    h(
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
        plan.steps.map((s) =>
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
    ),
    h('h3', null, 'Changes'),
    diffTable(plan.diff),
  );
}

/** Confirmation of a plan: typed for disruptive plans. */
export async function confirmPlan(plan: Plan, disruptive: boolean): Promise<string | null | false> {
  const summary = plan.steps
    .filter((s) => s.impact !== 'none')
    .map((s) => `${s.name}: ${humanize(s.impact)}`)
    .join('; ');
  const ok = await confirmDialog({
    title: disruptive ? 'Apply disruptive change' : 'Apply configuration',
    message: h('p', null, summary || 'No interruption expected.'),
    ...(disruptive ? { phrase: APPLY_PHRASE, danger: true } : {}),
    okLabel: 'Apply',
  });
  if (!ok) return false;
  return disruptive ? APPLY_PHRASE : null;
}

/** The revision history panel. */
export function revisionHistory(ctx: ViewContext): HTMLElement {
  return panel(
    'Revision history',
    reactive(ctx.scope, () => {
      const t = ctx.config.revisions.get();
      if (t.value === null) return val(null, t.error ?? 'not loaded');
      return h(
        'table',
        { class: 'data' },
        h('thead', null, h('tr', null, ['Revision', 'Status', 'Author', 'Created', 'Applied', 'Summary'].map((c) => h('th', { scope: 'col' }, c)))),
        h(
          'tbody',
          null,
          [...t.value.revisions]
            .sort((a, b) => b.id - a.id)
            .map((r) =>
              h(
                'tr',
                null,
                h('td', null, String(r.id)),
                h('td', null, r.status),
                h('td', null, r.author),
                h('td', null, val(fmtTs(r.created_at))),
                h('td', null, val(fmtTs(r.applied_at), 'not applied')),
                h('td', null, r.summary),
              ),
            ),
        ),
      );
    }),
  );
}

/** Options of a configuration page. */
export interface ConfigPageOptions {
  readonly title: string;
  readonly fields: readonly FieldDef[];
  /** Operational panels shown below the editor. */
  readonly extras?: (ctx: ViewContext) => Child;
  readonly intro?: string;
  /** Hide the revision history (wizard steps). */
  readonly compact?: boolean;
}

/** The editor part: compare table, fields, actions, plan and conflict. */
export function configEditor(ctx: ViewContext, fields: readonly FieldDef[], compact = false): HTMLElement {
  const cs = ctx.config;
  const paths = fields.map((f) => f.path);
  const editor = reactive(ctx.scope, () => {
    const applied = cs.applied.get();
    const draft = cs.draft.get();
    const issues = cs.issues.get();
    const current = applied.value?.config;
    const proposed = draft?.config ?? current;
    const mapped = mapIssues(issues, paths);
    const rows = fields.map((f) => ({
      label: f.label,
      path: f.path,
      current: current === undefined ? null : formatFieldValue(f, getPath(current, f.path)),
      proposed: proposed === undefined ? null : formatFieldValue(f, getPath(proposed, f.path)),
    }));
    const inputs = fields.map((f) =>
      fieldInput(f, proposed === undefined ? undefined : getPath(proposed, f.path), mapped.byField.get(f.path) ?? [], (v) => {
        cs.edit(f.path, v).catch((e: unknown) => ctx.notify.error(e));
      }),
    );
    const sectionIssues = issues.filter((i) => mapped.unmapped.includes(i));
    return [
      applied.value === null ? h('p', { class: 'muted' }, 'Applied configuration: ', val(null, applied.error ?? 'not loaded')) : null,
      draft ? h('p', { class: 'draft-note' }, `Editing draft revision ${draft.id} (based on ${draft.base ?? 'empty configuration'}, ${draft.status}).`) : null,
      compareTable(rows),
      h('form', { class: 'config-form', onsubmit: (e: Event) => e.preventDefault() }, inputs),
      sectionIssues.length
        ? h(
            'div',
            { class: 'issues', role: 'alert' },
            h('h3', null, 'Other validation issues'),
            h('ul', null, sectionIssues.map((i) => h('li', { class: `issue issue-${i.severity}` }, `${i.path}: ${i.message} (${i.req})`))),
          )
        : null,
    ];
  });
  const actions = toolbar(
    actionButton({
      label: 'Validate',
      notify: ctx.notify,
      run: () => cs.validate(),
      onDone: (valid) => (valid ? ctx.notify.success('Validation passed.') : ctx.notify.info('Validation found issues.')),
    }),
    actionButton({ label: 'Plan', notify: ctx.notify, run: () => cs.makePlan() }),
    actionButton({ label: 'Apply', kind: 'primary', notify: ctx.notify, run: () => cs.apply(confirmPlan) }),
    actionButton({
      label: 'Discard',
      kind: 'danger',
      notify: ctx.notify,
      confirm: () => confirmDialog({ title: 'Discard draft', message: 'All proposed changes of this draft are discarded.', okLabel: 'Discard', danger: true }),
      run: () => cs.discard(),
    }),
  );
  const planBox = reactive(ctx.scope, () => {
    const p = cs.plan.get();
    return p ? panel('Plan and impact', planView(p)) : null;
  });
  const conflictBox = reactive(ctx.scope, () => {
    const c = cs.conflict.get();
    if (!c) return null;
    return h(
      'section',
      { class: 'panel conflict', role: 'alert' },
      h('h2', null, 'Conflict: another change was applied'),
      h('p', null, `Your draft is based on revision ${c.base_revision}; revision ${c.current_revision} is now applied. Nothing was overwritten. Review the differences:`),
      threeWayDiff(c.diff),
      toolbar(
        actionButton({ label: 'Rebase my draft on the current revision', notify: ctx.notify, run: () => cs.rebase() }),
        actionButton({ label: 'Discard my draft', kind: 'danger', notify: ctx.notify, run: () => cs.discard() }),
      ),
    );
  });
  return h('div', { class: 'config-editor' }, editor, actions, conflictBox, planBox, compact ? null : revisionHistory(ctx));
}

/** A complete configuration page. */
export function configPage(ctx: ViewContext, opts: ConfigPageOptions): HTMLElement {
  let first = true;
  ctx.scope.effect(() => {
    ctx.store.topics.config.get();
    const report = first;
    first = false;
    void ctx.config.load().catch((e: unknown) => {
      if (report) ctx.notify.error(e);
    });
  });
  return h(
    'div',
    { class: 'config-page' },
    h('h1', null, opts.title),
    opts.intro ? h('p', null, opts.intro) : null,
    opts.fields.length ? configEditor(ctx, opts.fields, opts.compact) : null,
    opts.extras ? opts.extras(ctx) : null,
  );
}
