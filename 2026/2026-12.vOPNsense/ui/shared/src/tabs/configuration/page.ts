// Requirements: CFG-001, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425dd2e2-1a60-49ae-a032-7e1a5b44d071
// A configuration page: current vs proposed values, editable fields with
// validation issues mapped from `ValidationIssue.path`, Validate / Plan
// (impact) / Apply / Discard, the 409 three-way conflict, and the
// revision history.
import { actionButton } from '../../components/action';
import { activationWarnings, advisoryList } from '../../components/advisories';
import { confirmDialog } from '../../components/dialog';
import { compareTable, diffTable, threeWayDiff } from '../../components/diff';
import { planStepsTable } from '../../components/plan';
import { fieldInput, formatFieldValue, getPath, mapIssues, normalizePath, type FieldDef } from '../../components/form';
import { val } from '../../components/value';
import { h, type Child } from '../../dom';
import { fmtTs, humanize } from '../../format';
import type { HostAdvisory, Plan, ValidationIssue } from '../../generated/index';
import type { ReadonlySignal } from '../../store/signal';
import { panel, reactive, reactiveForm, steady, toolbar, type ViewContext } from '../../view';
import { APPLY_PHRASE } from './session';

/** A routine Apply only moves NICs when their stable identities change. */
function roleChangeWarnings(plan: Plan): HTMLElement | null {
  if (!plan.host_access?.length || !plan.diff.some((d) => /^interfaces\.(wan|lan)(\.(pci_path|perm_mac))?$/.test(d.path))) return null;
  return h('div', { class: 'activation-advisories' },
    h('h3', null, 'Host access after changing interfaces'),
    advisoryList(plan.host_access, [], 'apply'),
    plan.host_access.some((a) => a.ack_required)
      ? h('p', { class: 'note' }, 'Use a local console or independent connection. After Apply, open Pending approvals to review the request and type APPROVE.')
      : null,
  );
}

/** Setup passes its prerequisites, even if empty, because activation takes
 * over both NICs even when a reactivation has an empty configuration diff. */
export function planView(plan: Plan, prerequisites?: readonly HostAdvisory[]): HTMLElement {
  const warnings = prerequisites === undefined ? roleChangeWarnings(plan) : activationWarnings(plan.host_access, prerequisites);
  return h('div', { class: 'plan' }, warnings, planStepsTable(plan.steps), h('h3', null, 'Changes'), diffTable(plan.diff));
}

/** Confirmation of a plan: typed for disruptive plans. */
export async function confirmPlan(plan: Plan, disruptive: boolean): Promise<string | null | false> {
  const summary = plan.steps
    .filter((s) => s.impact !== 'none')
    .map((s) => `${s.name}: ${humanize(s.impact)}`)
    .join('; ');
  const ok = await confirmDialog({
    title: disruptive ? 'Apply disruptive change' : 'Apply configuration',
    message: h('div', null, h('p', null, summary || 'No interruption expected.'), roleChangeWarnings(plan), diffTable(plan.diff)),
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
        t.error ? h('caption', { class: 'warnings', role: 'status' }, 'Showing the last revision history. ', t.error) : null,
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
  /** Section forms shown above the field editor. */
  readonly forms?: (ctx: ViewContext) => Child;
  /**
   * Path prefixes whose validation issues the forms show next to their
   * fields: left out of the editor's "Other validation issues".
   */
  readonly shownElsewhere?: readonly string[];
  /** Operational panels shown below the editor. */
  readonly extras?: (ctx: ViewContext) => Child;
  readonly intro?: string;
  /** Hide the revision history (wizard steps). */
  readonly compact?: boolean;
}

/** The editor part: compare table, fields, actions, plan and conflict. */
export function configEditor(ctx: ViewContext, fields: readonly FieldDef[], compact = false, shownElsewhere: readonly string[] = []): HTMLElement {
  const cs = ctx.config;
  const paths = fields.map((f) => f.path);
  const editor = reactiveForm(ctx, () => {
    const applied = cs.applied.get();
    const issues = cs.issues.get();
    const current = applied.value?.config;
    const proposed = cs.proposed();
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
    const elsewhere = (i: ValidationIssue): boolean => {
      const n = normalizePath(i.path);
      return shownElsewhere.some((p) => n === p || n.startsWith(`${p}.`));
    };
    const sectionIssues = issues.filter((i) => mapped.unmapped.includes(i) && !elsewhere(i));
    return [
      applied.value === null ? h('p', { class: 'muted' }, 'Applied configuration: ', val(null, applied.error ?? 'not loaded')) : null,
      applied.value && applied.error ? h('p', { class: 'warnings', role: 'status' }, 'Showing the last known applied settings. ', applied.error) : null,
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
    compact ? h('span', { class: 'muted' }, 'Finish in Review plan & activate.') :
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
  return h('div', { class: 'config-editor' }, editor, actions, planBox, compact ? null : revisionHistory(ctx));
}

/** Shared by all setup steps and pages so a pending save or conflict
 * remains visible even if the operator navigates to another section. */
export function editStatus(ctx: ViewContext, inSetup = false): HTMLElement {
  const cs = ctx.config;
  const status = steady(ctx.scope, (scope) => {
    const submitted = cs.submitted.get();
    if (submitted) {
      // Setup follows the operation even after a reload and owns its poll.
      if (inSetup && submitted.kind === 'setup.activate') return null;
      const note = h('p', { role: 'status' }, 'Applying settings…');
      let polling = false;
      const refresh = (): void => {
        if (polling) return;
        polling = true;
        void cs.refreshSubmission().then((op) => {
          if (op) note.textContent = `Applying settings… ${op.progress_pct}% ${op.message ?? ''}`;
        }).catch(() => {
          note.textContent = 'Waiting for the local controller to report the result. Check Operations & events.';
        }).finally(() => { polling = false; });
      };
      scope.effect(() => {
        ctx.store.topics.operations.get();
        refresh();
      });
      scope.interval(refresh, 2000);
      return note;
    }
    if (cs.saveFailed.get()) return h('section', { class: 'panel warnings', role: 'alert' },
      h('h2', null, 'Edit not saved'),
      h('p', null, 'Your input is still in this window. Retry when the controller is ready, or cancel this edit to return to the saved draft.'),
      toolbar(
        actionButton({ label: 'Retry save', notify: ctx.notify, run: () => cs.resolveEdit(true) }),
        actionButton({ label: 'Cancel unsaved edit', notify: ctx.notify, run: () => cs.resolveEdit(false) }),
      ),
    );
    if (cs.retry.get()) return h('p', { class: 'warnings', role: 'status' }, 'The last change did not finish. Your proposed settings are here for review. Re-enter any new passwords before trying again.');
    if (cs.saving.get()) return h('p', { role: 'status' }, 'Saving changes to the draft…');
    if (cs.editConflict.get()) return null;
    return cs.draft.get() ? h('p', { class: 'draft-note', role: 'status' }, 'Draft saved. Your changes take effect only after approval.') : null;
  });
  const unsaved = steady(ctx.scope, () => {
    const refused = cs.refused.get();
    const incomplete = cs.incompleteLabels();
    const undo = (): void => cs.dropIncomplete('');
    return [
      refused === null ? null : h('p', { class: 'field-error refused-edit', role: 'alert' }, `The controller did not accept the last edit, so it is not in the draft. Correct the value and enter it again. ${refused}`),
      incomplete.length ? h('div', { class: 'warnings incomplete-edit', role: 'status' },
        h('p', null, `Not in the draft yet, because required fields are empty or were not accepted: ${incomplete.join(', ')}. Complete or undo these settings before you validate, plan or activate.`),
        h('button', { type: 'button', onclick: undo }, 'Undo incomplete settings'),
      ) : null,
    ];
  });
  const overlap = reactive(ctx.scope, () => {
    const fields = cs.editConflict.get();
    if (!fields) return null;
    return h('section', { class: 'panel conflict', role: 'alert' },
      h('h2', null, 'Another editor changed this draft'),
      h('p', null, 'Your edit is still in this window. Choose which settings to keep. Review the plan before applying.'),
      fields.length ? threeWayDiff(fields, 'Newer draft') : h('p', null, 'The draft changed during saving. Passwords are never shown.'),
      toolbar(
        actionButton({ label: 'Keep my edit', notify: ctx.notify, run: () => cs.resolveEdit(true) }),
        actionButton({ label: 'Use newer settings', notify: ctx.notify, run: () => cs.resolveEdit(false) }),
      ),
    );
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
  return h('div', { class: 'edit-status' }, status, unsaved, overlap, conflictBox);
}

/** Prevent new input while an approved operation is running, without
 * blocking navigation, recovery or any of the operational panels. */
export function editFields(ctx: ViewContext, children: Child, activating?: ReadonlySignal<boolean>): HTMLElement {
  const fields = h('fieldset', { class: 'edit-fields' }, children);
  ctx.scope.effect(() => {
    fields.disabled = !!activating?.get() || !!ctx.config.submitted.get() || !!ctx.config.editConflict.get() || ctx.config.saveFailed.get();
  });
  return fields;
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
    opts.fields.length || opts.forms ? [
      editStatus(ctx),
      editFields(ctx, [opts.forms?.(ctx), opts.fields.length ? configEditor(ctx, opts.fields, opts.compact, opts.shownElsewhere) : null]),
    ] : null,
    opts.extras ? opts.extras(ctx) : null,
  );
}
