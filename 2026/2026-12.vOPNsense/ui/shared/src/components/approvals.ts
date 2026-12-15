// Requirements: CFG-001, CFG-002, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425dc8db-083d-48aa-bef6-d5a8df763dac
// Pending approvals (header "Pending approvals" button): approve or deny;
// disruptive approvals require a typed confirmation of their impact.
import { CONFIRMATION_PHRASES as CONFIRM } from '../generated/constants';
import { h } from '../dom';
import { fmtTs, humanize } from '../format';
import type { Approval } from '../generated/index';
import { resource } from '../store/resource';
import { keyedList, panel, reactive, toolbar, type ViewContext } from '../view';
import { actionButton } from './action';
import { confirmDialog, formDialog } from './dialog';
import { val } from './value';

/** Typed confirmation phrase of disruptive approvals. */
export const APPROVE_PHRASE = CONFIRM.approve;

/** The approvals panel. */
export function approvalsPanel(ctx: ViewContext): HTMLElement {
  const list = resource(ctx.scope, ctx.store, () => ctx.api.approvals(), { topics: ['approvals', 'state'] });
  const decide = (a: Approval, approve: boolean): HTMLButtonElement =>
    actionButton({
      label: approve ? 'Approve' : 'Deny',
      kind: approve ? 'primary' : 'danger',
      notify: ctx.notify,
      run: async () => {
        let confirmation: string | null = null;
        if (approve && a.disruptive) {
          const ok = await confirmDialog({
            title: `Approve ${humanize(a.kind)}`,
            message: [h('p', null, a.summary), h('p', { class: 'impact' }, `Impact: ${a.impact ?? 'not stated'}`)],
            phrase: APPROVE_PHRASE,
            okLabel: 'Approve',
            danger: true,
          });
          if (!ok) return null;
          confirmation = APPROVE_PHRASE;
        }
        const comment = approve ? null : ((await formDialog({ title: 'Deny approval', fields: [{ name: 'comment', label: 'Reason' }] }))?.['comment'] ?? null);
        const r = await ctx.api.decideApproval(a.id, approve, { confirmation, comment });
        ctx.store.invalidate('approvals');
        return r.operation_id ? { operation_id: r.operation_id } : r;
      },
    });
  // The list is keyed by approval id: periodic reloads, state invalidations
  // and clock ticks keep the Approve/Deny buttons (and their pending state)
  // of unchanged approvals in place, so a decision cannot be submitted twice.
  const pending = (): readonly Approval[] => (list.data.get()?.approvals ?? []).filter((a) => a.decision === null);
  const items = keyedList(
    ctx.scope,
    pending,
    (a) => a.id,
    (a) =>
      h(
        'li',
        { class: a.disruptive ? 'disruptive' : undefined, dataset: { id: a.id } },
        h('strong', null, humanize(a.kind)),
        a.disruptive ? h('span', { class: 'badge badge-disruptive' }, 'disruptive') : null,
        h('p', null, a.summary),
        a.impact ? h('p', { class: 'impact' }, `Impact: ${a.impact}`) : null,
        h('p', { class: 'muted' }, `Requested ${fmtTs(a.requested_at) ?? ''} by ${a.requested_by?.user ?? 'system'}; expires ${fmtTs(a.expires_at) ?? ''}`),
        toolbar(decide(a, true), decide(a, false)),
      ),
    { class: 'approvals-list' },
  );
  const summary = reactive(ctx.scope, () => {
    const data = list.data.get();
    if (data === null) {
      const t = list.state.get();
      return val(null, t.error ?? 'loading');
    }
    return pending().length === 0 ? h('p', { class: 'muted' }, 'No pending approvals.') : null;
  });
  return panel('Pending approvals', summary, items);
}
