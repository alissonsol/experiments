// Requirements: CFG-001, CFG-002, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425dc8db-083d-48aa-bef6-d5a8df763dac
// Pending approvals (header "Pending approvals" button): approve or deny;
// disruptive approvals require a typed confirmation of their impact.
import { CONFIRMATION_PHRASES as CONFIRM } from '../generated/constants';
import { h } from '../dom';
import { fmtTs, humanize } from '../format';
import type { Approval, ApprovalId } from '../generated/index';
import { resource } from '../store/resource';
import type { Scope } from '../store/scope';
import { keyedList, panel, reactive, toolbar, type ViewContext } from '../view';
import { actionButton } from './action';
import { confirmDialog, formDialog } from './dialog';
import { val } from './value';

/** Typed confirmation phrase of disruptive approvals. */
export const APPROVE_PHRASE = CONFIRM.approve;

/** In setup, offer only the exact request linked by the running operation. */
export function approvalsPanel(ctx: ViewContext, activationRequest?: ApprovalId): HTMLElement {
  const list = resource(ctx.scope, ctx.store, () => ctx.api.approvals(), {
    topics: ['approvals', 'state'],
    ...(activationRequest ? { refreshMs: 2_000 } : {}),
  });
  const decide = (a: Approval, approve: boolean, scope: Scope): HTMLButtonElement =>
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
        let comment: string | null = null;
        if (!approve) {
          const reason = await formDialog({ title: 'Deny approval', fields: [{ name: 'comment', label: 'Reason' }] });
          if (!reason) return null;
          comment = reason['comment'] ?? null;
        }
        // The dialog may outlive its request, or even the operation.
        if (scope.disposed || a.expires_at <= Math.max(ctx.store.clock.peek(), ctx.store.now())) {
          throw new Error('This approval is no longer available. Check the operation before trying again.');
        }
        const r = await ctx.api.decideApproval(a.id, approve, { confirmation, comment });
        ctx.store.invalidate('approvals');
        ctx.store.invalidate('operations');
        return r.operation_id ? { operation_id: r.operation_id } : r;
      },
    });
  // The list is keyed by approval id: periodic reloads, state invalidations
  // and clock ticks keep the Approve/Deny buttons (and their pending state)
  // of unchanged approvals in place, so a decision cannot be submitted twice.
  const pending = (): readonly Approval[] => (list.data.get()?.approvals ?? []).filter((a) =>
    a.decision === null && (activationRequest === undefined || a.id === activationRequest));
  const items = keyedList(
    ctx.scope,
    pending,
    (a) => a.id,
    (a, scope) => {
      const time = h('strong', { role: 'timer' });
      const actions = h('fieldset', { class: 'approval-actions' }, toolbar(decide(a, true, scope), decide(a, false, scope)));
      scope.effect(() => {
        const seconds = Math.ceil((a.expires_at - ctx.store.clock.get()) / 1000);
        const open = Number.isFinite(seconds) && seconds > 0;
        time.textContent = open ? `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')} remaining` : 'Approval expired';
        actions.disabled = !open || (!!activationRequest && list.status.get() !== 'fresh');
      });
      return h(
        'li',
        { class: a.disruptive ? 'disruptive' : undefined, dataset: { id: a.id } },
        h('strong', null, humanize(a.kind)),
        a.disruptive ? h('span', { class: 'badge badge-disruptive' }, 'disruptive') : null,
        h('p', null, a.summary),
        a.impact ? h('p', { class: 'impact' }, `Impact: ${a.impact}`) : null,
        h('p', { class: 'muted' }, `Requested ${fmtTs(a.requested_at) ?? ''} by ${a.requested_by?.user ?? 'system'}; expires ${fmtTs(a.expires_at) ?? ''}`),
        time,
        actions,
      );
    },
    { class: 'approvals-list' },
  );
  const summary = reactive(ctx.scope, () => {
    const data = list.data.get();
    if (data === null) {
      const t = list.state.get();
      return val(null, t.error ?? 'loading');
    }
    if (activationRequest && list.status.get() !== 'fresh') return h('p', { role: 'status' }, 'Reconnecting to check this approval…');
    return pending().length === 0 ? h('p', { class: 'muted' }, activationRequest ? 'Checking the activation status…' : 'No pending approvals.') : null;
  });
  return panel(
    activationRequest ? 'Waiting for approval' : 'Pending approvals',
    activationRequest ? h('p', { role: 'status' }, 'Activation is paused. Review the impact and choose Approve or Deny before time runs out. Dismissing a notification leaves this request pending.') : null,
    summary,
    items,
  );
}
