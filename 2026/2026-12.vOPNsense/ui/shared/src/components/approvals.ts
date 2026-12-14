// Requirements: CFG-001, CFG-002, GUI-002
// Pending approvals (header "Pending approvals" button): approve or deny;
// disruptive approvals require a typed confirmation of their impact.
import { h } from '../dom';
import { fmtTs, humanize } from '../format';
import type { Approval } from '../generated/index';
import { resource } from '../store/resource';
import { panel, reactive, toolbar, type ViewContext } from '../view';
import { actionButton } from './action';
import { confirmDialog, formDialog } from './dialog';
import { val } from './value';

/** Typed confirmation phrase of disruptive approvals. */
export const APPROVE_PHRASE = 'APPROVE';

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
  return panel(
    'Pending approvals',
    reactive(ctx.scope, () => {
      const t = list.current();
      if (t.value === null) return val(null, t.error ?? 'loading');
      const pending = t.value.approvals.filter((a) => a.decision === null);
      if (pending.length === 0) return h('p', { class: 'muted' }, 'No pending approvals.');
      return h(
        'ul',
        { class: 'approvals-list' },
        pending.map((a) =>
          h(
            'li',
            { class: a.disruptive ? 'disruptive' : undefined },
            h('strong', null, humanize(a.kind)),
            a.disruptive ? h('span', { class: 'badge badge-disruptive' }, 'disruptive') : null,
            h('p', null, a.summary),
            a.impact ? h('p', { class: 'impact' }, `Impact: ${a.impact}`) : null,
            h('p', { class: 'muted' }, `Requested ${fmtTs(a.requested_at) ?? ''} by ${a.requested_by?.user ?? 'system'}; expires ${fmtTs(a.expires_at) ?? ''}`),
            toolbar(decide(a, true), decide(a, false)),
          ),
        ),
      );
    }),
  );
}
