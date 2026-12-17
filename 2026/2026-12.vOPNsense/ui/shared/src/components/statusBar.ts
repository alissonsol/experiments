// Requirements: GUI-002, APP-006, FAIL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42615afc-124d-4628-a50b-70f7c8fd9412
// Header status bar shown in both GUIs (design 21.1): overall state and
// reason, the failure policy with visually distinct badges (red for
// fail-closed, amber for fail-open; emphasised while active), activity
// overlays, forwarding and protection availability, degraded services,
// alarms, pending approvals, operation progress and stream freshness.
import { h } from '../dom';
import { fmtTs } from '../format';
import type { StateSnapshot } from '../generated/index';
import { AVAILABILITY_LABEL, capabilityLabel, POLICY_LABEL, STATE_LABEL } from '../i18n/en';
import { reactive, type ViewContext } from '../view';
import { agoText, badge, val } from './value';

/** Enabled capabilities that are not verified. */
export function degradedServices(s: StateSnapshot): string[] {
  return s.capabilities.filter((c) => c.enabled && c.status !== 'verified' && c.status !== 'disabled').map((c) => capabilityLabel(c.id));
}

/** True when a failure policy is in force. */
export function policyActive(s: StateSnapshot): boolean {
  return s.state === 'fail_open' || s.state === 'fail_closed';
}

/** Header status bar. */
export function statusBar(ctx: ViewContext, onApprovals: () => void): HTMLElement {
  const { store } = ctx;
  return reactive(
    ctx.scope,
    (scope) => {
      const snap = store.snapshot.get();
      const conn = store.connection.get();
      const ops = [...store.operations.get().values()].filter((o) => o.state === 'running' || o.state === 'queued');
      const s = snap.value;
      const live = conn !== 'open'
        ? badge(conn === 'closed' ? 'disconnected' : 'reconnecting', 'stale', `Event stream ${conn}; values may be stale`)
        : snap.status === 'stale' ? badge('stale', 'stale', snap.error) : badge('live', 'live', 'Event stream connected');
      if (!s) {
        return [h('span', { class: 'state' }, 'State: ', val(null, snap.error ?? 'not yet loaded')), live];
      }
      const stale = conn !== 'open' || snap.status === 'stale';
      const degraded = degradedServices(s);
      const critical = s.alarms.filter((a) => a.severity === 'critical').length;
      const active = policyActive(s);
      return [
        h(
          'span',
          { class: `state state-${s.state}${stale ? ' stale' : ''}`, title: `Since ${fmtTs(s.since) ?? ''}` },
          badge(STATE_LABEL[s.state], `state-${s.state}`),
          h('span', { class: 'reason' }, s.reason),
        ),
        h(
          'span',
          {
            class: `policy policy-${s.failure_policy}${active ? ' policy-active' : ''}`,
            title: active ? 'Failure policy in force' : 'Configured failure policy',
          },
          `Failure policy: ${POLICY_LABEL[s.failure_policy]}${active ? ' (ACTIVE)' : ''}`,
        ),
        s.activity ? badge(s.activity.kind === 'recovery' ? 'Recovering' : 'Maintenance', `activity-${s.activity.kind}`, s.activity.reason) : null,
        h('span', { class: 'avail' }, 'Forwarding: ', badge(AVAILABILITY_LABEL[s.forwarding], `avail-${s.forwarding}`)),
        h('span', { class: 'avail' }, 'Protection: ', badge(AVAILABILITY_LABEL[s.protection], `avail-${s.protection}`)),
        h(
          'span',
          { class: 'degraded', title: degraded.join(', ') || 'none' },
          `Degraded services: ${degraded.length}`,
        ),
        h(
          'a',
          { class: `alarms${critical ? ' critical' : ''}`, href: '#/monitoring/overview', title: `${critical} critical` },
          `Alarms: ${s.alarms.length}`,
        ),
        h(
          'button',
          { type: 'button', class: `approvals${s.pending_approvals ? ' pending-approvals' : ''}`, onclick: onApprovals },
          `Pending approvals: ${s.pending_approvals}`,
        ),
        ops.length
          ? h(
              'span',
              { class: 'ops', role: 'progressbar', 'aria-valuenow': ops[0]?.progress_pct ?? 0, 'aria-valuemin': 0, 'aria-valuemax': 100 },
              `Operations: ${ops.length} running (${ops[0]?.kind ?? ''} ${ops[0]?.progress_pct ?? 0} %)`,
            )
          : null,
        live,
        stale ? h('span', { class: 'muted' }, agoText(scope, store, snap.collectedAt, (a) => `last update ${a}`)) : null,
      ];
    },
    { class: 'status-bar', role: 'status', 'aria-label': 'Appliance status' },
  );
}
