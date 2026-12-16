// Requirements: PRE-001, PRE-002, QUAL-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c87f0b-e50b-4086-8b43-b19df672541b
// Host advisories: the non-blocking findings of the prerequisite report
// (host firewall, forwarding, network management, ...) and the notes on
// facts that could not be read. Blocking conditions are listed separately
// (`ul.warnings`); advisories never block activation. The review step of
// the wizard repeats the ones to read before Activate
// (`activationAdvisories`).
import { h } from '../dom';
import { GUEST_INPUT_FIREWALL_IDS } from '../generated/constants';
import type { HostAdvisory } from '../generated/index';

/**
 * The warnings to read before Activate: those the activation asks to
 * acknowledge (`ack_required`, typed APPROVE in its "host administration
 * path" step) and the host firewall warnings that can stall the bootstrap
 * (`GUEST_INPUT_FIREWALL_IDS`, generated from
 * `vop_contracts::api::GUEST_INPUT_FIREWALL_IDS`, the list the controller's
 * bootstrap hint uses).
 */
export function activationAdvisories(advisories: readonly HostAdvisory[] | undefined): HostAdvisory[] {
  return (advisories ?? []).filter((a) => a.level === 'warning' && (a.ack_required || GUEST_INPUT_FIREWALL_IDS.includes(a.id)));
}

/** `subject: message; remedy` (subject and remedy when present). */
export function advisoryText(a: HostAdvisory): string {
  const head = a.subject ? `${a.subject}: ${a.message}` : a.message;
  return a.remedy ? `${head}; ${a.remedy}` : head;
}

/**
 * The advisories (warnings first, as the controller sorts them) and notes
 * as `ul.advisories` with `li.warning` / `li.note` items; `null` when
 * there is nothing to show.
 */
export function advisoryList(advisories: readonly HostAdvisory[] | undefined, notes: readonly string[] = []): HTMLUListElement | null {
  const list = advisories ?? [];
  if (list.length === 0 && notes.length === 0) return null;
  return h(
    'ul',
    { class: 'advisories', 'aria-label': 'Host advisories' },
    list.map((a) =>
      h(
        'li',
        { class: a.level, title: `${a.id} (${a.req})`, dataset: { advisory: a.id } },
        h('strong', null, a.level === 'warning' ? 'Warning' : 'Note'),
        ': ',
        advisoryText(a),
        a.ack_required ? ' (activation asks for an acknowledgement)' : null,
      ),
    ),
    notes.map((n) => h('li', { class: 'note' }, h('strong', null, 'Not checked'), ': ', n)),
  );
}
