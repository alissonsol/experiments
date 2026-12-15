// Requirements: FLT-001, PXY-002, LOG-002, LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427f8637-b047-432b-b100-90a254537f3d
// Time-window filters of event and transaction views. The same window is
// applied to the API query and to exports, so an export covers exactly the
// range the operator filtered to. Input is wall time in the selected
// display zone (host by default, UTC when selected; LOG-001), which the
// label names; the window itself is UTC ms.
import { h } from '../dom';
import { currentZone, parseWallTime, zoneName } from '../time';

/** A time window (UTC ms) applied to queries and exports. */
export interface TimeWindow {
  readonly from?: number | null;
  readonly to?: number | null;
}

/** Label of a wall-time input, e.g. `From (Europe/Berlin)`. */
export function zoneLabel(label: string, zone: string = currentZone()): string {
  return `${label} (${zoneName(zone)})`;
}

/** `datetime-local` filter input in the display zone. */
export function timeFilter(label: string, onChange: (ms: number | null) => void): HTMLElement {
  const zone = currentZone();
  return h(
    'span',
    { class: 'filter' },
    h(
      'label',
      null,
      zoneLabel(label, zone),
      h('input', {
        type: 'datetime-local',
        dataset: { zone },
        onchange: (e: Event) => {
          const v = (e.target as HTMLInputElement).value;
          onChange(v ? parseWallTime(v, zone) : null);
        },
      }),
    ),
  );
}
