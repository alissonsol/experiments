// Requirements: LOG-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428242ec-faa2-478d-861e-9b2d8758f7ae
// Header control selecting the display time zone (LOG-001): host zone by
// default, UTC selectable. The control shows the zone in use and is a
// toggle button (aria-pressed = UTC selected).
import { h } from '../dom';
import type { Scope } from '../store/scope';
import { setTimeMode, timeDisplay, zoneName, type PrefStorage } from '../time';
import { reactive } from '../view';

/** Display-zone toggle shown in both GUIs' header. */
export function timeZoneToggle(scope: Scope, storage?: PrefStorage | null): HTMLElement {
  return reactive(
    scope,
    () => {
      const d = timeDisplay.get();
      const utc = d.mode === 'utc';
      return h(
        'button',
        {
          type: 'button',
          class: 'time-zone-toggle',
          'aria-pressed': utc ? 'true' : 'false',
          title: utc ? `Times shown in UTC; switch to host time zone (${zoneName(d.hostZone)})` : 'Times shown in the host time zone; switch to UTC',
          onclick: () => setTimeMode(utc ? 'host' : 'utc', storage),
        },
        `Times: ${utc ? 'UTC' : `host (${zoneName(d.hostZone)})`}`,
      );
    },
    { class: 'time-zone', role: 'group', 'aria-label': 'Display time zone' },
  );
}
