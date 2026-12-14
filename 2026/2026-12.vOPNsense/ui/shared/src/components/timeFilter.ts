// Requirements: FLT-001, PXY-002, LOG-002
// Time-window filters of event and transaction views. The same window is
// applied to the API query and to exports, so an export covers exactly the
// range the operator filtered to.
import { h } from '../dom';

/** A time window (UTC ms) applied to queries and exports. */
export interface TimeWindow {
  readonly from?: number | null;
  readonly to?: number | null;
}

/** UTC `datetime-local` filter input. */
export function timeFilter(label: string, onChange: (ms: number | null) => void): HTMLElement {
  return h(
    'span',
    { class: 'filter' },
    h(
      'label',
      null,
      label,
      h('input', {
        type: 'datetime-local',
        onchange: (e: Event) => {
          const v = (e.target as HTMLInputElement).value;
          const ms = v ? Date.parse(`${v}Z`) : Number.NaN;
          onChange(Number.isFinite(ms) ? ms : null);
        },
      }),
    ),
  );
}
