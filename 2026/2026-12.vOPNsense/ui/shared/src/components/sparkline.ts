// Requirements: MON-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d7f853-0878-4835-abc4-c33c4b29343e
// Inline SVG sparklines (no chart library). Missing samples are gaps, not
// zero.
import { svg } from '../dom';
import { UNKNOWN } from '../format';
import { h } from '../dom';

/** Sparkline options. */
export interface SparklineOptions {
  readonly width?: number;
  readonly height?: number;
  readonly label?: string;
  /** Fixed scale maximum (e.g. 100 for percentages). */
  readonly max?: number;
}

/** Polyline segments for values; `null` breaks the line. */
export function sparkSegments(values: readonly (number | null)[], width: number, height: number, max?: number): string[] {
  const nums = values.filter((v): v is number => v !== null && Number.isFinite(v));
  if (nums.length === 0) return [];
  const lo = Math.min(0, ...nums);
  const hi = max ?? Math.max(...nums);
  const span = hi - lo || 1;
  const step = values.length > 1 ? width / (values.length - 1) : 0;
  const segs: string[] = [];
  let cur: string[] = [];
  values.forEach((v, i) => {
    if (v === null || !Number.isFinite(v)) {
      if (cur.length) segs.push(cur.join(' '));
      cur = [];
      return;
    }
    const x = (i * step).toFixed(1);
    const y = (height - ((v - lo) / span) * height).toFixed(1);
    cur.push(`${x},${y}`);
  });
  if (cur.length) segs.push(cur.join(' '));
  return segs;
}

/** Renders a sparkline, or "—" when there is no sample. */
export function sparkline(values: readonly (number | null)[], opts: SparklineOptions = {}): Element {
  const width = opts.width ?? 120;
  const height = opts.height ?? 24;
  const segs = sparkSegments(values, width, height, opts.max);
  if (segs.length === 0) return h('span', { class: 'unknown', title: 'unavailable' }, UNKNOWN);
  return svg(
    'svg',
    {
      class: 'sparkline',
      width,
      height,
      viewBox: `0 0 ${width} ${height}`,
      role: 'img',
      'aria-label': opts.label ?? 'trend',
    },
    segs.map((points) => svg('polyline', { points, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.5 })),
  );
}
