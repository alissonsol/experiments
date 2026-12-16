// Requirements: GUI-002, MON-001, PXY-002, PXY-003, LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ac05b7-0603-43e6-bb1d-591913201ce7
// Formatting of values for display. Every formatter returns `null` for a
// missing value so that callers render "—" with an "unavailable" tooltip
// (GUI-002: missing values are not zero). Units are always explicit.
import type { MetricUnit } from './generated/index';
import { activeZone, fmtOffset, wallTime, zoneOffsetMs } from './time';

/** Placeholder shown for an unknown value. */
export const UNKNOWN = '—';

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];

function isNum(n: number | null | undefined): n is number {
  return typeof n === 'number' && Number.isFinite(n);
}

/** Bytes with binary prefixes, e.g. `1.5 GiB`. */
export function fmtBytes(n: number | null | undefined): string | null {
  if (!isNum(n)) return null;
  let v = Math.abs(n);
  let i = 0;
  while (v >= 1024 && i < BYTE_UNITS.length - 1) {
    v /= 1024;
    i += 1;
  }
  const s = i === 0 ? String(v) : v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2);
  return `${n < 0 ? '-' : ''}${s} ${BYTE_UNITS[i]}`;
}

/** Bits per second with decimal prefixes, e.g. `940 Mbit/s`. */
export function fmtBps(n: number | null | undefined): string | null {
  if (!isNum(n)) return null;
  const units = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s', 'Tbit/s'];
  let v = n;
  let i = 0;
  while (Math.abs(v) >= 1000 && i < units.length - 1) {
    v /= 1000;
    i += 1;
  }
  return `${i === 0 ? String(Math.round(v)) : v.toFixed(Math.abs(v) >= 100 ? 0 : 1)} ${units[i]}`;
}

/** Integer count with thousands separators. */
export function fmtCount(n: number | null | undefined): string | null {
  if (!isNum(n)) return null;
  return Math.round(n).toLocaleString('en-US');
}

/** A ratio 0..1 as a percentage; `null` (e.g. zero denominator) stays unknown. */
export function fmtRatio(r: number | null | undefined): string | null {
  if (!isNum(r)) return null;
  return `${(r * 100).toFixed(1)} %`;
}

/** Degrees Celsius with one decimal, e.g. `41.6 °C`. */
export function fmtCelsius(c: number | null | undefined): string | null {
  if (!isNum(c)) return null;
  return `${c.toFixed(1)} °C`;
}

/** A frequency with decimal prefixes, e.g. `4.05 GHz` or `800 MHz`. */
export function fmtHertz(n: number | null | undefined): string | null {
  if (!isNum(n)) return null;
  const units = ['Hz', 'kHz', 'MHz', 'GHz'];
  let v = n;
  let i = 0;
  while (Math.abs(v) >= 1000 && i < units.length - 1) {
    v /= 1000;
    i += 1;
  }
  return `${i === 0 ? String(Math.round(v)) : v.toFixed(Math.abs(v) >= 100 ? 0 : 2)} ${units[i]}`;
}

/** A value that is already a percentage. */
export function fmtPercent(p: number | null | undefined): string | null {
  if (!isNum(p)) return null;
  return `${p.toFixed(1)} %`;
}

function pad(n: number, w = 2): string {
  return String(n).padStart(w, '0');
}

/**
 * Timestamp (UTC ms) in the selected display zone (LOG-001): host zone by
 * default, UTC when selected. The zone is always shown, e.g.
 * `2026-01-02 03:04:05 UTC` or `2026-01-02 04:04:05 UTC+01:00`. Reading
 * the preference is tracked, so reactive views re-render on a toggle.
 */
export function fmtTs(ms: number | null | undefined, zone: string = activeZone()): string | null {
  if (!isNum(ms)) return null;
  const w = wallTime(ms, zone);
  return `${w.year}-${pad(w.month)}-${pad(w.day)} ${pad(w.hour)}:${pad(w.minute)}:${pad(w.second)} ${fmtOffset(zoneOffsetMs(ms, zone), zone)}`;
}

/** Duration in ms as `1d 2h`, `3h 4m`, `5m 6s` or `7s`. */
export function fmtDuration(ms: number | null | undefined): string | null {
  if (!isNum(ms) || ms < 0) return null;
  const s = Math.floor(ms / 1000);
  const d = Math.floor(s / 86400);
  const hh = Math.floor((s % 86400) / 3600);
  const mm = Math.floor((s % 3600) / 60);
  const ss = s % 60;
  if (d > 0) return `${d}d ${hh}h`;
  if (hh > 0) return `${hh}h ${mm}m`;
  if (mm > 0) return `${mm}m ${ss}s`;
  return `${ss}s`;
}

/** Age of a timestamp relative to `now`, e.g. `12s ago`. */
export function fmtAgo(ms: number | null | undefined, now: number): string | null {
  if (!isNum(ms)) return null;
  const d = fmtDuration(Math.max(0, now - ms));
  return d === null ? null : `${d} ago`;
}

/** A metric value in its unit (MON-001: units are explicit). */
export function fmtMetric(value: number | null | undefined, unit: MetricUnit): string | null {
  if (!isNum(value)) return null;
  switch (unit) {
    case 'percent':
      return fmtPercent(value);
    case 'bytes':
      return fmtBytes(value);
    case 'bits_per_second':
      return fmtBps(value);
    case 'count':
      return fmtCount(value);
    case 'per_second':
      return `${value.toFixed(1)} /s`;
    case 'milliseconds':
      return `${Math.round(value)} ms`;
    case 'seconds':
      return fmtDuration(value * 1000);
    case 'ratio':
      return fmtRatio(value);
    case 'celsius':
      return fmtCelsius(value);
    case 'hertz':
      return fmtHertz(value);
  }
}

/** Text or null for empty strings. */
export function fmtText(s: string | null | undefined): string | null {
  return s === null || s === undefined || s === '' ? null : s;
}

/** Yes/no for booleans; null stays unknown. */
export function fmtBool(b: boolean | null | undefined): string | null {
  return b === null || b === undefined ? null : b ? 'yes' : 'no';
}

/** Human label for a snake_case identifier. */
export function humanize(id: string): string {
  const s = id.replace(/_/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Link speed in Mbit/s. */
export function fmtMbps(n: number | null | undefined): string | null {
  if (!isNum(n)) return null;
  return n >= 1000 ? `${n / 1000} Gbit/s` : `${n} Mbit/s`;
}
