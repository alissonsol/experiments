// Requirements: LOG-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e36731-485d-4669-a28e-a98c7c8fe092
// Display time zone of the GUI (LOG-001: timestamps are stored as UTC, the
// GUI shows them in the host time zone by default, with UTC selectable).
// Both GUIs run on the appliance host (the native GUI directly, the browser
// GUI over loopback HTTPS), so the runtime's resolved IANA zone is the host
// zone; `setHostZone` lets a controller-reported zone override it. The
// choice is a per-session preference (sessionStorage) held in a signal, so
// every reactive view that formats a timestamp re-renders on a toggle.
import { signal, type Signal } from './store/signal';

/** Which zone timestamps are displayed and entered in. */
export type TimeMode = 'host' | 'utc';

/** Display time-zone preference. */
export interface TimeDisplay {
  /** `host` (default) or `utc`. */
  readonly mode: TimeMode;
  /** IANA name of the host time zone. */
  readonly hostZone: string;
}

/** Minimal storage used to keep the preference for the session. */
export interface PrefStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

/** sessionStorage key of the preference. */
export const TIME_MODE_KEY = 'vop.timeMode';

/** True when `zone` is an IANA zone the runtime knows. */
export function isValidZone(zone: string): boolean {
  if (zone === '') return false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: zone });
    return true;
  } catch {
    return false;
  }
}

/** The runtime's resolved time zone (the host zone), `UTC` if unknown. */
export function detectHostZone(): string {
  try {
    const z = new Intl.DateTimeFormat().resolvedOptions().timeZone;
    return z && isValidZone(z) ? z : 'UTC';
  } catch {
    return 'UTC';
  }
}

function sessionStore(): PrefStorage | null {
  try {
    return typeof sessionStorage === 'undefined' ? null : sessionStorage;
  } catch {
    return null;
  }
}

function storedMode(storage: PrefStorage | null): TimeMode {
  try {
    return storage?.getItem(TIME_MODE_KEY) === 'utc' ? 'utc' : 'host';
  } catch {
    return 'host';
  }
}

/** The display preference (read by {@link fmtTs} and the time filters). */
export const timeDisplay: Signal<TimeDisplay> = signal<TimeDisplay>(
  { mode: storedMode(sessionStore()), hostZone: detectHostZone() },
  (a, b) => a.mode === b.mode && a.hostZone === b.hostZone,
);

/** Selects host or UTC display and keeps it for the session. */
export function setTimeMode(mode: TimeMode, storage: PrefStorage | null = sessionStore()): void {
  timeDisplay.update((d) => ({ ...d, mode }));
  try {
    storage?.setItem(TIME_MODE_KEY, mode);
  } catch {
    // Storage may be unavailable (private mode); the in-memory choice holds.
  }
}

/** Overrides the host zone (e.g. as reported by the controller); invalid names are ignored. */
export function setHostZone(zone: string): boolean {
  if (!isValidZone(zone)) return false;
  timeDisplay.update((d) => ({ ...d, hostZone: zone }));
  return true;
}

/** The zone timestamps are currently displayed in (tracked). */
export function activeZone(): string {
  const d = timeDisplay.get();
  return d.mode === 'utc' ? 'UTC' : d.hostZone;
}

/** The display zone without tracking (for event handlers and one-shot labels). */
export function currentZone(): string {
  const d = timeDisplay.peek();
  return d.mode === 'utc' ? 'UTC' : d.hostZone;
}

/** Short human name of a zone for labels, e.g. `UTC` or `Europe/Berlin`. */
export function zoneName(zone: string): string {
  return zone === 'UTC' || zone === 'Etc/UTC' ? 'UTC' : zone;
}

/** Wall-clock fields of an instant in a zone. */
export interface WallTime {
  readonly year: number;
  readonly month: number;
  readonly day: number;
  readonly hour: number;
  readonly minute: number;
  readonly second: number;
}

const formatters = new Map<string, Intl.DateTimeFormat>();

function formatter(zone: string): Intl.DateTimeFormat {
  let f = formatters.get(zone);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', {
      timeZone: zone,
      year: 'numeric',
      month: 'numeric',
      day: 'numeric',
      hour: 'numeric',
      minute: 'numeric',
      second: 'numeric',
      hourCycle: 'h23',
    });
    formatters.set(zone, f);
  }
  return f;
}

/** Wall-clock time of `ms` in `zone`. */
export function wallTime(ms: number, zone: string): WallTime {
  if (zoneName(zone) === 'UTC') {
    const d = new Date(ms);
    return { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate(), hour: d.getUTCHours(), minute: d.getUTCMinutes(), second: d.getUTCSeconds() };
  }
  const p: Record<string, number> = {};
  for (const part of formatter(zone).formatToParts(new Date(ms))) {
    if (part.type !== 'literal') p[part.type] = Number(part.value);
  }
  return { year: p['year'] ?? 0, month: p['month'] ?? 0, day: p['day'] ?? 0, hour: (p['hour'] ?? 0) % 24, minute: p['minute'] ?? 0, second: p['second'] ?? 0 };
}

/** Offset of `zone` from UTC at instant `ms`, in ms (positive east of Greenwich). */
export function zoneOffsetMs(ms: number, zone: string): number {
  const w = wallTime(ms, zone);
  const asUtc = Date.UTC(w.year, w.month - 1, w.day, w.hour, w.minute, w.second);
  return asUtc - (ms - (((ms % 1000) + 1000) % 1000));
}

/** Offset as `UTC`, `UTC+01:00` or `UTC-05:30`. */
export function fmtOffset(offsetMs: number, zone: string): string {
  if (zoneName(zone) === 'UTC') return 'UTC';
  const m = Math.round(Math.abs(offsetMs) / 60000);
  const pad = (n: number): string => String(n).padStart(2, '0');
  return `UTC${offsetMs < 0 ? '-' : '+'}${pad(Math.floor(m / 60))}:${pad(m % 60)}`;
}

const LOCAL_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/;

/**
 * Parses a `datetime-local` value (`YYYY-MM-DDTHH:MM[:SS]`) as wall time in
 * `zone`; returns UTC ms or `null` when invalid. A wall time skipped by a
 * DST transition resolves forward; an ambiguous one takes the earlier
 * instant.
 */
export function parseWallTime(value: string, zone: string): number | null {
  const m = LOCAL_RE.exec(value);
  if (!m) return null;
  const [y, mo, d, hh, mi, ss] = [m[1], m[2], m[3], m[4], m[5], m[6] ?? '0'].map(Number) as [number, number, number, number, number, number];
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || hh > 23 || mi > 59 || ss > 59) return null;
  const guess = Date.UTC(y, mo - 1, d, hh, mi, ss);
  const check = new Date(guess);
  if (check.getUTCDate() !== d || check.getUTCMonth() !== mo - 1) return null;
  if (zoneName(zone) === 'UTC') return guess;
  // Try both offsets around the instant; prefer the earliest that matches.
  const candidates = [guess - zoneOffsetMs(guess - 86400000, zone), guess - zoneOffsetMs(guess + 86400000, zone)].sort((a, b) => a - b);
  for (const c of candidates) {
    if (c + zoneOffsetMs(c, zone) === guess) return c;
  }
  // Skipped wall time (spring forward): shift by the earlier offset.
  return candidates[candidates.length - 1] ?? guess;
}
