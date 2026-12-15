// Requirements: GUI-002, MON-001, PXY-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426a9c5b-1b38-47f1-bb86-00553503a351
// Freshness of displayed values (design 21.1): every value carries its
// collection time and a status fresh | stale | unavailable. Stale means
// older than twice the refresh interval. Missing values are unavailable,
// never zero.
import type { ValueFreshness } from '../generated/index';

/** Stale threshold as a multiple of the refresh interval (GUI-002). */
export const STALE_FACTOR = 2;

/** A displayed value with its freshness. */
export interface Tracked<T> {
  /** The value; `null` when it was never collected or is unavailable. */
  readonly value: T | null;
  /** Collection time (UTC ms) of the last successful collection. */
  readonly collectedAt: number | null;
  /** Freshness at the time of evaluation. */
  readonly status: ValueFreshness;
  /** Error of the last failed collection, if any. */
  readonly error?: string;
}

/** Classifies a collection time against the refresh interval. */
export function classify(collectedAt: number | null | undefined, now: number, refreshMs: number): ValueFreshness {
  if (collectedAt === null || collectedAt === undefined || !Number.isFinite(collectedAt)) return 'unavailable';
  return now - collectedAt > refreshMs * STALE_FACTOR ? 'stale' : 'fresh';
}

/** Builds a tracked value. */
export function tracked<T>(value: T | null, collectedAt: number | null, now: number, refreshMs: number, error?: string): Tracked<T> {
  const status: ValueFreshness = value === null ? 'unavailable' : classify(collectedAt, now, refreshMs);
  return error === undefined ? { value, collectedAt, status } : { value, collectedAt, status, error };
}

/** A value that has never been collected. */
export function unavailable<T>(error?: string): Tracked<T> {
  return error === undefined
    ? { value: null, collectedAt: null, status: 'unavailable' }
    : { value: null, collectedAt: null, status: 'unavailable', error };
}

/** Re-evaluates the status of a tracked value at `now`. */
export function reclassify<T>(t: Tracked<T>, now: number, refreshMs: number): Tracked<T> {
  const status: ValueFreshness = t.value === null ? 'unavailable' : classify(t.collectedAt, now, refreshMs);
  return status === t.status ? t : { ...t, status };
}
