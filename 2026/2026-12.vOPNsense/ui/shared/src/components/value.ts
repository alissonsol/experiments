// Requirements: GUI-002, MON-001, PXY-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420d9360-3250-4464-848c-5c19a37eafc4
// Value cells: unknown values render as "—" with the tooltip
// "unavailable" (never 0); stale values are marked with their collection
// time.
import { h } from '../dom';
import { fmtAgo, fmtTs, UNKNOWN } from '../format';
import { UNAVAILABLE_TOOLTIP } from '../i18n/en';
import type { Tracked } from '../store/freshness';
import type { Scope } from '../store/scope';
import type { AppStore } from '../store/store';

/** Renders formatted text, or "—" with an "unavailable" tooltip. */
export function val(text: string | null | undefined, title?: string): HTMLSpanElement {
  if (text === null || text === undefined) {
    return h('span', { class: 'unknown', title: title ?? UNAVAILABLE_TOOLTIP, 'aria-label': UNAVAILABLE_TOOLTIP }, UNKNOWN);
  }
  return h('span', title ? { class: 'val', title } : { class: 'val' }, text);
}

/** Renders a tracked value with its freshness. */
export function trackedVal<T>(t: Tracked<T>, fmt: (v: T) => string | null): HTMLSpanElement {
  if (t.value === null || t.status === 'unavailable') {
    return val(null, t.error ? `${UNAVAILABLE_TOOLTIP}: ${t.error}` : UNAVAILABLE_TOOLTIP);
  }
  const text = fmt(t.value);
  const at = fmtTs(t.collectedAt) ?? UNKNOWN;
  const el = val(text, t.status === 'stale' ? `stale: last collected ${at}` : `collected ${at}`);
  if (t.status === 'stale' && text !== null) el.classList.add('stale');
  return el;
}

/** A badge with a semantic class (`badge-<kind>`). */
export function badge(text: string, kind: string, title?: string): HTMLSpanElement {
  return h('span', { class: `badge badge-${kind}`, title }, text);
}

/** A "Collected at …" line for a tracked value (GUI-002). */
export function freshnessLine<T>(t: Tracked<T>, intervalLabel?: string): HTMLParagraphElement {
  const at = fmtTs(t.collectedAt);
  const parts: (string | HTMLElement)[] = ['Last successful collection: ', val(at)];
  if (intervalLabel) parts.push(` · interval ${intervalLabel}`);
  if (t.status === 'stale') parts.push(' · ', badge('stale', 'stale'));
  if (t.status === 'unavailable') parts.push(' · ', badge('unavailable', 'unavailable'));
  if (t.error) parts.push(h('span', { class: 'error-text' }, ` · ${t.error}`));
  return h('p', { class: 'freshness' }, parts);
}

/**
 * A live "… ago" text: only this text node follows the one-second clock,
 * so the surrounding content is not rebuilt on every tick.
 */
export function agoText(scope: Scope, store: AppStore, ts: number | null | undefined, fmt: (ago: string) => string = (a) => a): HTMLSpanElement {
  const el = h('span', { class: 'ago' });
  scope.effect(() => {
    const ago = fmtAgo(ts, store.clock.get());
    el.textContent = ago === null ? UNKNOWN : fmt(ago);
  });
  return el;
}
