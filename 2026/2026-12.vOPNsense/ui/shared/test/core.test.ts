// Requirements: GUI-002, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427a8d30-264a-4701-9f44-684a39972f63
// Signals, freshness rules (fresh/stale/unavailable, "—" never 0),
// formatting, DOM helpers and sparklines.
import { describe, expect, it, vi } from 'vitest';
import { h, replace, svg } from '../src/dom';
import * as F from '../src/format';
import { classify, reclassify, tracked, unavailable } from '../src/store/freshness';
import { batch, computed, CycleError, effect, signal, untracked } from '../src/store/signal';
import { Scope } from '../src/store/scope';
import { badge, freshnessLine, trackedVal, val } from '../src/components/value';
import { sparkline, sparkSegments } from '../src/components/sparkline';

describe('signals', () => {
  it('tracks dependencies and re-runs effects', () => {
    const a = signal(1);
    const seen: number[] = [];
    const stop = effect(() => {
      seen.push(a.get());
    });
    a.set(2);
    a.set(2);
    a.update((x) => x + 1);
    stop();
    a.set(10);
    expect(seen).toEqual([1, 2, 3]);
    expect(a.peek()).toBe(10);
  });

  it('runs cleanups, disposes owned child effects and batches', () => {
    const a = signal(0);
    const b = signal(0);
    const log: string[] = [];
    const stop = effect(() => {
      const v = a.get();
      effect(() => {
        log.push(`child ${v} ${b.get()}`);
      });
      return () => log.push(`cleanup ${v}`);
    });
    b.set(1);
    a.set(1);
    b.set(2);
    batch(() => {
      a.set(2);
      a.set(3);
    });
    stop();
    stop();
    expect(log).toEqual(['child 0 0', 'child 0 1', 'cleanup 0', 'child 1 1', 'child 1 2', 'cleanup 1', 'child 3 2', 'cleanup 3']);
  });

  it('computes derived values and supports untracked reads', () => {
    const a = signal(2);
    const c = computed(() => a.get() * 2);
    expect(c.get()).toBe(4);
    a.set(5);
    expect(c.peek()).toBe(10);
    c.dispose();
    let runs = 0;
    const stop = effect(() => {
      runs += 1;
      untracked(() => a.get());
    });
    a.set(6);
    expect(runs).toBe(1);
    stop();
  });

  it('detects cycles', () => {
    const a = signal(0);
    expect(() =>
      effect(() => {
        a.set(a.get() + 1);
      }),
    ).toThrow(CycleError);
  });

  it('scope owns effects, timers and listeners', () => {
    vi.useFakeTimers();
    const s = new Scope();
    const fn = vi.fn();
    s.interval(fn, 100);
    s.timeout(fn, 50);
    const target = new EventTarget();
    s.listen(target, 'x', fn);
    const child = s.child();
    const cleaned = vi.fn();
    child.add(cleaned);
    vi.advanceTimersByTime(250);
    target.dispatchEvent(new Event('x'));
    expect(fn).toHaveBeenCalledTimes(4);
    s.dispose();
    expect(cleaned).toHaveBeenCalled();
    vi.advanceTimersByTime(500);
    target.dispatchEvent(new Event('x'));
    expect(fn).toHaveBeenCalledTimes(4);
    expect(s.disposed).toBe(true);
    const late = vi.fn();
    s.add(late);
    expect(late).toHaveBeenCalled();
    s.dispose();
    vi.useRealTimers();
  });
});

describe('freshness', () => {
  it('classifies fresh, stale (older than 2x refresh) and unavailable', () => {
    expect(classify(null, 10_000, 2000)).toBe('unavailable');
    expect(classify(Number.NaN, 10_000, 2000)).toBe('unavailable');
    expect(classify(6000, 10_000, 2000)).toBe('fresh');
    expect(classify(5999, 10_000, 2000)).toBe('stale');
  });

  it('missing values are unavailable, never zero', () => {
    expect(tracked(null, 1, 1, 1000).status).toBe('unavailable');
    expect(tracked(0, 1000, 1000, 1000).status).toBe('fresh');
    expect(unavailable('x')).toEqual({ value: null, collectedAt: null, status: 'unavailable', error: 'x' });
    expect(tracked(1, 0, 0, 1, 'e').error).toBe('e');
    const t = tracked(5, 0, 0, 1000);
    expect(reclassify(t, 500, 1000)).toBe(t);
    expect(reclassify(t, 5000, 1000).status).toBe('stale');
  });

  it('renders unknown as "—" with an "unavailable" tooltip and stale values marked', () => {
    const u = val(null);
    expect(u.textContent).toBe('—');
    expect(u.title).toBe('unavailable');
    expect(val('0').textContent).toBe('0');
    expect(trackedVal(unavailable<number>('down'), String).title).toContain('down');
    const stale = trackedVal({ value: 3, collectedAt: 0, status: 'stale' }, String);
    expect(stale.classList.contains('stale')).toBe(true);
    expect(stale.title).toContain('stale');
    expect(trackedVal({ value: 3, collectedAt: 0, status: 'fresh' }, String).title).toContain('collected');
    expect(freshnessLine({ value: 1, collectedAt: 0, status: 'stale', error: 'e' }, '2 s').textContent).toContain('stale');
    expect(freshnessLine(unavailable()).textContent).toContain('unavailable');
    expect(badge('x', 'y').className).toBe('badge badge-y');
  });
});

describe('format', () => {
  it('formats with explicit units and null for unknown', () => {
    expect(F.fmtBytes(null)).toBeNull();
    expect(F.fmtBytes(512)).toBe('512 B');
    expect(F.fmtBytes(1536)).toBe('1.50 KiB');
    expect(F.fmtBytes(-2048)).toBe('-2.00 KiB');
    expect(F.fmtBytes(200 * 1024 * 1024)).toBe('200 MiB');
    expect(F.fmtBps(940e6)).toBe('940 Mbit/s');
    expect(F.fmtBps(5)).toBe('5 bit/s');
    expect(F.fmtBps(undefined)).toBeNull();
    expect(F.fmtCount(1234567)).toBe('1,234,567');
    expect(F.fmtCount(null)).toBeNull();
    expect(F.fmtRatio(null)).toBeNull();
    expect(F.fmtRatio(0.5)).toBe('50.0 %');
    expect(F.fmtPercent(12.345)).toBe('12.3 %');
    expect(F.fmtPercent(null)).toBeNull();
    expect(F.fmtTs(Date.UTC(2026, 0, 2, 3, 4, 5))).toBe('2026-01-02 03:04:05 UTC');
    expect(F.fmtTs(null)).toBeNull();
    expect(F.fmtDuration(90_061_000)).toBe('1d 1h');
    expect(F.fmtDuration(3_720_000)).toBe('1h 2m');
    expect(F.fmtDuration(61_000)).toBe('1m 1s');
    expect(F.fmtDuration(5000)).toBe('5s');
    expect(F.fmtDuration(-1)).toBeNull();
    expect(F.fmtAgo(1000, 6000)).toBe('5s ago');
    expect(F.fmtAgo(null, 1)).toBeNull();
    expect(F.fmtText('')).toBeNull();
    expect(F.fmtText('a')).toBe('a');
    expect(F.fmtBool(null)).toBeNull();
    expect(F.fmtBool(true)).toBe('yes');
    expect(F.fmtBool(false)).toBe('no');
    expect(F.humanize('fail_open')).toBe('Fail open');
    expect(F.fmtMbps(2500)).toBe('2.5 Gbit/s');
    expect(F.fmtMbps(100)).toBe('100 Mbit/s');
    expect(F.fmtMbps(null)).toBeNull();
  });

  it('formats metrics in every unit', () => {
    expect(F.fmtMetric(null, 'percent')).toBeNull();
    expect(F.fmtMetric(50, 'percent')).toBe('50.0 %');
    expect(F.fmtMetric(1024, 'bytes')).toBe('1.00 KiB');
    expect(F.fmtMetric(1000, 'bits_per_second')).toBe('1.0 kbit/s');
    expect(F.fmtMetric(3, 'count')).toBe('3');
    expect(F.fmtMetric(2.5, 'per_second')).toBe('2.5 /s');
    expect(F.fmtMetric(12.4, 'milliseconds')).toBe('12 ms');
    expect(F.fmtMetric(65, 'seconds')).toBe('1m 5s');
    expect(F.fmtMetric(0.25, 'ratio')).toBe('25.0 %');
    expect(F.fmtMetric(41.625, 'celsius')).toBe('41.6 °C');
    expect(F.fmtMetric(4_051_806_000, 'hertz')).toBe('4.05 GHz');
    expect(F.fmtMetric(800_000_000, 'hertz')).toBe('800 MHz');
    expect(F.fmtMetric(999, 'hertz')).toBe('999 Hz');
    expect(F.fmtMetric(null, 'celsius')).toBeNull();
  });
});

describe('dom and sparkline', () => {
  it('builds elements with attributes, handlers and text only', () => {
    const click = vi.fn();
    const el = h('button', { class: 'a', onclick: click, disabled: false, 'aria-label': 'x', dataset: { k: 1, n: null }, hidden: true, style: 'color: red' }, 'a', 1, null, ['b', h('span', null, 'c')]);
    el.click();
    expect(click).toHaveBeenCalled();
    expect(el.textContent).toBe('a1bc');
    expect(el.dataset['k']).toBe('1');
    expect(el.hasAttribute('hidden')).toBe(true);
    expect(el.style.color).toBe('red');
    const evil = h('div', null, '<img src=x onerror=alert(1)>');
    expect(evil.querySelector('img')).toBeNull();
    replace(el, 'z');
    expect(el.textContent).toBe('z');
    expect(svg('svg', { width: 1 }).namespaceURI).toBe('http://www.w3.org/2000/svg');
  });

  it('draws gaps for missing samples and "—" without samples', () => {
    expect(sparkSegments([], 10, 10)).toEqual([]);
    expect(sparkSegments([1, null, 2, 3], 30, 10)).toHaveLength(2);
    expect(sparkSegments([5], 10, 10, 10)).toEqual(['0.0,5.0']);
    expect(sparkline([null]).textContent).toBe('—');
    const s = sparkline([1, 2, 3], { label: 'cpu', max: 100 });
    expect(s.getAttribute('aria-label')).toBe('cpu');
    expect(s.querySelectorAll('polyline')).toHaveLength(1);
  });
});
