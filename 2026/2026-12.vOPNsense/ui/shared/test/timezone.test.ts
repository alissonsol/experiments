// Requirements: LOG-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42dfe482-89d5-4431-a128-5df513794a82
// Display time zone (LOG-001): host zone by default with the zone shown,
// UTC selectable per session; time filters and the exception expiry parse
// wall time in the selected zone; the header toggle re-renders the view.
import { afterEach, describe, expect, it } from 'vitest';
import { mountApp, type AppHandle } from '../src/app';
import { WebAudioEngine, type AudioContextLike } from '../src/audio/engine';
import { timeFilter, zoneLabel } from '../src/components/timeFilter';
import { timeZoneToggle } from '../src/components/timeZone';
import { fmtTs } from '../src/format';
import { effect } from '../src/store/signal';
import { Scope } from '../src/store/scope';
import { AppStore } from '../src/store/store';
import {
  activeZone,
  currentZone,
  detectHostZone,
  fmtOffset,
  isValidZone,
  parseWallTime,
  setHostZone,
  setTimeMode,
  TIME_MODE_KEY,
  timeDisplay,
  wallTime,
  zoneName,
  zoneOffsetMs,
  type PrefStorage,
} from '../src/time';
import { FakeAudioContext, FakeTransport, NOW } from './fixtures';
import { answerDialog, click, mountView, settle, text, type Mounted } from './harness';

class MemStorage implements PrefStorage {
  readonly items = new Map<string, string>();
  getItem(k: string): string | null {
    return this.items.get(k) ?? null;
  }
  setItem(k: string, v: string): void {
    this.items.set(k, v);
  }
}

const mem = new MemStorage();
let m: Mounted | null = null;
let app: AppHandle | null = null;

afterEach(() => {
  m?.dispose();
  m = null;
  app?.dispose();
  app = null;
  document.body.innerHTML = '';
  setTimeMode('host', mem);
  setHostZone('UTC');
});

const T = Date.UTC(2026, 0, 2, 3, 4, 5);
const SUMMER = Date.UTC(2026, 6, 1, 12, 0, 0);

describe('zone helpers', () => {
  it('validates and detects zones', () => {
    expect(isValidZone('Europe/Berlin')).toBe(true);
    expect(isValidZone('Not/AZone')).toBe(false);
    expect(isValidZone('')).toBe(false);
    expect(isValidZone(detectHostZone())).toBe(true);
    expect(setHostZone('Not/AZone')).toBe(false);
    expect(timeDisplay.peek().hostZone).toBe('UTC');
    expect(zoneName('Etc/UTC')).toBe('UTC');
    expect(zoneName('Asia/Kolkata')).toBe('Asia/Kolkata');
  });

  it('computes wall time and offsets across DST', () => {
    expect(wallTime(T, 'Europe/Berlin')).toEqual({ year: 2026, month: 1, day: 2, hour: 4, minute: 4, second: 5 });
    expect(wallTime(T, 'UTC').hour).toBe(3);
    expect(zoneOffsetMs(T, 'Europe/Berlin')).toBe(3_600_000);
    expect(zoneOffsetMs(SUMMER, 'Europe/Berlin')).toBe(7_200_000);
    expect(zoneOffsetMs(T + 999, 'America/New_York')).toBe(-5 * 3_600_000);
    expect(fmtOffset(3_600_000, 'Europe/Berlin')).toBe('UTC+01:00');
    expect(fmtOffset(-(5 * 60 + 30) * 60_000, 'X/Y')).toBe('UTC-05:30');
    expect(fmtOffset(0, 'Etc/UTC')).toBe('UTC');
    expect(fmtOffset(0, 'Europe/London')).toBe('UTC+00:00');
  });

  it('parses wall time in a zone, including DST gaps and overlaps', () => {
    expect(parseWallTime('2026-12-14T10:00', 'UTC')).toBe(Date.UTC(2026, 11, 14, 10));
    expect(parseWallTime('2026-12-14T10:00:30', 'Europe/Berlin')).toBe(Date.UTC(2026, 11, 14, 9, 0, 30));
    expect(parseWallTime('2026-07-01T14:00', 'Europe/Berlin')).toBe(SUMMER);
    expect(parseWallTime('2026-12-14T10:00', 'Asia/Kolkata')).toBe(Date.UTC(2026, 11, 14, 4, 30));
    // 2026-03-29 02:30 does not exist in Berlin: resolves forward to 03:30 CEST.
    expect(parseWallTime('2026-03-29T02:30', 'Europe/Berlin')).toBe(Date.UTC(2026, 2, 29, 1, 30));
    // 2026-10-25 02:30 occurs twice in Berlin: the earlier (CEST) instant wins.
    expect(parseWallTime('2026-10-25T02:30', 'Europe/Berlin')).toBe(Date.UTC(2026, 9, 25, 0, 30));
    for (const bad of ['', 'yesterday', '2026-02-30T10:00', '2026-13-01T00:00', '2026-01-01T24:00', '2026-01-00T10:00']) {
      expect(parseWallTime(bad, 'UTC')).toBeNull();
    }
  });
});

describe('display preference', () => {
  it('defaults to the host zone and shows it; UTC is selectable and kept for the session', () => {
    expect(timeDisplay.peek().mode).toBe('host');
    expect(fmtTs(T)).toBe('2026-01-02 03:04:05 UTC');
    setHostZone('Europe/Berlin');
    expect(activeZone()).toBe('Europe/Berlin');
    expect(fmtTs(T)).toBe('2026-01-02 04:04:05 UTC+01:00');
    expect(fmtTs(SUMMER)).toBe('2026-07-01 14:00:00 UTC+02:00');
    expect(fmtTs(T, 'America/New_York')).toBe('2026-01-01 22:04:05 UTC-05:00');
    const storage = new MemStorage();
    setTimeMode('utc', storage);
    expect(storage.getItem(TIME_MODE_KEY)).toBe('utc');
    expect(currentZone()).toBe('UTC');
    expect(fmtTs(T)).toBe('2026-01-02 03:04:05 UTC');
    expect(fmtTs(null)).toBeNull();
  });

  it('tolerates failing storage and notifies dependants on a change', () => {
    const seen: string[] = [];
    const stop = effect(() => {
      seen.push(fmtTs(T) ?? '');
    });
    setHostZone('Asia/Kolkata');
    setTimeMode('utc', {
      getItem: () => null,
      setItem: () => {
        throw new Error('quota');
      },
    });
    setTimeMode('utc', null);
    stop();
    expect(seen).toEqual(['2026-01-02 03:04:05 UTC', '2026-01-02 08:34:05 UTC+05:30', '2026-01-02 03:04:05 UTC']);
  });

  it('the store exposes the preference', () => {
    expect(new AppStore().time).toBe(timeDisplay);
  });
});

describe('time inputs', () => {
  it('time filters name the zone and parse in it', () => {
    setHostZone('Europe/Berlin');
    const got: (number | null)[] = [];
    const el = timeFilter('From', (ms) => got.push(ms));
    expect(text(el)).toContain('From (Europe/Berlin)');
    const input = el.querySelector('input') as HTMLInputElement;
    input.value = '2026-12-14T10:00';
    input.dispatchEvent(new Event('change'));
    input.value = '';
    input.dispatchEvent(new Event('change'));
    expect(got).toEqual([Date.UTC(2026, 11, 14, 9), null]);
    setTimeMode('utc', mem);
    expect(zoneLabel('To')).toBe('To (UTC)');
  });

  it('event filters of the filtering view use the host zone', async () => {
    setHostZone('Europe/Berlin');
    m = await mountView('filtering', 'events');
    expect(text(m.el)).toContain('From (Europe/Berlin)');
    const [from] = [...m.el.querySelectorAll('input[type="datetime-local"]')] as HTMLInputElement[];
    (from as HTMLInputElement).value = '2026-12-14T10:00';
    (from as HTMLInputElement).dispatchEvent(new Event('change'));
    await settle();
    expect(m.transport.callsTo('GET', '/filtering/events').at(-1)?.path ?? '').toContain(`from=${Date.UTC(2026, 11, 14, 9)}`);
  });

  it('exception expiry is entered in the display zone and validated', async () => {
    setHostZone('Europe/Berlin');
    m = await mountView('filtering', 'exceptions');
    await click(m.el, 'Add exception');
    expect(text(document.body)).toContain('Expires (Europe/Berlin');
    await answerDialog({ scope: 'ip:1.2.3.4', control: 'ids_rule', value: '1', expires: '2026-12-31T01:00', reason: 'r' });
    expect(m.transport.callsTo('POST', '/exceptions')[0]?.body).toMatchObject({ expires_at: Date.UTC(2026, 11, 31) });
    await click(m.el, 'Add exception');
    await answerDialog({ scope: 'ip:1.2.3.4', control: 'ids_rule', value: '1', expires: 'next week', reason: 'r' });
    expect(text(m.ctx.notify.el)).toContain('invalid expiry');
    expect(m.transport.callsTo('POST', '/exceptions')).toHaveLength(1);
  });
});

describe('header toggle', () => {
  it('switches between host zone and UTC', () => {
    setHostZone('Europe/Berlin');
    const scope = new Scope();
    const storage = new MemStorage();
    const el = timeZoneToggle(scope, storage);
    const button = (): HTMLButtonElement => el.querySelector('button') as HTMLButtonElement;
    expect(button().textContent).toBe('Times: host (Europe/Berlin)');
    expect(button().getAttribute('aria-pressed')).toBe('false');
    button().click();
    expect(button().textContent).toBe('Times: UTC');
    expect(button().getAttribute('aria-pressed')).toBe('true');
    expect(storage.getItem(TIME_MODE_KEY)).toBe('utc');
    button().click();
    expect(timeDisplay.peek().mode).toBe('host');
    scope.dispose();
  });

  it('re-renders the current view in the selected zone', async () => {
    setHostZone('Europe/Berlin');
    const root = document.createElement('div');
    document.body.appendChild(root);
    const audio = new FakeAudioContext();
    app = mountApp({
      root,
      transport: new FakeTransport(),
      audio: new WebAudioEngine(() => audio as unknown as AudioContextLike),
      store: new AppStore({ now: () => NOW }),
      location: { hash: '#/proxy/transactions' },
      events: new EventTarget(),
    });
    await settle();
    expect(text(root)).toContain('From (Europe/Berlin)');
    expect(text(root)).toContain('UTC+01:00');
    (root.querySelector('.time-zone-toggle') as HTMLButtonElement).click();
    await settle();
    expect(text(root)).toContain('From (UTC)');
    expect(text(root)).not.toContain('UTC+01:00');
    expect(text(root)).toContain('Times: UTC');
  });
});
