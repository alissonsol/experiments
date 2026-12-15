// Requirements: GUI-001, MON-001, CFG-001, CFG-002, FLT-001, FLT-002, PXY-001, PXY-002, PXY-003, PRX-008
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e616aa-6f5e-4d52-8c7b-0d6b2ff746e6
// Tab parity (design 21.1): the route table has the four primary tabs in
// the fixed order Monitoring, Configuration, Filtering, Proxy with the
// sub-views of design 21.2; every tab module implements exactly its route
// views; and every GUI entry (browser, and the native shell's frontend
// when present) registers the identical route table and tab modules.
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ENTRY as WEB_ENTRY } from '../../web/src/entry';
import { DEFAULT_ROUTE, parseRoute, routeDef, routeHref, ROUTES, TAB_ORDER } from '../src/routes';
import { TABS } from '../src/tabs/index';
import type { TabModule } from '../src/view';
import type { RouteDef } from '../src/routes';

/** The expected table (design 21.2). */
const EXPECTED: Record<string, string[]> = {
  Monitoring: ['Overview', 'Host', 'VM', 'OPNsense', 'Interfaces', 'Security health', 'Proxy & cache health', 'Operations & events'],
  Configuration: [
    'Setup wizard',
    'Network',
    'Firewall & Segmentation',
    'Inspection & Exclusions',
    'Clients & Enrollment',
    'CA',
    'Proxy & Cache',
    'Antivirus limits',
    'Storage & Retention',
    'Updates & Advisories',
    'Backups & Restore',
    'VM & Resources',
    'Startup',
    'Failure behavior',
    'Diagnostics',
    'Deactivate & Restore',
    'Components & Compatibility',
  ],
  Filtering: ['Events', 'Statistics', 'Coverage', 'Rules', 'Exceptions'],
  Proxy: ['Clients', 'Cache inventory', 'Quarantine', 'Transactions', 'Metrics', 'Direct/tunnel traffic'],
};

/** Serialisable shape of what an entry registers. */
function shape(routes: readonly RouteDef[], tabs: readonly TabModule[]): unknown {
  return {
    routes: routes.map((r) => ({ tab: r.tab, label: r.label, views: r.views.map((v) => [v.id, v.label]) })),
    tabs: tabs.map((t) => ({ tab: t.tab, views: Object.keys(t.views) })),
  };
}

/** Frontend entries of the GUIs; each module exports `ENTRY = { name, routes, tabs }`. */
const NATIVE_ENTRY = resolve(import.meta.dirname, '../../native/src-ui/entry.ts');
const NATIVE_SRC_UI = resolve(import.meta.dirname, '../../native/src-ui');

describe('route table', () => {
  it('has the four primary tabs in fixed order', () => {
    expect(TAB_ORDER).toEqual(['monitoring', 'configuration', 'filtering', 'proxy']);
    expect(ROUTES.map((r) => r.tab)).toEqual([...TAB_ORDER]);
    expect(ROUTES.map((r) => r.label)).toEqual(['Monitoring', 'Configuration', 'Filtering', 'Proxy']);
  });

  it('has the sub-views of design 21.2', () => {
    const actual = Object.fromEntries(ROUTES.map((r) => [r.label, r.views.map((v) => v.label)]));
    expect(actual).toEqual(EXPECTED);
    for (const r of ROUTES) expect(new Set(r.views.map((v) => v.id)).size).toBe(r.views.length);
  });

  it('is immutable', () => {
    expect(Object.isFrozen(ROUTES)).toBe(true);
    expect(Object.isFrozen(ROUTES[0])).toBe(true);
    expect(Object.isFrozen(ROUTES[0]?.views)).toBe(true);
  });

  it('tab modules follow the same order and implement exactly the route views', () => {
    expect(TABS.map((t) => t.tab)).toEqual([...TAB_ORDER]);
    for (const t of TABS) expect(Object.keys(t.views)).toEqual(routeDef(t.tab).views.map((v) => v.id));
  });

  it('parses and builds hashes with safe fallbacks', () => {
    expect(parseRoute('#/proxy/cache')).toEqual({ tab: 'proxy', view: 'cache' });
    expect(parseRoute('#/filtering/rules?x=1')).toEqual({ tab: 'filtering', view: 'rules' });
    expect(parseRoute('#/filtering/nope')).toEqual({ tab: 'filtering', view: 'events' });
    expect(parseRoute('#/admin')).toEqual(DEFAULT_ROUTE);
    expect(parseRoute('')).toEqual(DEFAULT_ROUTE);
    expect(routeHref({ tab: 'configuration', view: 'ca' })).toBe('#/configuration/ca');
    expect(() => routeDef('bogus' as never)).toThrow('unknown tab');
  });
});

describe('entry parity', () => {
  it('the browser entry registers the shared route table and tabs', () => {
    expect(WEB_ENTRY.routes).toBe(ROUTES);
    expect(WEB_ENTRY.tabs).toBe(TABS);
    expect(shape(WEB_ENTRY.routes, WEB_ENTRY.tabs)).toEqual(shape(ROUTES, TABS));
  });

  // Skipped (and reported as skipped) only while the native frontend does
  // not exist; once ui/native/src-ui exists its entry.ts is mandatory.
  it.skipIf(!existsSync(NATIVE_SRC_UI))('the native entry registers the identical route table', async () => {
    expect(existsSync(NATIVE_ENTRY), `${NATIVE_ENTRY} must exist`).toBe(true);
    const mod = (await import(/* @vite-ignore */ NATIVE_ENTRY)) as { ENTRY: { routes: readonly RouteDef[]; tabs: readonly TabModule[] } };
    expect(shape(mod.ENTRY.routes, mod.ENTRY.tabs)).toEqual(shape(WEB_ENTRY.routes, WEB_ENTRY.tabs));
  });
});
