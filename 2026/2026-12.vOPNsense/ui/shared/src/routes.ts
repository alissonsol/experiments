// Requirements: GUI-001, MON-001, CFG-001, CFG-002, FLT-001, FLT-002, PXY-001, PXY-002, PXY-003, PRX-008
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4268229d-2eb9-412e-9ca2-e301fe6c1cc0
// The route table shared by both GUI entries (design 21.1/21.2). Tabs are
// in the fixed order Monitoring, Configuration, Filtering, Proxy; both
// entries register this exact table, so tab parity is structural.

/** Primary tabs in their fixed order (GUI-001). */
export const TAB_ORDER = Object.freeze(['monitoring', 'configuration', 'filtering', 'proxy'] as const);

/** A primary tab. */
export type TabId = (typeof TAB_ORDER)[number];

/** One sub-view of a tab. */
export interface ViewDef {
  readonly id: string;
  readonly label: string;
}

/** One tab with its sub-views. */
export interface RouteDef {
  readonly tab: TabId;
  readonly label: string;
  readonly views: readonly ViewDef[];
}

function v(id: string, label: string): ViewDef {
  return Object.freeze({ id, label });
}

function tab(t: TabId, label: string, views: ViewDef[]): RouteDef {
  return Object.freeze({ tab: t, label, views: Object.freeze(views) });
}

/** The route table (design 21.2). */
export const ROUTES: readonly RouteDef[] = Object.freeze([
  tab('monitoring', 'Monitoring', [
    v('overview', 'Overview'),
    v('host', 'Host'),
    v('vm', 'VM'),
    v('opnsense', 'OPNsense'),
    v('interfaces', 'Interfaces'),
    v('security', 'Security health'),
    v('proxy-cache', 'Proxy & cache health'),
    v('timeline', 'Operations & events'),
  ]),
  tab('configuration', 'Configuration', [
    v('setup', 'Setup wizard'),
    v('network', 'Network'),
    v('firewall', 'Firewall & Segmentation'),
    v('inspection', 'Inspection & Exclusions'),
    v('clients', 'Clients & Enrollment'),
    v('ca', 'CA'),
    v('proxy-cache', 'Proxy & Cache'),
    v('antivirus', 'Antivirus limits'),
    v('storage', 'Storage & Retention'),
    v('updates', 'Updates & Advisories'),
    v('backups', 'Backups & Restore'),
    v('vm', 'VM & Resources'),
    v('startup', 'Startup'),
    v('failure', 'Failure behavior'),
    v('diagnostics', 'Diagnostics'),
    v('deactivate', 'Deactivate & Restore'),
    v('components', 'Components & Compatibility'),
  ]),
  tab('filtering', 'Filtering', [
    v('events', 'Events'),
    v('statistics', 'Statistics'),
    v('coverage', 'Coverage'),
    v('rules', 'Rules'),
    v('exceptions', 'Exceptions'),
  ]),
  tab('proxy', 'Proxy', [
    v('clients', 'Clients'),
    v('cache', 'Cache inventory'),
    v('quarantine', 'Quarantine'),
    v('transactions', 'Transactions'),
    v('metrics', 'Metrics'),
    v('direct', 'Direct/tunnel traffic'),
  ]),
]);

/** A resolved location. */
export interface Route {
  readonly tab: TabId;
  readonly view: string;
}

/** Default route. */
export const DEFAULT_ROUTE: Route = Object.freeze({ tab: 'monitoring', view: 'overview' });

/** Looks up a tab definition. */
export function routeDef(t: TabId): RouteDef {
  const def = ROUTES.find((r) => r.tab === t);
  if (!def) throw new Error(`unknown tab ${t}`);
  return def;
}

/** Parses `#/tab/view`; unknown parts fall back to the defaults. */
export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, '').split(/[/?]/);
  const def = ROUTES.find((r) => r.tab === parts[0]);
  if (!def) return DEFAULT_ROUTE;
  const first = def.views[0] as ViewDef;
  const view = def.views.find((x) => x.id === parts[1]) ?? first;
  return { tab: def.tab, view: view.id };
}

/** Hash of a route. */
export function routeHref(r: Route): string {
  return `#/${r.tab}/${r.view}`;
}
