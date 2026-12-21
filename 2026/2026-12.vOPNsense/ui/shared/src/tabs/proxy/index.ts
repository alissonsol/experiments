// Requirements: PXY-001, PXY-002, PXY-003, PRX-003, PRX-007, PRX-008, CACHE-008, AV-005, LOG-002, LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423c6d08-906a-4f35-8247-94c06721ae92
// Proxy tab (design 21.2): clients (enrolled vs direct with reasons,
// binding, CA generation, probe and actions), the verified cache inventory
// with its uncertainty banner, quarantine, transactions, metrics with
// explicit denominators, and a separately labelled direct/tunnel summary.
import { actionButton } from '../../components/action';
import { confirmDialog, formDialog } from '../../components/dialog';
import { exportDataset } from '../../components/exporter';
import { DataTable } from '../../components/table';
import { timeFilter } from '../../components/timeFilter';
import { badge, val } from '../../components/value';
import { h } from '../../dom';
import { fmtBytes, fmtCount, fmtTs, humanize } from '../../format';
import type {
  CacheEntryState,
  CacheInventoryQuery,
  CacheObject,
  ClientStatus,
  ClientView,
  Freshness,
  ProxyResult,
  ProxyTransaction,
  ProxyTransactionQuery,
  QuarantineItem,
  TrafficCounters,
} from '../../generated/index';
import { directReasonLabel, outcomeLabel, RESULT_LABEL, TREATMENT_LABEL } from '../../i18n/en';
import { routeDef } from '../../routes';
import { resource } from '../../store/resource';
import { signal } from '../../store/signal';
import { grid, kv, loaded, panel, reactive, toolbar, type TabModule, type ViewContext, type ViewFactory } from '../../view';
import { ratioText } from '../monitoring/index';
import { dhcpClients } from './dhcp';
import { clientSetup } from '../../components/enrollment';

/** Enrollment status labels (PRX-008: enrolled vs direct). */
export const CLIENT_STATUS_LABEL: Record<ClientStatus, string> = {
  pending: 'Pending',
  authorized_unverified: 'Enrolled (trust not verified)',
  active: 'Enrolled (verified)',
  disabled: 'Disabled',
  direct: 'Direct',
};

function clientActions(ctx: ViewContext, v: ClientView): HTMLElement {
  const id = v.client.id;
  return toolbar(
    actionButton({
      label: 'Arm probe', notify: ctx.notify, run: () => ctx.api.clientAction(id, 'probe-arm'),
      onDone: () => ctx.notify.info(`Once the probe is armed, open the LAN setup page on ${v.client.display_name} and run the browser check. Enter its code here with Verify code.`),
    }),
    actionButton({
      label: 'Verify code',
      notify: ctx.notify,
      run: async () => {
        const r = await formDialog({ title: `Verify ${v.client.display_name}`, message: 'Type the verification code shown on the client after the trust probe.', fields: [{ name: 'code', label: 'Code', required: true }] });
        if (!r) return null;
        const res = await ctx.api.verifyCode(id, { code: r['code'] ?? '' });
        ctx.store.invalidate('clients');
        ctx.notify.success(`${res.client.display_name}: ${CLIENT_STATUS_LABEL[res.client.status]}`);
        return res;
      },
    }),
    v.client.status === 'disabled'
      ? actionButton({ label: 'Enable', notify: ctx.notify, run: () => ctx.api.clientAction(id, 'enable') })
      : actionButton({ label: 'Disable', notify: ctx.notify, run: () => ctx.api.clientAction(id, 'disable') }),
    actionButton({
      label: 'De-enroll',
      kind: 'danger',
      notify: ctx.notify,
      run: async () => {
        const r = await formDialog({
          title: `De-enroll ${v.client.display_name}`,
          message: 'Interception stops for this client; remove the CA on the device afterwards.',
          fields: [
            { name: 'reason', label: 'Reason', required: true },
            { name: 'keep', label: 'Keep as a direct-routed client', type: 'checkbox', value: 'true' },
          ],
          danger: true,
        });
        if (!r) return null;
        return ctx.api.deEnroll(id, { reason: r['reason'] ?? '', keep_as_direct: r['keep'] === 'true' });
      },
    }),
  );
}

function clients(ctx: ViewContext): HTMLElement {
  const list = resource(ctx.scope, ctx.store, () => ctx.api.clients(), { topics: ['clients', 'operations'] });
  const table = new DataTable<ClientView>({
    label: 'Clients',
    rowKey: (v) => v.client.id,
    initialSort: { id: 'name', dir: 'asc' },
    rowHeight: 40,
    columns: [
      { id: 'name', label: 'Client', value: (v) => v.client.display_name },
      { id: 'kind', label: 'Kind', value: (v) => humanize(v.client.kind) },
      {
        id: 'status',
        label: 'Status',
        value: (v) => CLIENT_STATUS_LABEL[v.client.status],
        render: (v) => badge(CLIENT_STATUS_LABEL[v.client.status], `client-${v.client.status}`),
      },
      { id: 'reason', label: 'Direct reason', value: (v) => directReasonLabel(v.client.reason) },
      {
        id: 'binding',
        label: 'Binding',
        value: (v) => (v.binding ? `${v.binding.mac} @ ${v.binding.network_id}${v.binding.vlan_id === null ? '' : ` VLAN ${v.binding.vlan_id}`}` : null),
        render: (v) =>
          v.binding
            ? h('span', null, `${v.binding.mac} @ ${v.binding.network_id}${v.binding.vlan_id === null ? '' : ` VLAN ${v.binding.vlan_id}`}`, v.binding.conflict ? badge('conflict', 'conflict') : null, v.binding.verified_at === null ? badge('unverified', 'stale') : null)
            : val(null, 'no binding'),
      },
      { id: 'addresses', label: 'Addresses', value: (v) => (v.addresses.length ? v.addresses.join(', ') : null) },
      { id: 'ca', label: 'CA generation', value: (v) => v.client.ca_generation },
      {
        id: 'probe',
        label: 'Last probe',
        value: (v) => v.client.last_probe_at,
        render: (v) => val(v.client.last_probe_at === null ? null : `${fmtTs(v.client.last_probe_at) ?? ''} (${v.client.last_probe_result ?? 'no result'})`, 'never probed'),
      },
      { id: 'trust', label: 'Trust failures', value: (v) => (v.client.trust_failed ? 'yes' : 'no') },
      { id: 'actions', label: 'Actions', value: () => null, sortable: false, render: (v) => clientActions(ctx, v) },
    ],
  });
  ctx.scope.effect(() => table.setRows(list.state.get().value?.clients ?? []));
  return h(
    'div',
    null,
    h('h1', null, 'Clients'),
    clientSetup(ctx),
    dhcpClients(ctx),
    h('h2', null, 'Configured clients'),
    actionButton({
      label: 'Authorize client',
      kind: 'primary',
      notify: ctx.notify,
      run: async () => {
        const cfg = ctx.config.applied.peek().value?.config ?? (await ctx.api.config().catch(() => null))?.config;
        const r = await formDialog({
          title: 'Authorize client binding',
          fields: [
            { name: 'name', label: 'Display name', required: true },
            { name: 'mac', label: 'MAC address', required: true },
            { name: 'network', label: 'Network', required: true },
            { name: 'ip', label: 'DHCPv4 reservation (required unless the network is managed)' },
            { name: 'duid', label: 'DHCPv6 DUID (optional)' },
            { name: 'managed', label: 'Managed network member', type: 'checkbox' },
            { name: 'enroll', label: 'Enroll for interception', type: 'checkbox', value: 'true' },
          ],
          check: (v) => {
            const name = (v['network'] ?? '').trim();
            const net = cfg && [...(cfg.lan.untagged ? [cfg.lan.untagged] : []), ...cfg.vlans.map((x) => x.net)].find((n) => n.name === name);
            // The controller names an unknown network itself.
            if (!net || net.managed_network) return null;
            if (v['managed'] === 'true') return `${name} is not a managed network. Clear "Managed network member".`;
            return net.v4 && !v['ip']?.trim() ? `Enter the DHCPv4 reservation: ${name} is not a managed network.` : null;
          },
        });
        if (!r) return null;
        return ctx.api.authorizeClient({
          display_name: r['name'] ?? '',
          kind: r['managed'] === 'true' ? 'managed_network_member' : 'device',
          mac: (r['mac'] ?? '').trim(),
          network: (r['network'] ?? '').trim(),
          dhcp4_reservation: r['ip']?.trim() || null,
          duid: r['duid']?.trim() || null,
          enroll: r['enroll'] === 'true',
        });
      },
    }),
    reactive(ctx.scope, () => {
      const t = list.current();
      if (t.value === null) return val(null, t.error ?? 'loading');
      const enrolled = t.value.clients.filter((c) => c.client.status === 'active' || c.client.status === 'authorized_unverified').length;
      const direct = t.value.clients.filter((c) => c.client.status === 'direct').length;
      return h('p', null, `Enrolled: ${enrolled} · Direct: ${direct} · Total: ${t.value.clients.length}`);
    }),
    table.el,
  );
}

/** Freshness / revalidation status text. */
export function freshnessText(f: Freshness): string {
  switch (f.kind) {
    case 'fresh':
      return f.until === null ? 'fresh' : `fresh until ${fmtTs(f.until) ?? ''}`;
    case 'stale':
      return 'stale';
    case 'revalidation_required':
      return 'revalidation required';
    case 'revalidated':
      return `revalidated ${fmtTs(f.at) ?? ''}`;
    case 'unknown':
      return 'unknown';
  }
}

const STATES: readonly CacheEntryState[] = ['reusable', 'quarantined', 'invalidated', 'unavailable'];

function cacheInventory(ctx: ViewContext): HTMLElement {
  const query = signal<Partial<CacheInventoryQuery>>({ state: 'reusable', dir: 'desc', limit: 1000 });
  const inv = resource(ctx.scope, ctx.store, () => ctx.api.cacheInventory(query.peek()), { topics: ['cache'], refreshMs: 15_000 });
  const selected = signal<ReadonlySet<string>>(new Set());
  const table = new DataTable<CacheObject>({
    label: 'Cache inventory',
    rowKey: (o) => o.key_hash,
    selectable: true,
    onSelectionChange: (k) => selected.set(new Set(k)),
    initialSort: { id: 'last_request', dir: 'desc' },
    notify: ctx.notify,
    exporter: (format) => exportDataset(ctx.api, 'cache_inventory', format, { save: ctx.save }),
    columns: [
      { id: 'url', label: 'Source URL (sanitized)', value: (o) => o.sanitized_url },
      { id: 'origin', label: 'Origin', value: (o) => o.origin_host },
      { id: 'name', label: 'Name', value: (o) => o.name },
      { id: 'size', label: 'Size (bytes)', value: (o) => o.size, render: (o) => val(`${fmtCount(o.size) ?? ''} B`, fmtBytes(o.size) ?? undefined) },
      { id: 'retrieved', label: 'First retrieved', value: (o) => o.first_retrieved, render: (o) => val(fmtTs(o.first_retrieved)) },
      { id: 'last_request', label: 'Last request', value: (o) => o.last_request, render: (o) => val(fmtTs(o.last_request)) },
      { id: 'last_hit', label: 'Last hit', value: (o) => o.last_hit, render: (o) => val(fmtTs(o.last_hit), 'no hit observed') },
      {
        id: 'requests',
        label: 'Requests / hits',
        value: (o) => o.requests,
        render: (o) => val(`${o.requests} / ${o.hits}`, `tracked since ${fmtTs(o.tracking_since) ?? ''}`),
      },
      { id: 'freshness', label: 'Freshness', value: (o) => freshnessText(o.freshness) },
      { id: 'inspection', label: 'Inspection', value: (o) => outcomeLabel(o.inspection) },
      { id: 'state', label: 'State', value: (o) => o.state, render: (o) => badge(o.state, `cache-${o.state}`) },
      { id: 'verified', label: 'Residency verified', value: (o) => o.residency_verified_at, render: (o) => val(fmtTs(o.residency_verified_at), 'not verified') },
    ],
  });
  ctx.scope.effect(() => {
    const v = inv.state.get().value;
    // PXY-001: only verified residents are listed as resident objects.
    const objects = v?.objects ?? [];
    table.setRows(query.peek().state === 'reusable' ? objects.filter((o) => o.residency_verified_at !== null) : objects);
  });
  const search = h('input', {
    type: 'search',
    placeholder: 'Search origin or name',
    'aria-label': 'Search cache',
    onchange: (e: Event) => {
      query.set({ ...query.peek(), q: (e.target as HTMLInputElement).value || null });
      void inv.reload();
    },
  });
  const stateSel = h(
    'select',
    {
      'aria-label': 'Entry state',
      onchange: (e: Event) => {
        query.set({ ...query.peek(), state: ((e.target as HTMLSelectElement).value || null) as CacheEntryState | null });
        void inv.reload();
      },
    },
    STATES.map((s) => h('option', { value: s, selected: s === 'reusable' }, s === 'reusable' ? 'verified resident (reusable)' : s)),
  );
  return h(
    'div',
    null,
    h('h1', null, 'Cache inventory'),
    reactive(ctx.scope, () => {
      const t = inv.current();
      const v = t.value;
      if (v === null) return h('div', { class: 'banner warning', role: 'status' }, 'Cache inventory unavailable', t.error ? `: ${t.error}` : '', '. No object is asserted resident.');
      const uncertain = v.uncertain || v.reconciled_at === null;
      return h(
        'div',
        { class: `banner ${uncertain ? 'warning' : 'info'}`, role: 'status' },
        uncertain
          ? 'Residency is uncertain (reconciliation pending, e.g. after a restart). Only objects with a verification time are listed as resident.'
          : 'Residency verified.',
        ` Last reconciliation: ${fmtTs(v.reconciled_at) ?? 'never'} · collected ${fmtTs(t.collectedAt) ?? ''}${t.status === 'stale' ? ' (stale)' : ''}`,
      );
    }),
    h('div', { class: 'filters' }, search, stateSel),
    toolbar(
      reactive(ctx.scope, () =>
        actionButton({
          label: `Remove selected (${selected.get().size})`,
          kind: 'danger',
          notify: ctx.notify,
          confirm: () => confirmDialog({ title: 'Remove cached objects', message: `${selected.peek().size} object(s) are removed from the cache.`, danger: true }),
          run: async () => {
            const keys = [...selected.peek()];
            if (keys.length === 0) throw new Error('select at least one object');
            const results = await Promise.all(keys.map((k) => ctx.api.removeCacheObject(k)));
            return results[0];
          },
        }),
      ),
    ),
    table.el,
  );
}

function quarantine(ctx: ViewContext): HTMLElement {
  const q = resource(ctx.scope, ctx.store, () => ctx.api.quarantine(), { topics: ['cache', 'operations'] });
  const table = new DataTable<QuarantineItem>({
    label: 'Quarantine',
    rowKey: (i) => i.id,
    initialSort: { id: 'stored', dir: 'desc' },
    columns: [
      { id: 'url', label: 'Source URL (sanitized)', value: (i) => i.sanitized_url },
      { id: 'origin', label: 'Origin', value: (i) => i.origin_host },
      { id: 'size', label: 'Size', value: (i) => i.size, render: (i) => val(fmtBytes(i.size)) },
      { id: 'declared', label: 'Declared length', value: (i) => i.declared_length, render: (i) => val(fmtBytes(i.declared_length), 'not declared') },
      { id: 'stored', label: 'Stored', value: (i) => i.stored_at, render: (i) => val(fmtTs(i.stored_at)) },
      { id: 'reason', label: 'Reason', value: (i) => humanize(i.reason) },
      { id: 'state', label: 'State', value: (i) => humanize(i.state) },
      { id: 'last', label: 'Last reinspection', value: (i) => (i.last_outcome ? outcomeLabel(i.last_outcome) : null) },
      { id: 'actions', label: 'Actions', value: () => null, sortable: false, render: (i) => actionButton({ label: 'Reinspect', notify: ctx.notify, run: () => ctx.api.reinspect(i.id) }) },
    ],
  });
  ctx.scope.effect(() => table.setRows(q.state.get().value?.items ?? []));
  return h(
    'div',
    null,
    h('h1', null, 'Quarantine'),
    loaded(ctx, q, (v) => kv([['Used', val(fmtBytes(v.used))], ['Quota', val(fmtBytes(v.quota))]])),
    table.el,
  );
}

/** True for transactions eligible for hit/miss accounting (PXY-003). */
export function isEligible(t: ProxyTransaction): boolean {
  return (t.treatment === 'transparent_interception' || t.treatment === 'explicit_interception') && t.result !== 'tunnel';
}

/** Result counts over eligible transactions only. */
export function resultCounts(txs: readonly ProxyTransaction[]): Map<ProxyResult, number> {
  const m = new Map<ProxyResult, number>();
  for (const t of txs) if (isEligible(t)) m.set(t.result, (m.get(t.result) ?? 0) + 1);
  return m;
}

function transactions(ctx: ViewContext): HTMLElement {
  const query = signal<Partial<ProxyTransactionQuery>>({ limit: 1000 });
  const page = resource(ctx.scope, ctx.store, () => ctx.api.proxyTransactions(query.peek()), { topics: ['proxy'] });
  const setWindow = (patch: Partial<ProxyTransactionQuery>): void => {
    query.set({ ...query.peek(), ...patch });
    void page.reload();
  };
  const inWindow = (t: ProxyTransaction): boolean => {
    const { from, to } = query.peek();
    return (from === null || from === undefined || t.ts >= from) && (to === null || to === undefined || t.ts <= to);
  };
  const rows = signal<readonly ProxyTransaction[]>([]);
  const table = new DataTable<ProxyTransaction>({
    label: 'Proxy transactions',
    rowKey: (t) => t.txid,
    initialSort: { id: 'ts', dir: 'desc' },
    notify: ctx.notify,
    exporter: (format) => exportDataset(ctx.api, 'proxy_transactions', format, { from: query.peek().from ?? null, to: query.peek().to ?? null, save: ctx.save }),
    columns: [
      { id: 'ts', label: 'Time', value: (t) => t.ts, render: (t) => val(fmtTs(t.ts)) },
      { id: 'client', label: 'Client', value: (t) => t.client_id ?? t.client_addr },
      { id: 'method', label: 'Method', value: (t) => t.method },
      { id: 'url', label: 'URL (sanitized)', value: (t) => t.sanitized_url },
      { id: 'status', label: 'Status', value: (t) => t.status },
      { id: 'result', label: 'Result', value: (t) => RESULT_LABEL[t.result], render: (t) => badge(RESULT_LABEL[t.result], `result-${t.result}`) },
      { id: 'reason', label: 'Reason', value: (t) => t.reason },
      { id: 'to_client', label: 'Bytes to client', value: (t) => t.bytes_to_client, render: (t) => val(fmtBytes(t.bytes_to_client)) },
      { id: 'from_origin', label: 'Bytes from origin', value: (t) => t.bytes_from_origin, render: (t) => val(fmtBytes(t.bytes_from_origin)) },
      { id: 'treatment', label: 'Treatment', value: (t) => TREATMENT_LABEL[t.treatment] },
      { id: 'outcome', label: 'Inspection', value: (t) => outcomeLabel(t.outcome) },
    ],
  });
  ctx.scope.effect(() => {
    const loadedTx = page.state.get().value?.transactions ?? [];
    const ids = new Set(loadedTx.map((t) => t.txid));
    query.get();
    const all = [...ctx.store.proxyTx.get().filter((t) => !ids.has(t.txid) && inWindow(t)), ...loadedTx];
    rows.set(all);
    table.setRows(all);
  });
  return h(
    'div',
    null,
    h('h1', null, 'Transactions'),
    h('div', { class: 'filters' }, timeFilter('From', (from) => setWindow({ from })), timeFilter('To', (to) => setWindow({ to }))),
    reactive(ctx.scope, () => {
      const counts = resultCounts(rows.get());
      const eligible = [...counts.values()].reduce((a, b) => a + b, 0);
      return h(
        'p',
        { class: 'counts' },
        `Eligible proxied requests shown: ${eligible}. `,
        (Object.keys(RESULT_LABEL) as ProxyResult[]).filter((r) => r !== 'tunnel').map((r) => `${RESULT_LABEL[r]}: ${counts.get(r) ?? 0} · `),
        'Tunnels and direct flows are excluded from these counts.',
      );
    }),
    table.el,
  );
}

function metrics(ctx: ViewContext): HTMLElement {
  const pm = resource(ctx.scope, ctx.store, () => ctx.api.proxyMetrics(), { refreshMs: 5000, collectedAt: (v) => v.collected_at });
  const cfg = resource(ctx.scope, ctx.store, () => ctx.api.config(), { topics: ['config'] });
  return h(
    'div',
    null,
    h('h1', null, 'Metrics'),
    loaded(
      ctx,
      pm,
      (m) => {
        const c = m.cache.metrics;
        const ceiling = cfg.state.get().value?.config.cache.ceiling ?? null;
        return [
          panel(
            'Capacity',
            kv([
              ['Configured ceiling', val(fmtBytes(ceiling), ceiling === null ? 'no operator ceiling configured' : undefined)],
              ['Effective capacity (cache_dir)', val(fmtBytes(m.capacity.squid_cache_dir))],
              ['Binding constraint', humanize(m.capacity.binding)],
              ['Storage use', val(fmtBytes(c.resident_bytes))],
              ['Permitted free capacity', val(fmtBytes(Math.max(0, m.capacity.squid_cache_dir - c.resident_bytes)))],
              ['Host free / reserve', `${fmtBytes(m.capacity.host_fs_free) ?? ''} / ${fmtBytes(m.capacity.reserve) ?? ''}`],
              ['Resident objects (verified)', val(fmtCount(m.resident_objects))],
            ]),
          ),
          panel(
            'Ratios and counts',
            kv([
              ['Window', `${fmtTs(c.window_start) ?? ''} – ${fmtTs(c.window_end) ?? ''}`],
              ['Hits (completed)', val(fmtCount(c.hits_completed))],
              ['Misses (completed eligible − hits)', val(fmtCount(c.eligible_completed - c.hits_completed))],
              ['Request hit ratio', ratioText(c.hits_completed, c.eligible_completed, m.cache.request_hit_ratio)],
              ['Byte hit ratio', ratioText(c.hit_bytes, c.eligible_bytes, m.cache.byte_hit_ratio)],
              ['Origin revalidations (control traffic)', val(fmtCount(c.revalidations))],
              ['Estimated external bandwidth savings', h('span', null, val(fmtBytes(m.cache.savings_estimate)), ' ', badge('estimate', 'estimate'))],
              ['Evictions', val(fmtCount(m.evictions))],
              ['Reclaimed', val(fmtBytes(m.reclaimed))],
            ]),
          ),
        ];
      },
      '5 s',
    ),
  );
}

function trafficRows(t: TrafficCounters): (string | HTMLElement)[][] {
  return [
    ['Bytes', val(fmtBytes(t.bytes))],
    ['Packets', val(fmtCount(t.packets))],
    ['Flows', val(fmtCount(t.flows))],
  ];
}

function direct(ctx: ViewContext): HTMLElement {
  const pm = resource(ctx.scope, ctx.store, () => ctx.api.proxyMetrics(), { refreshMs: 5000, collectedAt: (v) => v.collected_at });
  return h(
    'div',
    null,
    h('h1', null, 'Direct and tunnelled traffic'),
    h('p', { class: 'note' }, 'Separately labelled: only observable routed metadata. These flows are not proxied, not cached and not counted in hit/miss ratios or the cache inventory.'),
    loaded(
      ctx,
      pm,
      (m) =>
        h(
          'div',
          { class: 'columns' },
          panel('Direct-routed (not intercepted)', grid(['Unit', 'Value'], trafficRows(m.direct), 'Direct traffic')),
          panel('Approved undecrypted tunnels', grid(['Unit', 'Value'], trafficRows(m.tunnelled), 'Tunnel traffic')),
        ),
      '5 s',
    ),
  );
}

const factories: Record<string, ViewFactory> = { clients, cache: cacheInventory, quarantine, transactions, metrics, direct };
for (const v of routeDef('proxy').views) if (!factories[v.id]) throw new Error(`proxy view ${v.id} missing`);

/** The Proxy tab. */
export const proxyTab: TabModule = Object.freeze({ tab: 'proxy', views: Object.freeze(factories) });
