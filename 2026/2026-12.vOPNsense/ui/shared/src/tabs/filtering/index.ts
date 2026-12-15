// Requirements: FLT-001, FLT-002, SEC-002, SEC-005, LOG-002, LOG-003, GUI-002, CFG-002, LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bb0d94-e295-4aae-acae-02a649c15dc3
// Filtering tab (design 21.2): searchable, sortable, exportable security
// events with distinct badges per category and honest action labels
// (alert vs blocked vs terminated with delivered bytes); statistics with
// separate counters per treatment; coverage scope and known gaps; IDS rule
// inventory, review queue and mode; policy exceptions.
import { actionButton } from '../../components/action';
import { confirmDialog, formDialog } from '../../components/dialog';
import { exportDataset } from '../../components/exporter';
import { planStepsTable } from '../../components/plan';
import { DataTable } from '../../components/table';
import { timeFilter, type TimeWindow } from '../../components/timeFilter';
import { badge, val } from '../../components/value';
import { h } from '../../dom';
import { fmtBytes, fmtCount, fmtTs, humanize } from '../../format';
import { currentZone, parseWallTime, zoneName } from '../../time';
import type {
  Action,
  Component,
  ControlKind,
  CreateExceptionRequest,
  ExceptionScope,
  IdsRuleAction,
  IdsRuleDecision,
  IdsRuleEntry,
  IdsMode,
  OperationAccepted,
  SecurityEvent,
  SecurityEventQuery,
  SetIdsMode,
  Severity,
  TrafficCounters,
} from '../../generated/index';
import { actionLabel, CATEGORY_LABEL, outcomeLabel, TREATMENT_LABEL } from '../../i18n/en';
import { routeDef } from '../../routes';
import { resource } from '../../store/resource';
import { signal } from '../../store/signal';
import { ApiError } from '../../transport/Transport';
import { grid, kv, loaded, panel, reactive, toolbar, type TabModule, type ViewContext, type ViewFactory } from '../../view';

/**
 * `PUT /ids/mode`. The controller applies a non-disruptive switch directly.
 * A switch whose plan interrupts forwarding is refused with `409` carrying
 * `confirmation_required` (the plan's steps with their impact and the plan
 * hash) and leaves nothing behind. Only then is the operator shown that
 * plan and asked for the typed phrase; the switch is resent with the phrase
 * and the plan hash, so the confirmation approves exactly the plan shown
 * (a changed plan is refused again with the new plan). Every other error,
 * including a busy `409` or a revision conflict, is reported unchanged.
 */
export async function switchIdsMode(ctx: ViewContext, mode: IdsMode): Promise<OperationAccepted | null> {
  let body: SetIdsMode = { mode };
  for (;;) {
    try {
      return await ctx.api.setIdsMode(body);
    } catch (e) {
      const need = e instanceof ApiError && e.code === 'conflict' ? e.body?.confirmation_required : undefined;
      if (!need) throw e;
      const proceed = await confirmDialog({
        title: 'IDS/IPS mode change interrupts forwarding',
        message: h(
          'div',
          null,
          h('p', null, (e as ApiError).message),
          h('p', { class: 'warning' }, 'Nothing was changed. Applying this plan has the impact below.'),
          planStepsTable(need.steps),
        ),
        phrase: need.phrase,
        okLabel: 'Apply with interruption',
        danger: true,
      });
      if (!proceed) return null;
      body = { mode, confirmation: need.phrase, plan_hash: need.plan_hash };
    }
  }
}

const COMPONENTS: readonly Component[] = ['network_suricata', 'payload_suricata', 'firewall', 'proxy', 'icapd', 'antivirus', 'controller', 'guest_agent', 'fallback', 'certificates', 'enrollment', 'host', 'hypervisor', 'maintenance'];
const SEVERITIES: readonly Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
const ACTIONS: readonly Action[] = ['alerted', 'blocked', 'terminated', 'allowed', 'quarantined', 'excepted'];

/**
 * Columns of the security event table (every FLT-001 field). Exports use
 * the current time window of the view (`window`), so an export covers the
 * same range the operator filtered to.
 */
export function eventTable(ctx: ViewContext, window: () => TimeWindow = () => ({})): DataTable<SecurityEvent> {
  return new DataTable<SecurityEvent>({
    label: 'Security events',
    rowKey: (e) => e.id,
    initialSort: { id: 'ts', dir: 'desc' },
    notify: ctx.notify,
    exporter: (format) => {
      const w = window();
      return exportDataset(ctx.api, 'security_events', format, { from: w.from ?? null, to: w.to ?? null, save: ctx.save });
    },
    rowClass: (e) => `cat-${e.category}`,
    columns: [
      { id: 'ts', label: 'Source time', value: (e) => e.source_ts, render: (e) => val(fmtTs(e.source_ts)) },
      { id: 'component', label: 'Component', value: (e) => e.component, render: (e) => humanize(e.component) },
      { id: 'category', label: 'Category', value: (e) => e.category, render: (e) => badge(CATEGORY_LABEL[e.category], `cat-${e.category}`) },
      { id: 'severity', label: 'Severity', value: (e) => SEVERITIES.indexOf(e.severity), render: (e) => badge(e.severity, `sev-${e.severity}`) },
      { id: 'src', label: 'Source', value: (e) => e.src },
      { id: 'dst', label: 'Destination', value: (e) => e.dst },
      { id: 'proto', label: 'Protocol', value: (e) => e.proto },
      { id: 'iface', label: 'Interface/VLAN', value: (e) => (e.iface === null && e.vlan === null ? null : `${e.iface ?? '?'}${e.vlan === null ? '' : ` / VLAN ${e.vlan}`}`) },
      { id: 'rule', label: 'Rule/signature', value: (e) => (e.rule ? `${e.rule.sid}:${e.rule.rev}` : null), title: 'SID:revision' },
      { id: 'description', label: 'Description', value: (e) => e.description },
      {
        id: 'action',
        label: 'Action',
        value: (e) => actionLabel(e.action, e.bytes_before_action),
        render: (e) => badge(actionLabel(e.action, e.bytes_before_action), `action-${e.action}`),
      },
      { id: 'outcome', label: 'Inspection outcome', value: (e) => outcomeLabel(e.outcome) },
      { id: 'client', label: 'Client', value: (e) => e.client_id },
      { id: 'treatment', label: 'Treatment', value: (e) => (e.treatment ? TREATMENT_LABEL[e.treatment] : null) },
    ],
  });
}

function select<T extends string>(label: string, options: readonly T[], onChange: (v: T | null) => void): HTMLElement {
  const id = `flt-${label.toLowerCase().replace(/\W+/g, '-')}`;
  return h(
    'span',
    { class: 'filter' },
    h('label', { for: id }, label),
    h(
      'select',
      { id, onchange: (e: Event) => onChange(((e.target as HTMLSelectElement).value || null) as T | null) },
      h('option', { value: '' }, 'any'),
      options.map((o) => h('option', { value: o }, humanize(o))),
    ),
  );
}

function events(ctx: ViewContext): HTMLElement {
  const query = signal<Partial<SecurityEventQuery>>({ sort: 'desc', limit: 1000 });
  const page = resource(ctx.scope, ctx.store, () => ctx.api.securityEvents(query.peek()), { topics: ['filtering'] });
  const table = eventTable(ctx, () => query.peek());
  const set = (patch: Partial<SecurityEventQuery>): void => {
    query.set({ ...query.peek(), ...patch });
    void page.reload();
  };
  ctx.scope.effect(() => {
    const loadedEvents = page.state.get().value?.events ?? [];
    const live = ctx.store.securityEvents.get();
    const ids = new Set(loadedEvents.map((e) => e.id));
    table.setRows([...live.filter((e) => !ids.has(e.id)), ...loadedEvents]);
  });
  const text = h('input', { type: 'search', placeholder: 'Search descriptions', 'aria-label': 'Search events', onchange: (e: Event) => set({ q: (e.target as HTMLInputElement).value || null }) });
  const addr = h('input', { type: 'text', placeholder: 'Client or destination address', 'aria-label': 'Address', onchange: (e: Event) => set({ addr: (e.target as HTMLInputElement).value || null }) });
  return h(
    'div',
    null,
    h('h1', null, 'Events'),
    h(
      'div',
      { class: 'filters' },
      text,
      addr,
      select('Component', COMPONENTS, (v) => set({ component: v })),
      select('Severity', SEVERITIES, (v) => set({ severity: v })),
      select('Action', ACTIONS, (v) => set({ action: v })),
      timeFilter('From', (from) => set({ from })),
      timeFilter('To', (to) => set({ to })),
    ),
    reactive(ctx.scope, () => {
      const t = page.current();
      const total = t.value?.total;
      return h('p', { class: 'muted' }, t.value === null ? val(null, t.error ?? 'loading') : `Loaded ${t.value.events.length} events${total === null || total === undefined ? '' : ` of ${total}`}; live events are added as they arrive.`);
    }),
    table.el,
  );
}

function countersRow(
  label: string,
  pick: (c: TrafficCounters) => number,
  s: { enrolled: TrafficCounters; direct: TrafficCounters; excluded: TrafficCounters; failure_fallback: TrafficCounters },
  fmt: (n: number) => string | null,
): (string | HTMLElement)[] {
  return [label, val(fmt(pick(s.enrolled))), val(fmt(pick(s.direct))), val(fmt(pick(s.excluded))), val(fmt(pick(s.failure_fallback)))];
}

function statistics(ctx: ViewContext): HTMLElement {
  const stats = resource(ctx.scope, ctx.store, () => ctx.api.filteringStats(), { refreshMs: 10_000, topics: ['filtering'] });
  const tops = (title: string, rows: readonly { key: string; count: number }[]): HTMLElement =>
    panel(title, grid(['Key', 'Events'], rows.map((r) => [r.key, val(fmtCount(r.count))]), title));
  return h(
    'div',
    null,
    h('h1', null, 'Statistics'),
    h('p', { class: 'note' }, 'No alerts do not establish the absence of threats. Counters are kept separate per treatment; encrypted object metadata is never inferred from routed counters.'),
    loaded(
      ctx,
      stats,
      (s) => [
        kv([
          ['Window', `${fmtTs(s.from) ?? ''} – ${fmtTs(s.to) ?? ''}`],
          ['Alerts (events)', val(fmtCount(s.alerts))],
          ['Actual blocks (events)', val(fmtCount(s.blocks))],
          ['Blocked by the failure policy (flows)', val(fmtCount(s.failure_fallback_blocks))],
        ]),
        grid(
          ['Unit', 'Proxied / inspected', 'Direct-routed', 'Approved tunnels / exclusions', 'Failure fallback'],
          [
            countersRow('Bytes', (c) => c.bytes, s, fmtBytes),
            countersRow('Packets', (c) => c.packets, s, fmtCount),
            countersRow('Flows', (c) => c.flows, s, fmtCount),
            countersRow('Requests', (c) => c.requests, s, fmtCount),
          ],
          'Traffic counters by treatment',
        ),
        h('div', { class: 'columns' }, tops('Top rules', s.top_rules), tops('Top categories', s.top_categories), tops('Top clients', s.top_clients)),
      ],
      '10 s',
    ),
    h('p', null, 'Filter by time, severity, client, destination, component and action in ', h('a', { href: '#/filtering/events' }, 'Events'), '.'),
  );
}

function coverage(ctx: ViewContext): HTMLElement {
  const cov = resource(ctx.scope, ctx.store, () => ctx.api.coverage(), { collectedAt: (c) => c.generated_at });
  return h(
    'div',
    null,
    h('h1', null, 'Coverage'),
    loaded(ctx, cov, (c) => [
      panel('What is inspected', h('ul', null, c.scope.map((x) => h('li', null, x)))),
      panel('Known gaps', c.gaps.length ? h('ul', { class: 'warnings' }, c.gaps.map((x) => h('li', null, x))) : h('p', null, 'No known gap reported.')),
    ]),
  );
}

function rules(ctx: ViewContext): HTMLElement {
  const inv = resource(ctx.scope, ctx.store, () => ctx.api.idsInventory(), { topics: ['filtering', 'operations'] });
  const decisions = new Map<number, IdsRuleAction>();
  const table = new DataTable<IdsRuleEntry>({
    label: 'IDS rules',
    rowKey: (r) => String(r.sid),
    initialSort: { id: 'pending', dir: 'desc' },
    columns: [
      { id: 'sid', label: 'SID', value: (r) => r.sid },
      { id: 'rev', label: 'Rev', value: (r) => r.rev },
      { id: 'ruleset', label: 'Ruleset', value: (r) => r.ruleset },
      { id: 'msg', label: 'Message', value: (r) => r.msg },
      {
        id: 'action',
        label: 'Action',
        value: (r) => decisions.get(r.sid) ?? r.action,
        render: (r) =>
          h(
            'select',
            {
              'aria-label': `Action for ${r.sid}`,
              onchange: (e: Event) => decisions.set(r.sid, (e.target as HTMLSelectElement).value as IdsRuleAction),
            },
            (['alert', 'drop', 'disable'] as const).map((a) => h('option', { value: a, selected: (decisions.get(r.sid) ?? r.action) === a }, a)),
          ),
      },
      { id: 'pending', label: 'Review', value: (r) => (r.pending_review ? 1 : 0), render: (r) => (r.pending_review ? badge('pending review', 'pending') : 'reviewed') },
    ],
  });
  ctx.scope.effect(() => table.setRows(inv.state.get().value?.rules ?? []));
  return h(
    'div',
    null,
    h('h1', null, 'Rules'),
    loaded(ctx, inv, (i) => [
      kv([
        ['Mode', h('strong', null, i.mode === 'ips' ? 'IPS (blocking)' : 'IDS (alert only)')],
        ['Inventory version', i.version],
        ['Pending review', String(i.pending_review)],
      ]),
      toolbar(
        actionButton({
          label: i.mode === 'ips' ? 'Switch to IDS (alert only)' : 'Switch to IPS (blocking)',
          notify: ctx.notify,
          confirm: () =>
            confirmDialog({
              title: 'Change IDS/IPS mode',
              message: i.mode === 'ips' ? 'Signature matches will only alert; nothing is blocked.' : 'Matching traffic will be dropped. A brief interruption of inspection may occur.',
              danger: i.mode !== 'ips',
            }),
          run: () => switchIdsMode(ctx, i.mode === 'ips' ? 'ids' : 'ips'),
        }),
        actionButton({
          label: 'Submit review',
          kind: 'primary',
          notify: ctx.notify,
          run: () => {
            const d: IdsRuleDecision[] = i.rules.filter((r) => r.pending_review || decisions.has(r.sid)).map((r) => ({ sid: r.sid, action: decisions.get(r.sid) ?? r.action }));
            return ctx.api.reviewRules({ version: i.version, decisions: d });
          },
        }),
      ),
    ]),
    table.el,
  );
}

function scopeText(s: ExceptionScope): string {
  switch (s.kind) {
    case 'domain':
      return `domain ${s.name}`;
    case 'ip':
      return `address ${s.addr}`;
    case 'network':
      return `network ${s.cidr}`;
    case 'client':
      return `client ${s.client_id}`;
  }
}

/** Parses the scope typed in the exception dialog (`kind:value`). */
export function parseScope(text: string): ExceptionScope | null {
  const m = /^(domain|ip|network|client):(.+)$/.exec(text.trim());
  if (!m) return null;
  const v = (m[2] as string).trim();
  switch (m[1]) {
    case 'domain':
      return { kind: 'domain', name: v };
    case 'ip':
      return { kind: 'ip', addr: v };
    case 'network':
      return { kind: 'network', cidr: v };
    default:
      return { kind: 'client', client_id: v };
  }
}

const CONTROLS: readonly ControlKind[] = ['fw', 'ids_rule', 'av', 'https_inspection', 'allow', 'block'];

function exceptions(ctx: ViewContext): HTMLElement {
  const list = resource(ctx.scope, ctx.store, () => ctx.api.exceptions(), { topics: ['filtering', 'operations'] });
  return h(
    'div',
    null,
    h('h1', null, 'Exceptions'),
    actionButton({
      label: 'Add exception',
      kind: 'primary',
      notify: ctx.notify,
      run: async () => {
        const zone = currentZone();
        const r = await formDialog({
          title: 'Add policy exception',
          fields: [
            { name: 'scope', label: 'Scope (domain:NAME, ip:ADDR, network:CIDR or client:ID)', required: true },
            { name: 'control', label: `Control (${CONTROLS.join(', ')})`, required: true },
            { name: 'value', label: 'Value (e.g. SID)', required: true },
            { name: 'expires', label: `Expires (${zoneName(zone)}, YYYY-MM-DDTHH:MM; empty = never)` },
            { name: 'reason', label: 'Reason', required: true },
          ],
        });
        if (!r) return null;
        const expires = r['expires'] ? parseWallTime(r['expires'], zone) : null;
        if (r['expires'] && expires === null) throw new Error('invalid expiry; use YYYY-MM-DDTHH:MM');
        const scope = parseScope(r['scope'] ?? '');
        if (!scope) throw new Error('invalid scope; use domain:, ip:, network: or client:');
        const control = r['control'] as ControlKind;
        if (!CONTROLS.includes(control)) throw new Error('invalid control');
        const body: CreateExceptionRequest = {
          scope,
          control,
          value: r['value'] ?? '',
          expires_at: expires,
          reason: r['reason'] ?? '',
        };
        return ctx.api.createException(body);
      },
    }),
    loaded(ctx, list, (l) =>
      grid(
        ['Scope', 'Control', 'Value', 'Author', 'Created', 'Expires', 'Reason', 'Outcome', ''],
        l.exceptions.map((x) => [
          scopeText(x.scope),
          humanize(x.control),
          x.value,
          x.author,
          val(fmtTs(x.created_at)),
          val(fmtTs(x.expires_at), 'never'),
          x.reason,
          val(x.outcome, 'none recorded'),
          actionButton({
            label: 'Remove',
            kind: 'danger',
            notify: ctx.notify,
            confirm: () => confirmDialog({ title: 'Remove exception', message: scopeText(x.scope), danger: true }),
            run: () => ctx.api.removeException(x.id),
          }),
        ]),
        'Exceptions',
      ),
    ),
  );
}

const factories: Record<string, ViewFactory> = { events, statistics, coverage, rules, exceptions };
for (const v of routeDef('filtering').views) if (!factories[v.id]) throw new Error(`filtering view ${v.id} missing`);

/** The Filtering tab. */
export const filteringTab: TabModule = Object.freeze({ tab: 'filtering', views: Object.freeze(factories) });
