// Requirements: PRX-003, PRX-007, PRX-008, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d54b07-0dfb-45d6-8a35-1b7d05eb0b86
import { actionButton } from '../../components/action';
import { DataTable } from '../../components/table';
import { freshnessLine } from '../../components/value';
import { h } from '../../dom';
import { fmtTs } from '../../format';
import type { DhcpClient, DhcpClientList } from '../../generated/index';
import { classify } from '../../store/freshness';
import { resource, sameData } from '../../store/resource';
import { signal } from '../../store/signal';
import { panel, reactive, toolbar, type ViewContext } from '../../view';
import { authorizeSelection } from './dhcp-authorization';

const MAX_CLIENTS = 128;
const REFRESH_MS = 30_000;

// Renewal may change the expiry or reported hostname. A different IP,
// device or network must always require a new selection.
function key(c: DhcpClient): string {
  return JSON.stringify([c.network, c.mac, c.ip]);
}

export function dhcpClients(ctx: ViewContext): HTMLElement {
  const { scope, store } = ctx;
  const leases = resource(scope, store, () => ctx.api.dhcpClients(), {
    collectedAt: (v) => v.collected_at,
    refreshMs: REFRESH_MS,
    topics: ['clients', 'config', 'operations'],
  });
  const selected = signal<ReadonlySet<string>>(new Set());
  const pending = signal(false);
  const active = signal<readonly DhcpClient[]>([], sameData);
  let last: DhcpClientList | null = null;
  scope.effect(() => {
    const now = store.clock.get();
    const current = leases.data.get();
    // Preserve focus and avoid serializing the list on every clock tick.
    if (last === current && active.peek().every((c) => c.expires_at > now)) return;
    last = current;
    active.set((current?.clients ?? []).filter((c) => c.expires_at > now));
  });
  const table = new DataTable<DhcpClient>({
    label: 'LAN DHCP clients',
    rowKey: key,
    height: 280,
    rowHeight: 34,
    emptyText: 'No active DHCPv4 leases to show. Check the filter or connect a device to the LAN.',
    initialSort: { id: 'ip', dir: 'asc' },
    columns: [
      {
        id: 'select', label: 'Select', sortable: false, value: () => null,
        render: (c) => h('input', {
          type: 'checkbox',
          'aria-label': `Select ${c.ip} on ${c.network} (${c.mac})`,
          checked: selected.peek().has(key(c)),
          disabled: c.blocked_reason !== null || pending.peek() || leases.status.peek() !== 'fresh',
          onchange: (e: Event) => {
            const next = new Set(selected.peek());
            if ((e.target as HTMLInputElement).checked) next.add(key(c));
            else next.delete(key(c));
            selected.set(next);
          },
        }),
      },
      { id: 'hostname', label: 'Hostname', value: (c) => c.hostname },
      { id: 'network', label: 'Network', value: (c) => c.network },
      { id: 'ip', label: 'IPv4', value: (c) => c.ip },
      { id: 'mac', label: 'MAC address', value: (c) => c.mac },
      { id: 'status', label: 'Status', value: (c) => c.blocked_reason ?? (c.needs_reservation ? 'Reservation needed' : 'Ready') },
      { id: 'expires', label: 'Lease expires', value: (c) => fmtTs(c.expires_at) },
    ],
  });
  scope.effect(() => {
    const rows = active.get();
    const fresh = leases.status.get() === 'fresh';
    const previous = selected.peek();
    const kept = rows.filter((c) => fresh && c.blocked_reason === null && previous.has(key(c)));
    if (kept.length !== previous.size) selected.set(new Set(kept.map(key)));
    // Keep checkboxes disabled while a plan or authorization is in flight.
    table.el.setAttribute('aria-busy', String(pending.get()));
    table.setRows(rows);
    table.el.hidden = leases.data.peek() === null;
  });

  const refresh = h('button', { type: 'button', class: 'action normal', onclick: () => void leases.reload() }, 'Refresh DHCP clients');
  const authorize = actionButton({
    label: 'Authorize selected',
    kind: 'primary',
    notify: ctx.notify,
    run: async () => {
      pending.set(true);
      const chosen = selected.peek();
      const now = store.now();
      const rows = active.peek().filter((c) => chosen.has(key(c)) && c.blocked_reason === null && c.expires_at > now);
      const fresh = classify(leases.state.peek().collectedAt, now, REFRESH_MS) === 'fresh' && leases.status.peek() === 'fresh';
      if (!fresh || leases.loading.peek() || !rows.length || rows.length > MAX_CLIENTS || rows.length !== chosen.size) {
        throw new Error('Refresh the DHCP list and check the selected clients again.');
      }
      return authorizeSelection(ctx, rows);
    },
    onDone: (accepted) => {
      if (accepted) {
        selected.set(new Set());
        store.invalidate('clients');
      }
      pending.set(false);
    },
    onError: () => {
      pending.set(false);
      void leases.reload();
    },
  });
  const count = h('span', { role: 'status' });
  scope.effect(() => {
    const n = selected.get().size;
    const busy = pending.get() || leases.loading.get();
    count.textContent = n > MAX_CLIENTS ? `${n} selected. Select at most ${MAX_CLIENTS} clients at a time.` : `${n} selected`;
    authorize.disabled = busy || n === 0 || n > MAX_CLIENTS || leases.status.get() !== 'fresh';
    refresh.disabled = busy;
  });
  return panel(
    'LAN DHCP clients',
    h('p', null, 'Select devices to authorize HTTPS inspection and caching of eligible responses. You can review any new DHCP reservations before applying them.'),
    toolbar(authorize, refresh, count),
    reactive(scope, () => {
      const t = leases.current();
      if (t.value) return freshnessLine(t, '30 s');
      if (leases.loading.get()) return h('p', { role: 'status' }, 'Loading DHCP clients…');
      return h('p', { class: 'error-text', role: 'alert' }, 'DHCP clients unavailable. ', t.error);
    }),
    table.el,
    h('p', { class: 'note' }, 'Traffic stays direct until verification. After installing the certificate, choose Arm probe below. Use the browser check or desktop utility on the device, then enter its code with Verify code.'),
  );
}
