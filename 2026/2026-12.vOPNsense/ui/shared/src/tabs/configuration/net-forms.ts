// Requirements: NET-003, NET-004, NET-005, NET-006, NET-008, NET-009, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4281c3d0-5b7e-4f2a-9c61-0e8a7d2b14f6
// Forms for the network sections: the WAN connection, the untagged LAN and
// the VLANs, and the management network. Each form edits its section of the
// draft as a whole: a change sends the RFC 7396 merge patch from the
// section's current value to the new one (changed keys, `null` for removed
// keys, arrays replaced), so switching a mode (DHCP → static) leaves no keys
// of the old mode behind. Validation issues are shown next to the field
// whose path they name; the rest of the section's issues below the form.
// The controller refuses a draft with an empty or malformed address, so a
// mode or table row that still misses a required field stays in the session
// (`ConfigSession.setIncomplete`) until it is complete.
import { actionButton } from '../../components/action';
import { formDialog } from '../../components/dialog';
import { mergePatchFor, normalizePath } from '../../components/form';
import { val } from '../../components/value';
import { h } from '../../dom';
import type { DesiredConfig, Dhcp4Cfg, DhcpOption, MgmtCfg, NetCfg, RaMode, Reservation, StaticRoute, ValidationIssue, VlanCfg, Wan6, WanCfg, WanMode } from '../../generated/index';
import { resource, sameData } from '../../store/resource';
import { kv, loaded, panel, reactiveForm, toolbar, type ViewContext } from '../../view';
import { DEFAULT_LAN_GATEWAY, DEFAULT_LAN_V4, ip, ip4, ip6, mac, net4, net6, net as netCheck, type Check } from './addresses';

/** The secret store key of the PPPoE password. */
export const PPPOE_SECRET = 'pppoe-wan';

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * The merge patch that turns `old` into `next`: changed keys, `null` for
 * keys `next` lacks or sets to null, nested objects diffed, everything else
 * (arrays, scalars) replaced. `undefined` when nothing changed.
 */
export function diffPatch(old: unknown, next: unknown): unknown {
  if (!isObj(old) || !isObj(next)) return JSON.stringify(old) === JSON.stringify(next) ? undefined : next;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(next)) {
    const o = old[k];
    if (v === null || v === undefined) {
      if (o !== null && o !== undefined) out[k] = null;
      continue;
    }
    const d = isObj(o) && isObj(v) ? diffPatch(o, v) : JSON.stringify(o) === JSON.stringify(v) ? undefined : v;
    if (d !== undefined) out[k] = d;
  }
  for (const k of Object.keys(old)) if (!(k in next) && old[k] !== null) out[k] = null;
  return Object.keys(out).length ? out : undefined;
}

/** Issues of one section, handed out to the fields that show them. */
class IssueSink {
  private readonly shown = new Set<ValidationIssue>();
  constructor(
    private readonly all: readonly ValidationIssue[],
    private readonly prefixes: readonly string[],
  ) {}

  /** The issues whose path is exactly one of `paths`. */
  at(...paths: string[]): ValidationIssue[] {
    const ns = paths.map(normalizePath);
    const out = this.all.filter((i) => ns.includes(normalizePath(i.path)));
    for (const i of out) this.shown.add(i);
    return out;
  }

  /** The sections' issues no field showed. */
  rest(): ValidationIssue[] {
    const ps = this.prefixes.map(normalizePath);
    return this.all.filter((i) => {
      const n = normalizePath(i.path);
      return !this.shown.has(i) && ps.some((p) => n === p || n.startsWith(`${p}.`) || n.startsWith(`${p}[`));
    });
  }
}

const issueLines = (list: readonly ValidationIssue[]): HTMLElement[] => list.map((i) => h('div', { class: `issue issue-${i.severity}` }, `${i.message} (${i.req})`));

let seq = 0;

/** A labelled field: `build` gets a function that shows a local input error. */
function fieldRow(sink: IssueSink, label: string, path: string, help: string | undefined, build: (fail: (msg: string) => void, ok: () => void) => HTMLElement, also: readonly string[] = []): HTMLElement {
  const id = `nf-${++seq}`;
  const issues = sink.at(path, ...also);
  const err = h('div', { class: 'field-error', id: `${id}-err`, role: 'alert' }, issueLines(issues));
  const fail = (msg: string): void => {
    err.replaceChildren(h('div', null, msg), ...issueLines(issues));
  };
  const ok = (): void => err.replaceChildren(...issueLines(issues));
  const control = build(fail, ok);
  control.id = id;
  control.dataset['path'] = path;
  control.setAttribute('aria-describedby', err.id);
  if (issues.some((i) => i.severity === 'error')) control.setAttribute('aria-invalid', 'true');
  return h('div', { class: `field${issues.length ? ' has-issues' : ''}` }, h('label', { for: id }, label), control, help ? h('div', { class: 'help' }, help) : null, err);
}

interface TextOpts {
  readonly optional?: boolean;
  /** Syntax of a non-empty value. */
  readonly check?: Check;
  readonly placeholder?: string;
  readonly help?: string;
}

function textField(sink: IssueSink, label: string, path: string, value: string | null, commit: (v: string | null) => void, o: TextOpts = {}): HTMLElement {
  return fieldRow(sink, label, path, o.help ?? (o.optional ? 'Optional.' : undefined), (fail, ok) => {
    const inp = h('input', {
      type: 'text',
      placeholder: o.placeholder,
      onchange: (e: Event) => {
        const s = (e.target as HTMLInputElement).value.trim();
        if (s === '' && !o.optional) return fail('a value is required');
        const wrong = s === '' ? null : (o.check?.(s) ?? null);
        if (wrong !== null) return fail(wrong);
        ok();
        commit(s === '' ? null : s);
      },
    });
    inp.value = value ?? '';
    return inp;
  });
}

interface NumOpts {
  readonly optional?: boolean;
  readonly min?: number;
  readonly max?: number;
  readonly help?: string;
}

/** Parses a whole number within bounds: the number, `null` for empty when optional, or an error. */
export function parseWhole(s: string, o: NumOpts): { ok: true; value: number | null } | { ok: false; error: string } {
  const t = s.trim();
  if (t === '') return o.optional ? { ok: true, value: null } : { ok: false, error: 'a number is required' };
  const n = Number(t);
  if (!Number.isInteger(n)) return { ok: false, error: 'a whole number is required' };
  if ((o.min !== undefined && n < o.min) || (o.max !== undefined && n > o.max)) {
    return { ok: false, error: `between ${o.min ?? '…'} and ${o.max ?? '…'}` };
  }
  return { ok: true, value: n };
}

function numField(sink: IssueSink, label: string, path: string, value: number | null, commit: (v: number | null) => void, o: NumOpts = {}): HTMLElement {
  return fieldRow(sink, label, path, o.help ?? (o.optional ? 'Optional.' : undefined), (fail, ok) => {
    const inp = h('input', {
      type: 'number',
      min: o.min,
      max: o.max,
      onchange: (e: Event) => {
        const r = parseWhole((e.target as HTMLInputElement).value, o);
        if (!r.ok) return fail(r.error);
        ok();
        commit(r.value);
      },
    });
    inp.value = value === null || value === undefined ? '' : String(value);
    return inp;
  });
}

function boolField(sink: IssueSink, label: string, path: string, value: boolean, commit: (v: boolean) => void, help?: string): HTMLElement {
  return fieldRow(sink, label, path, help, () => h('input', { type: 'checkbox', checked: value, onchange: (e: Event) => commit((e.target as HTMLInputElement).checked) }));
}

function selectField<T extends string>(sink: IssueSink, label: string, path: string, options: readonly (readonly [T, string])[], value: T, commit: (v: T) => void, help?: string, also: readonly string[] = []): HTMLElement {
  return fieldRow(
    sink,
    label,
    path,
    help,
    () => {
    const sel = h(
      'select',
      { onchange: (e: Event) => commit((e.target as HTMLSelectElement).value as T) },
      options.map(([v, l]) => h('option', { value: v }, l)),
    );
    // Set once the options exist (an option's `selected` before it joins
    // the list is not kept by every engine).
    sel.value = value;
    return sel;
    },
    also,
  );
}

function listField(sink: IssueSink, label: string, path: string, value: readonly string[], commit: (v: string[]) => void, help: string, check: Check): HTMLElement {
  return fieldRow(sink, label, path, help, (fail, ok) => {
    const ta = h('textarea', {
      rows: 3,
      onchange: (e: Event) => {
        const list = (e.target as HTMLTextAreaElement).value
          .split(/[\n,]/)
          .map((x) => x.trim())
          .filter((x) => x !== '');
        for (const x of list) {
          const wrong = check(x);
          if (wrong !== null) return fail(`${x}: ${wrong}`);
        }
        ok();
        commit(list);
      },
    });
    ta.value = value.join('\n');
    return ta;
  });
}

/** A group of fields with a legend. */
const group = (legend: string, ...children: (HTMLElement | null)[]): HTMLElement => h('fieldset', { class: 'subform' }, h('legend', null, legend), ...children);

/** Turns a section into its merge patch; `undefined` when nothing changed. */
type PatchOf<T> = (next: T) => Record<string, unknown> | undefined;

const report = (ctx: ViewContext, p: Promise<unknown>): void => {
  p.catch((e: unknown) => ctx.notify.error(e));
};

/** Settings that are only valid together (the fields of a mode). */
interface Held<T> {
  /** The held settings, else the draft's. */
  get(): T;
  /** Saves `next`, or holds it while a required field is empty. `redraw`: the change shows or hides fields. */
  set(next: T, redraw?: boolean): void;
  /** Explains that the settings are held, with a way back; `null` when they
   * are not. Shown before the fields: Tab then leads from the last field to
   * the next setting, not to a button that goes away with the save. */
  note(): HTMLElement | null;
}

function held<T>(ctx: ViewContext, key: string, label: (v: T) => string, saved: T, complete: (v: T) => boolean, patchOf: PatchOf<T>): Held<T> {
  const cs = ctx.config;
  const get = (): T => (cs.incompleteEdit(key)?.value ?? saved) as T;
  return {
    get,
    set: (next, redraw = false) => {
      if (!complete(next)) return cs.setIncomplete(key, label(next), next, redraw);
      const patch = patchOf(next);
      if (patch === undefined) return cs.dropIncomplete(key);
      report(ctx, cs.saveCompleted(key, next, patch));
    },
    note: () =>
      cs.incompleteEdit(key)
        ? h(
            'div',
            { class: 'warnings held-note', role: 'status' },
            h('p', null, `${label(get())}: not saved yet. Fill in every required field to add it to the draft.`),
            h('button', { type: 'button', dataset: { path: `${key}.undo` }, onclick: () => cs.dropIncomplete(key) }, 'Undo'),
          )
        : null,
  };
}

interface Column<R> {
  readonly label: string;
  readonly key: keyof R & string;
  readonly optional?: boolean;
  /** Stored for an empty optional cell (default `null`). */
  readonly empty?: string;
  /** Bounds of a whole-number column. */
  readonly number?: { readonly min: number; readonly max: number };
  readonly check?: Check;
  readonly placeholder?: string;
}

interface RowTable<R> {
  readonly title: string;
  readonly item: string;
  readonly path: string;
  /** Names the network (or WAN) in messages. */
  readonly owner: string;
  readonly rows: readonly R[];
  readonly columns: readonly Column<R>[];
  readonly patchOf: PatchOf<R[]>;
}

/**
 * A table of rows (DHCP options, reservations, routes) with add and remove.
 * A new row is held, at the end of the table, until its required cells are
 * filled in.
 */
function rowEditor<R extends object>(ctx: ViewContext, sink: IssueSink, t: RowTable<R>): HTMLElement {
  const { path, rows, columns } = t;
  const cs = ctx.config;
  const label = `${t.owner}: new ${t.item}`;
  const current = cs.incompleteEdit(path);
  // While the new row is being saved the draft can already contain it.
  const fresh = current && !(current.saving && rows.some((r) => sameData(r, current.value))) ? (current.value as R) : null;
  const shown = fresh ? [...rows, fresh] : rows;
  const err = h('div', { class: 'field-error', role: 'alert' });
  const save = (next: R[]): void => {
    const patch = t.patchOf(next);
    if (patch) report(ctx, cs.patch(patch));
  };
  const filled = (r: R): boolean => columns.every((c) => c.optional || (r[c.key] !== null && r[c.key] !== ''));
  const set = (i: number, c: Column<R>, raw: string): void => {
    const s = raw.trim();
    const fail = (m: string): void => {
      err.textContent = `${c.label}: ${m}`;
    };
    let v: unknown = s;
    if (s === '') {
      if (!c.optional) return fail(`${c.number ? 'a number' : 'a value'} is required`);
      v = c.empty ?? null;
    } else if (c.number) {
      const r = parseWhole(s, c.number);
      if (!r.ok) return fail(r.error);
      v = r.value;
    } else {
      const wrong = c.check?.(s) ?? null;
      if (wrong !== null) return fail(wrong);
    }
    err.textContent = '';
    if (i < rows.length) return save(rows.map((r, n) => (n === i ? ({ ...r, [c.key]: v } as R) : r)));
    const next = { ...((cs.incompleteEdit(path)?.value as R | undefined) ?? fresh), [c.key]: v } as R;
    const patch = filled(next) ? t.patchOf([...rows, next]) : undefined;
    if (patch) report(ctx, cs.saveCompleted(path, next, patch));
    else cs.setIncomplete(path, label, next);
  };
  const add = (e: Event): void => {
    const form = (e.currentTarget as HTMLElement).closest('form')?.parentElement;
    const blank = Object.fromEntries(columns.map((c) => [c.key, c.optional ? (c.empty ?? null) : c.number ? null : '']));
    cs.setIncomplete(path, label, blank);
    // After the form shows the new row.
    setTimeout(() => form?.querySelector<HTMLElement>(`[data-path="${path}[${rows.length}].${columns[0]?.key}"]`)?.focus(), 0);
  };
  const remove = (i: number): void => (i < rows.length ? save(rows.filter((_, n) => n !== i)) : cs.dropIncomplete(path));
  const issuesOf = (i: number): ValidationIssue[] => columns.flatMap((c) => sink.at(`${path}[${i}].${c.key}`)).concat(sink.at(`${path}[${i}]`));
  return h(
    'div',
    { class: 'row-editor', dataset: { path } },
    h('h4', null, t.title),
    shown.length
      ? h(
          'table',
          { class: 'data' },
          h('thead', null, h('tr', null, columns.map((c) => h('th', { scope: 'col' }, c.label + (c.optional ? ' (optional)' : ''))), h('th', null, ''))),
          h(
            'tbody',
            null,
            shown.map((r, i) => {
              const issues = issuesOf(i);
              return [
                h(
                  'tr',
                  null,
                  columns.map((c) => {
                    const v = (r as Record<string, unknown>)[c.key];
                    const inp = h('input', {
                      type: c.number ? 'number' : 'text',
                      min: c.number?.min,
                      max: c.number?.max,
                      'aria-label': `${c.label} ${i + 1}`,
                      placeholder: c.placeholder,
                      dataset: { path: `${path}[${i}].${c.key}` },
                      onchange: (e: Event) => set(i, c, (e.target as HTMLInputElement).value),
                    });
                    inp.value = v === null || v === undefined ? '' : String(v);
                    return h('td', null, inp);
                  }),
                  h('td', null, h('button', { type: 'button', 'aria-label': `Remove row ${i + 1}`, dataset: { path: `${path}[${i}].remove` }, onclick: () => remove(i) }, 'Remove')),
                ),
                issues.length ? h('tr', null, h('td', { colspan: columns.length + 1, class: 'field-error' }, issueLines(issues))) : null,
              ];
            }),
          ),
        )
      : h('p', { class: 'muted' }, 'None.'),
    err,
    fresh ? h('p', { class: 'warnings held-note', role: 'status' }, `The new ${t.item} is saved when ${columns.filter((c) => !c.optional).map((c) => c.label).join(' and ')} are filled in.`) : null,
    h('button', { type: 'button', disabled: fresh !== null, dataset: { path: `${path}.add` }, onclick: add }, `Add ${t.item}`),
  );
}

/** The proposed configuration (the draft, else the applied one). */
function proposedOf(ctx: ViewContext): DesiredConfig | undefined {
  return ctx.config.proposed();
}

/** The merge patch of the section at `path` from `old` to the next value. */
function patcher<T>(path: string, old: T): PatchOf<T> {
  return (next) => {
    const d = diffPatch(old, next);
    return d === undefined ? undefined : mergePatchFor(path, d);
  };
}

/** Saves a section: nothing when equal; `saved` runs once the controller has it. */
function saver<T>(ctx: ViewContext, patchOf: PatchOf<T>): (next: T, saved?: () => void) => void {
  return (next, saved) => {
    const patch = patchOf(next);
    if (patch) report(ctx, ctx.config.patch(patch).then(saved));
  };
}

/** A section form re-rendered with the draft and the issues under `prefixes`. */
function sectionForm(ctx: ViewContext, prefixes: readonly string[], render: (cfg: DesiredConfig, sink: IssueSink) => (HTMLElement | null)[]): HTMLElement {
  return reactiveForm(ctx, () => {
    const cfg = proposedOf(ctx);
    if (!cfg) return val(null, 'configuration not loaded');
    ctx.config.incompleteRevision.get();
    const sink = new IssueSink(ctx.config.issues.get(), prefixes);
    const body = render(cfg, sink);
    const rest = sink.rest();
    return h(
      'form',
      { class: 'config-form net-form', onsubmit: (e: Event) => e.preventDefault() },
      ...body,
      rest.length ? h('div', { class: 'issues', role: 'alert' }, h('h3', null, 'Other issues in this section'), h('ul', null, rest.map((i) => h('li', { class: `issue issue-${i.severity}` }, `${i.path}: ${i.message} (${i.req})`)))) : null,
    );
  });
}

// ---------------------------------------------------------------- WAN --

const WAN4_KINDS = [
  ['dhcp4', 'DHCP (address from the provider or upstream router)'],
  ['static4', 'Static address'],
  ['pppoe', 'PPPoE (user name and password)'],
] as const;

const WAN6_KINDS = [
  ['none', 'No IPv6'],
  ['dhcp6_pd', 'DHCPv6 with prefix delegation'],
  ['static6', 'Static IPv6'],
] as const;

/** The WAN IPv4 mode of `kind`, keeping what the current mode already has. */
export function wanModeOf(kind: WanMode['kind'], cur: WanMode): WanMode {
  if (kind === cur.kind) return cur;
  switch (kind) {
    case 'dhcp4':
      return { kind, client_id: null };
    case 'static4':
      return { kind, addr: '', gw: '' };
    case 'pppoe':
      return { kind, user: '', secret: PPPOE_SECRET, service: null };
  }
}

/** The WAN IPv6 mode of `kind`. */
export function wan6Of(kind: Wan6['kind'], cur: Wan6): Wan6 {
  if (kind === cur.kind) return cur;
  switch (kind) {
    case 'none':
      return { kind };
    case 'dhcp6_pd':
      return { kind, prefix_len: 56, request_na: true };
    case 'static6':
      return { kind, addr: '', gw: '', prefix: null };
  }
}

function wanBody(ctx: ViewContext, cfg: DesiredConfig, sink: IssueSink): (HTMLElement | null)[] {
  const wan = cfg.wan;
  const patchOf = patcher<WanCfg>('wan', wan);
  const save = saver(ctx, patchOf);
  const set = (p: Partial<WanCfg>): void => save({ ...wan, ...p });
  const mode = held<WanMode>(ctx, 'wan.mode4', () => 'WAN static IPv4 address', wan.mode4, (v) => v.kind !== 'static4' || (v.addr !== '' && v.gw !== ''), (v) => patchOf({ ...wan, mode4: v }));
  const mode6 = held<Wan6>(ctx, 'wan.v6', () => 'WAN static IPv6 address', wan.v6, (v) => v.kind !== 'static6' || (v.addr !== '' && v.gw !== ''), (v) => patchOf({ ...wan, v6: v }));
  const m = mode.get();
  const v6 = mode6.get();
  const setM = (p: Partial<WanMode>): void => mode.set({ ...mode.get(), ...p } as WanMode);
  const set6 = (p: Partial<Wan6>): void => mode6.set({ ...mode6.get(), ...p } as Wan6);
  // Going back to the draft's own mode restores its values.
  const setKind = (k: WanMode['kind']): void => mode.set(wanModeOf(k, wan.mode4));
  const setKind6 = (k: Wan6['kind']): void => mode6.set(wan6Of(k, wan.v6));
  const mode4Fields: (HTMLElement | null)[] =
    m.kind === 'dhcp4'
      ? [textField(sink, 'DHCP client ID', 'wan.mode4.client_id', m.client_id, (v) => setM({ client_id: v }), { optional: true, help: 'Optional. Only if the provider requires one.' })]
      : m.kind === 'static4'
        ? [
            textField(sink, 'Address with prefix length', 'wan.mode4.addr', m.addr, (v) => setM({ addr: v ?? '' }), { check: net4, placeholder: '203.0.113.10/24' }),
            textField(sink, 'Gateway', 'wan.mode4.gw', m.gw, (v) => setM({ gw: v ?? '' }), { check: ip4, placeholder: '203.0.113.1' }),
          ]
        : [
            textField(sink, 'User name', 'wan.mode4.user', m.user, (v) => setM({ user: v ?? '' })),
            textField(sink, 'Service name', 'wan.mode4.service', m.service, (v) => setM({ service: v }), { optional: true }),
            fieldRow(sink, 'Password', 'wan.mode4.secret', 'Stored in the secret store; never shown again.', () =>
              actionButton({
                label: 'Set PPPoE password',
                notify: ctx.notify,
                run: async () => {
                  const r = await formDialog({ title: 'PPPoE password', fields: [{ name: 'pw', label: 'Password', type: 'password', required: true }] });
                  if (!r) return null;
                  return ctx.config.patch({}, { [m.secret]: r['pw'] ?? '' });
                },
              }),
            ),
          ];
  const v6Fields: (HTMLElement | null)[] =
    v6.kind === 'dhcp6_pd'
      ? [
          numField(sink, 'Requested prefix length', 'wan.v6.prefix_len', v6.prefix_len, (v) => set6({ prefix_len: v ?? 56 }), { min: 48, max: 64, help: '48 to 64; 56 is common. Each LAN or VLAN that tracks it uses one /64.' }),
          boolField(sink, 'Also request a WAN address (IA_NA)', 'wan.v6.request_na', v6.request_na, (v) => set6({ request_na: v })),
        ]
      : v6.kind === 'static6'
        ? [
            textField(sink, 'Address with prefix length', 'wan.v6.addr', v6.addr, (v) => set6({ addr: v ?? '' }), { check: net6, placeholder: '2001:db8::2/64' }),
            textField(sink, 'Gateway', 'wan.v6.gw', v6.gw, (v) => set6({ gw: v ?? '' }), { check: ip6, placeholder: '2001:db8::1' }),
            textField(sink, 'Routed prefix for the LANs', 'wan.v6.prefix', v6.prefix, (v) => set6({ prefix: v }), { check: net6, optional: true, placeholder: '2001:db8:100::/56', help: 'Optional. The prefix the provider routes to you; LANs and VLANs can track it.' }),
          ]
        : [];
  return [
    group(
      'IPv4',
      mode.note(),
      selectField(sink, 'Connection', 'wan.mode4', WAN4_KINDS, m.kind, setKind),
      ...mode4Fields,
    ),
    group(
      'IPv6',
      mode6.note(),
      selectField(sink, 'IPv6', 'wan.v6', WAN6_KINDS, v6.kind, setKind6, 'Choose "No IPv6" when the upstream delegates no prefix.'),
      ...v6Fields,
    ),
    group(
      'Link',
      numField(sink, 'VLAN tag', 'wan.vlan', wan.vlan, (v) => set({ vlan: v }), { optional: true, min: 1, max: 4094, help: 'Optional. Only if the provider requires a tagged WAN.' }),
      textField(sink, 'MAC address override', 'wan.mac', wan.mac, (v) => set({ mac: v }), { check: mac, optional: true, placeholder: '02:00:00:00:00:01' }),
      numField(sink, 'MTU', 'wan.mtu', wan.mtu, (v) => set({ mtu: v }), { optional: true, min: 576, max: 9216 }),
      rowEditor<DhcpOption>(ctx, sink, {
        title: 'DHCP options',
        item: 'DHCP option',
        path: 'wan.custom_dhcp_options',
        owner: 'WAN',
        rows: wan.custom_dhcp_options,
        columns: [
          { label: 'Code', key: 'code', number: { min: 1, max: 254 } },
          { label: 'Value', key: 'value' },
        ],
        patchOf: (rows) => patchOf({ ...wan, custom_dhcp_options: rows }),
      }),
    ),
  ];
}

/** The WAN form (IPv4 mode, IPv6 mode, link options). */
export function wanForm(ctx: ViewContext): HTMLElement {
  return sectionForm(ctx, ['wan'], (cfg, sink) => wanBody(ctx, cfg, sink));
}

// ------------------------------------------------------- LAN and VLANs --

/** IPv4 parts of `a.b.c.d/len`, or null. */
function v4Parts(cidr: string | null): number[] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(cidr ?? '');
  return m ? m.slice(1).map(Number) : null;
}

/** DHCP pool defaults for a /24-or-larger network: .100 to .199 of its first /24. */
export function defaultDhcp4(v4: string | null): Dhcp4Cfg {
  const p = v4Parts(v4);
  const base = p && (p[4] as number) <= 24 ? `${p[0]}.${p[1]}.${p[2]}` : null;
  return { enabled: true, pool_start: base ? `${base}.100` : '', pool_end: base ? `${base}.199` : '', lease_secs: 86_400, domain: null };
}

/** A new network: the subnet, its .1 gateway and a DHCP pool; tracked IPv6 when the WAN delegates a prefix. */
export function newNet(name: string, v4: string, wan6: Wan6, subnetId: number): NetCfg {
  const p = v4Parts(v4);
  return {
    name,
    v4,
    gw4: p ? `${p[0]}.${p[1]}.${p[2]}.1` : null,
    dhcp4: defaultDhcp4(v4),
    v6: wan6.kind === 'none' ? null : { addressing: { kind: 'track', pd_subnet_id: subnetId }, ra: 'slaac', dhcp6_range: null },
    dns_servers: [],
    reservations: [],
    static_routes: [],
    managed_network: false,
  };
}

/** Inclusive IPv4 bounds for detecting overlap with a proposed /24. */
function v4Range(cidr: string | null): [number, number][] {
  const p = v4Parts(cidr);
  if (!p) return [];
  const size = 2 ** (32 - p[4]!);
  const address = p.slice(0, 4).reduce((n, octet) => n * 256 + octet, 0);
  const start = Math.floor(address / size) * size;
  return [[start, start + size - 1]];
}

/** Suggest a usable LAN address. Skip whole DHCP pools, even on large subnets.
 * The operator still needs to check for statically addressed devices. */
export function hostIpv4Proposal(cfg: DesiredConfig): string | null {
  const net = cfg.lan.untagged;
  if (!net?.v4 || !net.gw4 || net.v4.endsWith('/0')) return null;
  const range = v4Range(net.v4)[0];
  if (!range) return null;
  const [network, broadcast] = range;
  const reserved = new Set([net.gw4, ...net.reservations.map((r) => r.ip), ...cfg.firewall.port_forwards.map((f) => f.dst)]);
  const pool = net.dhcp4;
  const numberOf = (ip: string): number => ip.split('.').reduce((v, octet) => v * 256 + Number(octet), 0);
  const exclude = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3'].flatMap(v4Range);
  // Validation keeps the pool reserved even while the server is disabled.
  if (pool) exclude.push([numberOf(pool.pool_start), numberOf(pool.pool_end)]);
  for (let n = network + 1; n < broadcast; n++) {
    const skip = exclude.find(([lo, hi]) => n >= lo && n <= hi);
    if (skip) {
      n = skip[1];
      continue;
    }
    const ip = [24, 16, 8, 0].map((bits) => (n >>> bits) & 255).join('.');
    if (!reserved.has(ip)) return ip;
  }
  return null;
}

/** Ubuntu remains off the LAN until the operator opts in. */
export function hostLanFields(ctx: ViewContext, cfg: DesiredConfig): HTMLElement {
  const key = 'lan.host_ipv4';
  const sink = new IssueSink(ctx.config.issues.get(), [key]);
  const address = cfg.lan.host_ipv4 ?? null;
  const suggestion = hostIpv4Proposal(cfg);
  const save = (ip: string | null): void => {
    if (address !== ip) report(ctx, ctx.config.edit(key, ip));
  };
  const available = address !== null || suggestion !== null;
  return group(
    'Ubuntu internet access',
    fieldRow(sink, 'Use Ubuntu as a LAN client', `${key}.enabled`,
      available ? 'Prefer the OPNsense VM for Ubuntu’s IPv4 traffic while the gateway is reachable.' :
        'Set up an untagged IPv4 LAN with a gateway and a free address in LAN/VLANs first.',
      () => h('input', { type: 'checkbox', checked: address !== null, disabled: !available,
        onchange: (e: Event) => save((e.target as HTMLInputElement).checked ? suggestion : null) }),
      address === null ? [key] : []),
    address === null ? null : textField(sink, 'Ubuntu LAN IPv4 address', key, address, save, {
      check: ip4, optional: true,
      help: 'Choose an unused address outside the DHCP pool and reservations. Clear it to disconnect Ubuntu from the LAN.',
    }),
  );
}

/** Suggest a free VLAN ID and subnet together. In particular VLAN 2570's
 * usual network would overlap the default untagged LAN. */
export function nextVlan(vlans: readonly VlanCfg[], wan6: Wan6, reserved: readonly (string | null)[] = [DEFAULT_LAN_V4]): VlanCfg {
  const used = new Set(vlans.map((v) => v.id));
  const networks = [...reserved, ...vlans.map((v) => v.net.v4)].flatMap(v4Range);
  for (let id = 10; id <= 4090; id += 10) {
    if (used.has(id)) continue;
    const start = 10 * 2 ** 24 + id * 256;
    if (networks.some(([lo, hi]) => start <= hi && start + 255 >= lo)) continue;
    return { id, net: newNet(`VLAN${id}`, `10.${id >> 8}.${id & 255}.0/24`, wan6, id & 255) };
  }
  throw new Error('No free VLAN and subnet combination is available in the automatic range.');
}

const V6_KINDS = [
  ['off', 'No IPv6 (IPv4 only)'],
  ['track', "Track the WAN's delegated prefix"],
  ['static', 'Static prefix'],
] as const;

const RA_MODES: readonly (readonly [RaMode, string])[] = [
  ['slaac', 'SLAAC (clients pick their addresses)'],
  ['stateful', 'DHCPv6 (the appliance assigns addresses)'],
  ['assisted', 'SLAAC and DHCPv6'],
];

/** A static prefix needs its gateway, a DHCPv6 range both ends. */
function v6Complete(v: NetCfg['v6']): boolean {
  if (!v) return true;
  const a = v.addressing;
  const r = v.dhcp6_range ?? null;
  return (a.kind !== 'static' || (a.prefix !== '' && a.gateway !== '')) && (r === null || (r.start !== '' && r.end !== ''));
}

/** Fields of one network (untagged LAN or a VLAN) at `path`. */
function netFields(ctx: ViewContext, sink: IssueSink, path: string, net: NetCfg, patchOf: PatchOf<NetCfg>): (HTMLElement | null)[] {
  const save = saver(ctx, patchOf);
  const set = (p: Partial<NetCfg>): void => save({ ...net, ...p });
  // `?? null`: a key the server left out is off, like an explicit null.
  const saved4 = net.dhcp4 ?? null;
  const dhcp = held<Dhcp4Cfg | null>(ctx, `${path}.dhcp4`, () => `${net.name}: DHCP server`, saved4, (v) => !v?.enabled || (v.pool_start !== '' && v.pool_end !== ''), (v) => patchOf({ ...net, dhcp4: v }));
  const d4 = dhcp.get();
  const setD4 = (p: Partial<Dhcp4Cfg>): void => dhcp.set({ ...(dhcp.get() ?? defaultDhcp4(net.v4)), ...p });
  const saved6 = net.v6 ?? null;
  const ipv6 = held<NetCfg['v6']>(ctx, `${path}.v6`, (v) => `${net.name}: ${v?.addressing.kind === 'static' ? 'static IPv6' : 'DHCPv6 range'}`, saved6, v6Complete, (v) => patchOf({ ...net, v6: v }));
  const v6 = ipv6.get();
  const v6Kind = v6 === null ? 'off' : v6.addressing.kind;
  const setV6Kind = (k: (typeof V6_KINDS)[number][0]): void => {
    if (k === v6Kind) return;
    if (k === 'off') return ipv6.set(null);
    if (k === saved6?.addressing.kind) return ipv6.set(saved6);
    const addressing = k === 'track' ? ({ kind: 'track', pd_subnet_id: 0 } as const) : ({ kind: 'static', prefix: '', gateway: '' } as const);
    ipv6.set({ ra: v6?.ra ?? 'slaac', dhcp6_range: v6?.dhcp6_range ?? null, addressing }, true);
  };
  const v6Fields: (HTMLElement | null)[] = [];
  if (v6 !== null) {
    const now = (): NonNullable<NetCfg['v6']> => ipv6.get() ?? v6;
    const setV6 = (p: Partial<typeof v6>, redraw = false): void => ipv6.set({ ...now(), ...p }, redraw);
    const setStatic = (p: { prefix?: string; gateway?: string }): void => setV6({ addressing: { ...a, ...now().addressing, ...p } as typeof a });
    const a = v6.addressing;
    if (a.kind === 'track') {
      v6Fields.push(numField(sink, 'Subnet ID', `${path}.v6.addressing.pd_subnet_id`, a.pd_subnet_id, (v) => setV6({ addressing: { kind: 'track', pd_subnet_id: v ?? 0 } }), { min: 0, max: 65535, help: 'Which /64 of the delegated prefix this network uses; unique per network.' }));
    } else {
      v6Fields.push(
        textField(sink, 'Prefix', `${path}.v6.addressing.prefix`, a.prefix, (v) => setStatic({ prefix: v ?? '' }), { check: net6, placeholder: 'fd00:1::/64' }),
        textField(sink, 'Gateway address', `${path}.v6.addressing.gateway`, a.gateway, (v) => setStatic({ gateway: v ?? '' }), { check: ip6, placeholder: 'fd00:1::1' }),
      );
    }
    v6Fields.push(selectField(sink, 'Router advertisements', `${path}.v6.ra`, RA_MODES, v6.ra, (ra) => {
      // Without DHCPv6 the range is not shown: do not wait for its other end.
      const r = now().dhcp6_range ?? null;
      const half = r !== null && (r.start === '' || r.end === '');
      setV6({ ra, ...(ra === 'slaac' && half ? { dhcp6_range: null } : {}) }, true);
    }));
    if (v6.ra !== 'slaac') {
      const r = v6.dhcp6_range;
      const setRange = (p: { start?: string; end?: string }): void => {
        const next = { start: '', end: '', ...now().dhcp6_range, ...p };
        setV6({ dhcp6_range: next.start === '' && next.end === '' ? null : next });
      };
      v6Fields.push(
        textField(sink, 'DHCPv6 range start', `${path}.v6.dhcp6_range.start`, r?.start ?? null, (v) => setRange({ start: v ?? '' }), { optional: true, check: ip6, help: 'Optional. Set both ends or neither.' }),
        textField(sink, 'DHCPv6 range end', `${path}.v6.dhcp6_range.end`, r?.end ?? null, (v) => setRange({ end: v ?? '' }), { optional: true, check: ip6 }),
      );
    }
  }
  return [
    textField(sink, 'Name', `${path}.name`, net.name, (v) => set({ name: v ?? '' })),
    group(
      'IPv4',
      textField(sink, 'Network', `${path}.v4`, net.v4, (v) => set({ v4: v }), { optional: true, check: net4, placeholder: DEFAULT_LAN_V4, help: 'Address and prefix length. Empty: no IPv4 on this network.' }),
      textField(sink, 'Appliance address (gateway)', `${path}.gw4`, net.gw4, (v) => set({ gw4: v }), { optional: true, check: ip4, placeholder: DEFAULT_LAN_GATEWAY }),
      dhcp.note(),
      boolField(sink, 'DHCP server', `${path}.dhcp4.enabled`, d4?.enabled === true, (on) => (on ? setD4({ enabled: true }) : dhcp.set(saved4 ? { ...saved4, enabled: false } : null)), 'Hands out IPv4 addresses on this network.'),
      ...(d4?.enabled
        ? [
            textField(sink, 'Pool start', `${path}.dhcp4.pool_start`, d4.pool_start, (v) => setD4({ pool_start: v ?? '' }), { check: ip4 }),
            textField(sink, 'Pool end', `${path}.dhcp4.pool_end`, d4.pool_end, (v) => setD4({ pool_end: v ?? '' }), { check: ip4 }),
            numField(sink, 'Lease time (seconds)', `${path}.dhcp4.lease_secs`, d4.lease_secs, (v) => setD4({ lease_secs: v ?? 86_400 }), { min: 60, max: 4_294_967_295 }),
            textField(sink, 'Domain', `${path}.dhcp4.domain`, d4.domain, (v) => setD4({ domain: v }), { optional: true, help: 'Optional. Default: the local domain of the DNS settings.' }),
          ]
        : []),
    ),
    group('IPv6', ipv6.note(), selectField(sink, 'IPv6', `${path}.v6`, V6_KINDS, v6Kind, setV6Kind, undefined, [`${path}.v6.addressing`]), ...v6Fields),
    group(
      'Clients',
      listField(sink, 'DNS servers for clients', `${path}.dns_servers`, net.dns_servers, (v) => set({ dns_servers: v }), 'One per line. Empty: the appliance itself.', ip),
      rowEditor<Reservation>(ctx, sink, {
        title: 'Reservations',
        item: 'reservation',
        path: `${path}.reservations`,
        owner: net.name,
        rows: net.reservations,
        columns: [
          { label: 'MAC', key: 'mac', check: mac, placeholder: '00:11:22:33:44:55' },
          { label: 'IPv4', key: 'ip', check: ip4 },
          { label: 'Host name', key: 'hostname', optional: true },
          { label: 'IPv6', key: 'ipv6', optional: true, check: ip6 },
          { label: 'DUID', key: 'duid', optional: true },
        ],
        patchOf: (rows) => patchOf({ ...net, reservations: rows }),
      }),
      rowEditor<StaticRoute>(ctx, sink, {
        title: 'Static routes',
        item: 'static route',
        path: `${path}.static_routes`,
        owner: net.name,
        rows: net.static_routes,
        columns: [
          { label: 'Destination', key: 'dest', check: netCheck, placeholder: '10.20.0.0/16' },
          { label: 'Via', key: 'via', check: ip },
          { label: 'Description', key: 'descr', optional: true, empty: '' },
        ],
        patchOf: (rows) => patchOf({ ...net, static_routes: rows }),
      }),
      boolField(sink, 'Managed network (admission control)', `${path}.managed_network`, net.managed_network, (v) => set({ managed_network: v }), 'Only admitted clients reach other networks (design 15.3).'),
    ),
  ];
}

function lanBody(ctx: ViewContext, cfg: DesiredConfig, sink: IssueSink): (HTMLElement | null)[] {
  const lan = cfg.lan;
  const lanPatch = patcher('lan', lan);
  const saveLan = saver(ctx, lanPatch);
  const vlansPatch = patcher('vlans', cfg.vlans);
  const saveVlans = saver(ctx, vlansPatch);
  const u = lan.untagged ?? null;
  const vlans = cfg.vlans;
  return [
    group(
      'Untagged LAN',
      boolField(sink, 'Untagged network on the LAN port', 'lan.untagged', u !== null, (on) => saveLan({ ...lan, untagged: on ? newNet('LAN', DEFAULT_LAN_V4, cfg.wan.v6, 0) : null }, () => ctx.config.dropIncomplete('lan.untagged.')), 'Off: the LAN port carries only the VLANs below.'),
      ...(u ? netFields(ctx, sink, 'lan.untagged', u, (n) => lanPatch({ ...lan, untagged: n })) : []),
      boolField(sink, 'Preserve existing LAN settings', 'lan.preserve_existing', lan.preserve_existing, (v) => saveLan({ ...lan, preserve_existing: v }), 'The values above were taken over from the router this appliance replaces.'),
    ),
    ...vlans.map((v, i) =>
      h(
        'fieldset',
        { class: 'subform vlan', dataset: { vlan: String(v.id) } },
        h('legend', null, `VLAN ${v.id}: ${v.net.name}`),
        numField(sink, 'VLAN ID', `vlans[${i}].id`, v.id, (id) => saveVlans(vlans.map((x, n) => (n === i ? { ...x, id: id ?? x.id } : x))), { min: 1, max: 4094 }),
        ...netFields(ctx, sink, `vlans[${i}].net`, v.net, (net) => vlansPatch(vlans.map((x, n) => (n === i ? { ...x, net } : x)))),
        h('button', { type: 'button', class: 'danger', onclick: () => saveVlans(vlans.filter((_, n) => n !== i), () => ctx.config.removeIncompleteIndex('vlans', i)) }, `Remove VLAN ${v.id}`),
      ),
    ),
    toolbar(h('button', { type: 'button', onclick: () => {
      const reserved = [u?.v4 ?? DEFAULT_LAN_V4, cfg.mgmt.v4, cfg.wan.mode4.kind === 'static4' ? cfg.wan.mode4.addr : null];
      try {
        saveVlans([...vlans, nextVlan(vlans, cfg.wan.v6, reserved)]);
      } catch (e) {
        ctx.notify.error(e);
      }
    } }, 'Add VLAN')),
  ];
}

/** The LAN form: the untagged network and the VLANs. */
export function lanForm(ctx: ViewContext): HTMLElement {
  return sectionForm(ctx, ['lan', 'vlans'], (cfg, sink) => lanBody(ctx, cfg, sink));
}

// --------------------------------------------------------- Management --

function mgmtBody(ctx: ViewContext, cfg: DesiredConfig, sink: IssueSink): (HTMLElement | null)[] {
  const m = cfg.mgmt;
  const save = saver(ctx, patcher<MgmtCfg>('mgmt', m));
  const set = (p: Partial<MgmtCfg>): void => save({ ...m, ...p });
  return [
    h('p', null, 'A private link between Ubuntu and the OPNsense VM, used only by vOPNsense. Its addresses must not overlap any WAN, LAN or VLAN network.'),
    textField(sink, 'Network', 'mgmt.v4', m.v4, (v) => set({ v4: v ?? '' }), { check: net4, placeholder: '10.255.253.0/30', help: 'A /30 with exactly two addresses.' }),
    textField(sink, 'Host address', 'mgmt.host4', m.host4, (v) => set({ host4: v ?? '' }), { check: ip4 }),
    textField(sink, 'VM address', 'mgmt.guest4', m.guest4, (v) => set({ guest4: v ?? '' }), { check: ip4 }),
    textField(sink, 'IPv6 network', 'mgmt.v6', m.v6, (v) => set({ v6: v }), { optional: true, check: net6 }),
    numField(sink, 'OPNsense API port', 'mgmt.opnsense_api_port', m.opnsense_api_port, (v) => set({ opnsense_api_port: v ?? 443 }), { min: 1, max: 65535 }),
    numField(sink, 'vop-guestd port', 'mgmt.guestd_port', m.guestd_port, (v) => set({ guestd_port: v ?? 8443 }), { min: 1, max: 65535 }),
  ];
}

/** The management network form, with the controller's conflict-free proposal. */
export function mgmtForm(ctx: ViewContext): HTMLElement {
  const proposal = resource(ctx.scope, ctx.store, () => ctx.api.mgmtProposal());
  return h(
    'div',
    null,
    sectionForm(ctx, ['mgmt'], (cfg, sink) => mgmtBody(ctx, cfg, sink)),
    panel(
      'Suggested management network',
      loaded(ctx, proposal, (p) => [
        p.proposal ? kv([['Network', p.proposal.v4], ['Host address', p.proposal.host4], ['VM address', p.proposal.guest4]]) : val(null, 'no proposal'),
        p.rejected.length ? h('p', { class: 'muted' }, `Skipped (in use on this host): ${p.rejected.join(', ')}`) : null,
        p.proposal ? actionButton({ label: 'Use suggestion', notify: ctx.notify, run: () => ctx.config.edit('mgmt', p.proposal) }) : null,
      ]),
    ),
  );
}
