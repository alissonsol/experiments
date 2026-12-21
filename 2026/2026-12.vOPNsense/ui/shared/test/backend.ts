// Requirements: CFG-001, NET-003, NET-004, NET-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e2f635-0bb7-4692-bfac-37720d85243b
// A fake controller that keeps one draft. Like the Rust types of
// `DesiredConfig` it refuses a patch with an unparsable address, network,
// MAC or out-of-range number (400, nothing saved).
import { isIPv4, isIPv6 } from 'node:net';
import type { DesiredConfig, DraftView, NetCfg, ValidationIssue } from '../src/generated/index';
import { ApiError } from '../src/transport/Transport';
import { NOW } from './fixtures';

/** RFC 7396 merge patch, as the controller applies it. */
export function mergePatch(target: unknown, patch: unknown): unknown {
  if (typeof patch !== 'object' || patch === null || Array.isArray(patch)) return patch;
  const out: Record<string, unknown> = typeof target === 'object' && target !== null && !Array.isArray(target) ? { ...(target as Record<string, unknown>) } : {};
  for (const [k, v] of Object.entries(patch as Record<string, unknown>)) {
    if (v === null) delete out[k];
    else out[k] = mergePatch(out[k], v);
  }
  return out;
}

const v6 = (s: string): boolean => isIPv6(s) && !s.includes('%');
const cidr = (s: string, ok: (a: string) => boolean, bits: number): boolean => {
  const [a = '', len = '', ...rest] = s.split('/');
  return rest.length === 0 && ok(a) && /^\d+$/.test(len) && Number(len) <= bits;
};

/** The first value the controller's types cannot hold, or `null`. */
export function unparsable(cfg: DesiredConfig): string | null {
  const bad: string[] = [];
  const need = (path: string, value: unknown, ok: (s: string) => boolean, optional = false): void => {
    if (optional && (value === null || value === undefined)) return;
    if (typeof value !== 'string' || !ok(value)) bad.push(`${path}: ${JSON.stringify(value)}`);
  };
  const int = (path: string, value: unknown, max: number, optional = false): void => {
    if (optional && (value === null || value === undefined)) return;
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > max) bad.push(`${path}: ${String(value)}`);
  };
  const net4 = (s: string): boolean => cidr(s, isIPv4, 32);
  const net6 = (s: string): boolean => cidr(s, v6, 128);
  const ip = (s: string): boolean => isIPv4(s) || v6(s);
  const mac = (s: string): boolean => /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(s);
  const any = (): boolean => true;
  const { wan, mgmt } = cfg;
  if (wan.mode4.kind === 'static4') {
    need('wan.mode4.addr', wan.mode4.addr, net4);
    need('wan.mode4.gw', wan.mode4.gw, isIPv4);
  }
  if (wan.v6.kind === 'static6') {
    need('wan.v6.addr', wan.v6.addr, net6);
    need('wan.v6.gw', wan.v6.gw, v6);
    need('wan.v6.prefix', wan.v6.prefix, net6, true);
  }
  need('wan.mac', wan.mac, mac, true);
  int('wan.vlan', wan.vlan, 65_535, true);
  int('wan.mtu', wan.mtu, 65_535, true);
  wan.custom_dhcp_options.forEach((o, i) => {
    int(`wan.custom_dhcp_options[${i}].code`, o.code, 255);
    need(`wan.custom_dhcp_options[${i}].value`, o.value, any);
  });
  const network = (p: string, n: NetCfg): void => {
    need(`${p}.name`, n.name, any);
    need(`${p}.v4`, n.v4, net4, true);
    need(`${p}.gw4`, n.gw4, isIPv4, true);
    if (n.dhcp4) {
      need(`${p}.dhcp4.pool_start`, n.dhcp4.pool_start, isIPv4);
      need(`${p}.dhcp4.pool_end`, n.dhcp4.pool_end, isIPv4);
      int(`${p}.dhcp4.lease_secs`, n.dhcp4.lease_secs, 2 ** 32 - 1);
    }
    if (n.v6) {
      const a = n.v6.addressing;
      if (a.kind === 'static') {
        need(`${p}.v6.addressing.prefix`, a.prefix, net6);
        need(`${p}.v6.addressing.gateway`, a.gateway, v6);
      } else int(`${p}.v6.addressing.pd_subnet_id`, a.pd_subnet_id, 65_535);
      if (n.v6.dhcp6_range) {
        need(`${p}.v6.dhcp6_range.start`, n.v6.dhcp6_range.start, v6);
        need(`${p}.v6.dhcp6_range.end`, n.v6.dhcp6_range.end, v6);
      }
    }
    n.dns_servers.forEach((s, i) => need(`${p}.dns_servers[${i}]`, s, ip));
    n.reservations.forEach((r, i) => {
      need(`${p}.reservations[${i}].mac`, r.mac, mac);
      need(`${p}.reservations[${i}].ip`, r.ip, isIPv4);
      need(`${p}.reservations[${i}].ipv6`, r.ipv6, v6, true);
    });
    n.static_routes.forEach((r, i) => {
      need(`${p}.static_routes[${i}].dest`, r.dest, (s) => net4(s) || net6(s));
      need(`${p}.static_routes[${i}].via`, r.via, ip);
      need(`${p}.static_routes[${i}].descr`, r.descr, any);
    });
  };
  if (cfg.lan.untagged) network('lan.untagged', cfg.lan.untagged);
  need('lan.host_ipv4', cfg.lan.host_ipv4, isIPv4, true);
  cfg.vlans.forEach((v, i) => {
    int(`vlans[${i}].id`, v.id, 65_535);
    network(`vlans[${i}].net`, v.net);
  });
  need('mgmt.v4', mgmt.v4, net4);
  need('mgmt.host4', mgmt.host4, isIPv4);
  need('mgmt.guest4', mgmt.guest4, isIPv4);
  need('mgmt.v6', mgmt.v6, net6, true);
  int('resources.vcpus', cfg.resources.vcpus, 65_535);
  cfg.dns.upstreams.forEach((s, i) => need(`dns.upstreams[${i}]`, s, ip));
  return bad[0] ?? null;
}

export interface LiveDraft {
  cfg: () => DesiredConfig;
  /** PATCH requests the controller refused. */
  refused: () => number;
  responders: Record<string, unknown>;
}

/** A draft that applies the patches it receives, and validation issues to report. */
export function liveDraft(start: DesiredConfig, issues: ValidationIssue[] = []): LiveDraft {
  let cfg = start;
  let id = 10;
  let refused = 0;
  const view = (): DraftView => ({ id, base: 3, status: 'draft', config: cfg, issues: [] });
  return {
    cfg: () => cfg,
    refused: () => refused,
    responders: {
      'GET /config': { revision: 3, config: start, applied_at: NOW - 1000 },
      'POST /config/drafts': () => view(),
      // Every PATCH replaces the draft by a new revision.
      'GET /config/drafts/:id': (c: { path: string }) => {
        const asked = Number(c.path.split('/').pop());
        return asked === id ? view() : { ...view(), id: asked, status: 'discarded', replaced_by: id };
      },
      'PATCH /config/drafts/:id': (c: { body?: unknown }) => {
        const next = mergePatch(cfg, (c.body as { patch: unknown }).patch) as DesiredConfig;
        const bad = unparsable(next);
        if (bad !== null) {
          refused += 1;
          throw new ApiError(400, { code: 'bad_request', message: `invalid configuration patch: ${bad}`, issues: [], request_id: null, operation_id: null, conflict: null });
        }
        cfg = next;
        id += 1;
        return view();
      },
      'POST /config/drafts/:id/validate': { valid: issues.length === 0, issues },
      'POST /config/drafts/:id/plan': () => ({ draft: id, base: 3, diff: [], steps: [{ name: 'render', description: 'render', impact: 'none' }], requires_approval: false, plan_hash: `ph${id}` }),
    },
  };
}
