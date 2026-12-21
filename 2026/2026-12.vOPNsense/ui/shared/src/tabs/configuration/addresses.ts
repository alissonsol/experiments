// Requirements: NET-003, NET-004, NET-005, NET-009, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fea5ef-ebef-4aa9-9b2c-fb4ff523e124
// Syntax of the typed values of `DesiredConfig`: addresses, networks and
// MAC addresses. The controller refuses a whole draft edit when one of them
// does not parse, so the forms check them first and name the field. Whether
// a well-formed value makes sense stays with the controller's validation.

/** A check of one typed value: an error message, or `null` when it is well formed. */
export type Check = (s: string) => string | null;

/** Used when the operator adds an untagged LAN to a VLAN-only configuration. */
export const DEFAULT_LAN_V4 = '10.10.10.0/24';
export const DEFAULT_LAN_GATEWAY = '10.10.10.1';

export function isIpv4(s: string): boolean {
  const p = s.split('.');
  return p.length === 4 && p.every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255);
}

/** Number of 16-bit groups in `part`, or -1 when malformed; only the last part may end in an IPv4 address. */
function groups(part: string, last: boolean): number {
  if (part === '') return 0;
  const list = part.split(':');
  let n = 0;
  for (const [i, g] of list.entries()) {
    if (last && i === list.length - 1 && isIpv4(g)) n += 2;
    else if (/^[0-9a-f]{1,4}$/i.test(g)) n += 1;
    else return -1;
  }
  return n;
}

export function isIpv6(s: string): boolean {
  const [head = '', tail, ...more] = s.split('::');
  if (more.length) return false;
  if (tail === undefined) return groups(head, true) === 8;
  const a = groups(head, false);
  const b = groups(tail, true);
  return a >= 0 && b >= 0 && a + b <= 7;
}

function isNet(s: string, address: (a: string) => boolean, bits: number): boolean {
  const m = /^([^/]+)\/(0|[1-9]\d{0,2})$/.exec(s);
  return m !== null && address(m[1] as string) && Number(m[2]) <= bits;
}

export const isNet4 = (s: string): boolean => isNet(s, isIpv4, 32);
export const isNet6 = (s: string): boolean => isNet(s, isIpv6, 128);
export const isMac = (s: string): boolean => /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i.test(s);

const check = (ok: (s: string) => boolean, message: string): Check => (s) => (ok(s) ? null : message);

export const ip4: Check = check(isIpv4, `not an IPv4 address (example: ${DEFAULT_LAN_GATEWAY})`);
export const ip6: Check = check(isIpv6, 'not an IPv6 address (example: fd00:1::1)');
export const ip: Check = check((s) => isIpv4(s) || isIpv6(s), 'not an IP address');
export const net4: Check = check(isNet4, `not an IPv4 address with prefix length (example: ${DEFAULT_LAN_V4})`);
export const net6: Check = check(isNet6, 'not an IPv6 address with prefix length (example: fd00:1::/64)');
export const net: Check = check((s) => isNet4(s) || isNet6(s), 'not a network with prefix length (example: 10.20.0.0/16)');
export const mac: Check = check(isMac, 'not a MAC address (example: 00:11:22:33:44:55)');
