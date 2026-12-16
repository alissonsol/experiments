// Requirements: CFG-002, DAT-003, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421ef959-6a9f-4438-a199-200794ddb9f9
// Drift guards between the GUI and the Rust producers it depends on: the
// generated constants (typed-confirmation phrases, metric names and label
// names, MIN_PASSPHRASE_LEN, the guest input-path firewall advisory ids)
// must equal vop_contracts (confirm.rs, metrics.rs, api.rs), the GUI must
// use them instead of a hand-kept copy, every metric name the GUI lists as
// produced must be emitted by vop-telemetry (services/telemetry/src/metrics.rs)
// with the contract's label names, and every firewall advisory id by
// vop-host (services/host/src/firewall.rs).
// The Rust sources are read as text so a rename on either side fails here.
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CONFIRMATION_PHRASES as CONFIRM, GUEST_INPUT_FIREWALL_IDS, METRIC_LABELS, METRIC_NAMES, MIN_PASSPHRASE_LEN } from '../src/generated/constants';
import { PHRASES } from '../src/tabs/configuration/sections';
import { METRIC, PRODUCED_METRICS } from '../src/tabs/monitoring/metrics';

const ROOT = resolve(__dirname, '../../..');
const read = (p: string): string => readFileSync(resolve(ROOT, p), 'utf8');

/** `(key, CONST)` pairs of a Rust `(&str, &str)` table resolved to their string values. */
function rustTable(src: string, table = 'ALL'): Record<string, string> {
  const consts = new Map<string, string>();
  for (const m of src.matchAll(/pub const ([A-Z0-9_]+): &str = "([^"]*)";/g)) consts.set(m[1] as string, m[2] as string);
  const all = new RegExp(`pub const ${table}: \\[\\(&str, &str\\); \\d+\\] = \\[([\\s\\S]*?)\\];`).exec(src);
  const out: Record<string, string> = {};
  for (const m of (all?.[1] ?? '').matchAll(/\("([A-Za-z0-9]+)", ([A-Z0-9_]+)\)/g)) out[m[1] as string] = consts.get(m[2] as string) ?? `<unknown ${m[2]}>`;
  return out;
}

describe('contract drift', () => {
  it('MIN_PASSPHRASE_LEN matches vop-contracts', () => {
    const m = /pub const MIN_PASSPHRASE_LEN: usize = (\d+);/.exec(read('shared/contracts/src/api.rs'));
    expect(m?.[1]).toBeDefined();
    expect(MIN_PASSPHRASE_LEN).toBe(Number(m?.[1]));
  });

  it('every produced metric name is emitted by vop-telemetry', () => {
    const src = read('services/telemetry/src/metrics.rs');
    for (const name of PRODUCED_METRICS) expect(src, name).toContain(`"${name}"`);
    expect(Object.values(METRIC)).toEqual(expect.arrayContaining([...PRODUCED_METRICS]));
    // Every host sampler sample carries the host label (the store ignores
    // it); host.disk.* also the path label, nic.* the iface label and
    // host.cpu.temp the sensor label, by the contract's constants.
    expect(src).toContain('(LABEL_HOST.to_owned(), self.host.clone())');
    expect(src).toMatch(/"host\.disk\.util",[\s\S]{0,200}\(LABEL_PATH, &path\)/);
    expect(src).toContain('(LABEL_IFACE, iface.as_str())');
    expect(src).toMatch(/"host\.cpu\.temp",[\s\S]{0,200}\(LABEL_SENSOR, t\.sensor\.as_str\(\)\)/);
  });

  it('generated metric label names equal vop_contracts::metrics::LABELS', () => {
    const rust = rustTable(read('shared/contracts/src/metrics.rs'), 'LABELS');
    expect(Object.keys(rust)).toEqual(['host', 'path', 'iface', 'sensor']);
    expect({ ...METRIC_LABELS }).toEqual(rust);
    // The store uses the generated name, not a copy.
    expect(read('ui/shared/src/store/store.ts')).toContain('METRIC_LABELS.host');
  });

  it('generated confirmation phrases equal vop_contracts::confirm::ALL', () => {
    const rust = rustTable(read('shared/contracts/src/confirm.rs'));
    expect(Object.keys(rust).length).toBeGreaterThan(0);
    expect({ ...CONFIRM }).toEqual(rust);
    expect(CONFIRM.restoreCaChange).toBe('RESTORE AND CHANGE CA IDENTITY');
    expect(PHRASES).toBe(CONFIRM);
  });

  it('generated metric names equal vop_contracts::metrics::ALL', () => {
    const rust = rustTable(read('shared/contracts/src/metrics.rs'));
    expect(Object.keys(rust).length).toBeGreaterThan(0);
    expect({ ...METRIC_NAMES }).toEqual(rust);
    expect(METRIC).toBe(METRIC_NAMES);
  });

  it('guest input-path firewall ids equal vop_contracts and are emitted by vop-host', () => {
    const m = /pub const GUEST_INPUT_FIREWALL_IDS: \[&str; \d+\] =\s*\[([^\]]*)\];/.exec(read('shared/contracts/src/api.rs'));
    const rust = [...(m?.[1] ?? '').matchAll(/"([^"]+)"/g)].map((x) => x[1]);
    expect(rust.length).toBeGreaterThan(0);
    expect([...GUEST_INPUT_FIREWALL_IDS]).toEqual(rust);
    const detector = read('services/host/src/firewall.rs');
    for (const id of GUEST_INPUT_FIREWALL_IDS) expect(detector, id).toContain(`"${id}"`);
    // The setup wizard uses the generated list, not a copy.
    expect(read('ui/shared/src/components/advisories.ts')).not.toContain("'firewall.");
  });

  it('no hand-kept phrase table remains', () => {
    expect(existsSync(resolve(ROOT, 'ui/shared/src/confirmations.ts'))).toBe(false);
  });

  it('confirmation phrases are unique non-empty upper-case words', () => {
    const phrases = Object.values(CONFIRM);
    expect(new Set(phrases).size).toBe(phrases.length);
    for (const p of phrases) expect(p).toMatch(/^[A-Z][A-Z ]*[A-Z]$/);
  });
});
