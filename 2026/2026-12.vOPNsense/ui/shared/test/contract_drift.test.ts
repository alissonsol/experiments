// Requirements: CFG-002, DAT-003, MON-001
// Drift guards between the GUI and the Rust producers it depends on:
// MIN_PASSPHRASE_LEN must equal vop_contracts::api::MIN_PASSPHRASE_LEN, and
// every metric name the GUI lists as produced must be emitted by
// vop-telemetry (services/telemetry/src/metrics.rs). The Rust sources are
// read as text so a rename on either side fails here.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CONFIRM, MIN_PASSPHRASE_LEN } from '../src/confirmations';
import { METRIC, PRODUCED_METRICS } from '../src/tabs/monitoring/metrics';

const ROOT = resolve(__dirname, '../../..');
const read = (p: string): string => readFileSync(resolve(ROOT, p), 'utf8');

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
    // host.disk.* carry the path label; nic.* the iface label.
    expect(src).toMatch(/"host\.disk\.util",[\s\S]{0,200}\("path", &path\)/);
    expect(src).toContain('"iface"');
  });

  it('confirmation phrases are unique non-empty upper-case words', () => {
    const phrases = Object.values(CONFIRM);
    expect(new Set(phrases).size).toBe(phrases.length);
    for (const p of phrases) expect(p).toMatch(/^[A-Z][A-Z ]*[A-Z]$/);
  });
});
