// Requirements: APP-006, FLT-001, PRX-008, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427ed418-38f2-41e2-9e92-b0100b73bf9f
// Labels keep apart what the specification requires to be distinct: an
// alert is never "blocked", terminated transfers show delivered bytes,
// direct-routing reasons and treatments are named, and every application
// state has its own label.
import { describe, expect, it } from 'vitest';
import type { Action, InspectionOutcome } from '../src/generated/index';
import { actionLabel, capabilityLabel, directReasonLabel, outcomeLabel, RESULT_LABEL, STATE_LABEL, TREATMENT_LABEL } from '../src/i18n/en';

describe('labels', () => {
  it('actions: alert is never blocked; terminated shows delivered bytes', () => {
    const all: Action[] = ['alerted', 'blocked', 'terminated', 'allowed', 'quarantined', 'excepted'];
    expect(all.map((a) => actionLabel(a, 2048))).toEqual(['alert', 'blocked', 'terminated (2.00 KiB delivered)', 'allowed', 'quarantined', 'exception applied']);
    expect(actionLabel('terminated', null)).toBe('terminated (delivered bytes unknown)');
  });

  it('inspection outcomes', () => {
    const cases: [InspectionOutcome, string][] = [
      [{ kind: 'clean' }, 'clean'],
      [{ kind: 'malware_detected', name: 'Eicar' }, 'malware: Eicar'],
      [{ kind: 'ips_blocked', sid: 1, rev: 2 }, 'IPS blocked (sid 1 rev 2)'],
      [{ kind: 'alerted', sid: 3, rev: 4 }, 'alerted (sid 3 rev 4)'],
      [{ kind: 'uninspectable', reason: 'pinned' }, 'not inspectable: pinned'],
      [{ kind: 'limit_exceeded_known' }, 'scan limit exceeded (known size)'],
      [{ kind: 'limit_exceeded_late', released: 1024 }, 'scan limit exceeded late (1.00 KiB released)'],
      [{ kind: 'limit_exceeded_late', released: null }, 'scan limit exceeded late'],
      [{ kind: 'quarantined' }, 'quarantined'],
      [{ kind: 'scan_error', detail: 'clamd down' }, 'incomplete scan: clamd down'],
      [{ kind: 'excluded', exception_id: 'x1' }, 'excluded (exception x1)'],
      [{ kind: 'cached_verdict', versions: {} as never }, 'cached verdict'],
      [{ kind: 'not_applicable' }, 'not applicable'],
    ];
    for (const [o, l] of cases) expect(outcomeLabel(o)).toBe(l);
  });

  it('direct reasons, treatments, results, states and capabilities', () => {
    expect(directReasonLabel(null)).toBeNull();
    expect(
      (['unknown', 'pending', 'opted_out', 'incompatible', 'approved_flow_exclusion'] as const).map((kind) => directReasonLabel({ kind })),
    ).toEqual(['unknown', 'pending', 'opted out', 'incompatible', 'approved flow exclusion']);
    expect(directReasonLabel({ kind: 'configured', note: 'guest VLAN' })).toBe('configured policy: guest VLAN');
    expect(new Set(Object.values(TREATMENT_LABEL)).size).toBe(Object.keys(TREATMENT_LABEL).length);
    expect(new Set(Object.values(STATE_LABEL)).size).toBe(15);
    expect(RESULT_LABEL.tunnel).toContain('not eligible');
    expect(capabilityLabel('ids_payload')).toBe('Payload IDS/IPS');
    expect(capabilityLabel('firewall')).toBe('Firewall');
  });
});
