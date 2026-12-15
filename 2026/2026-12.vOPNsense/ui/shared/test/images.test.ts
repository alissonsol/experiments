// Requirements: IMG-002, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e9ea2e-56ad-492f-b4d5-444aed7733bd
// OPNsense image retention view (IMG-002): roles, provisioning state,
// released images and every limitation are visible; no image directory and
// missing latest/previous images are called out.
import { describe, expect, it } from 'vitest';
import { imageRetentionView, NOT_CLASSIFIED, ROLE_LABEL } from '../src/components/images';
import type { ImageRetentionReport, RetainedImage } from '../src/generated/index';
import { NOW } from './fixtures';
import { text } from './harness';

const img = (version: string, role: RetainedImage['role'], ok: boolean): RetainedImage => ({
  file: `OPNsense-${version}-nano-amd64.img`,
  version,
  kind: 'nano',
  verified_at: NOW - 1000,
  provisioned_ok: ok,
  role,
});

describe('image retention view', () => {
  it('shows the latest verified and previous known-good images with what was released', () => {
    const r: ImageRetentionReport = {
      available: true,
      images: [img('26.7', 'latest_verified', false), img('26.4', 'in_use', false), img('26.1', 'previous_known_good', true)],
      released: ['OPNsense-25.7-nano-amd64.img'],
      limitations: [],
      recorded_at: NOW,
    };
    const el = imageRetentionView(r);
    const t = text(el);
    for (const role of ['latest_verified', 'in_use', 'previous_known_good'] as const) expect(t).toContain(ROLE_LABEL[role]);
    expect(t).toContain('OPNsense-26.1-nano-amd64.img');
    expect(t).toContain('Released by the last run: OPNsense-25.7-nano-amd64.img');
    expect(el.querySelector('.badge-missing')).toBeNull();
    expect(el.querySelector('.warnings')).toBeNull();
    expect(el.querySelectorAll('tbody tr').length).toBeGreaterThanOrEqual(3);
  });

  it('flags a missing previous known-good image after a recorded run and lists the limitations', () => {
    const r: ImageRetentionReport = {
      available: true,
      images: [img('26.7', 'latest_verified', false)],
      released: [],
      limitations: ['storage safety prevents keeping the previous known-good image /srv/x/images/OPNsense-26.1-nano-amd64.img'],
      recorded_at: NOW,
    };
    const el = imageRetentionView(r);
    const t = text(el);
    const missing = el.querySelectorAll('.badge-missing');
    expect(missing).toHaveLength(1);
    expect(missing[0]?.textContent).toBe('not kept');
    expect(t).not.toContain(NOT_CLASSIFIED);
    expect(t).toContain('Retention limitations');
    expect(t).toContain('storage safety prevents keeping');
    expect(t).not.toContain('Released by the last run');
    // Neither role kept after a run: both are flagged.
    const none = imageRetentionView({ ...r, images: [img('26.7', 'in_use', false)] });
    expect(none.querySelectorAll('.badge-missing')).toHaveLength(2);
  });

  it('does not report images missing before the first retention run', () => {
    const r: ImageRetentionReport = {
      available: true,
      images: [img('26.7', 'stored', false)],
      released: [],
      limitations: ['image retention has not run yet'],
      recorded_at: null,
    };
    const el = imageRetentionView(r);
    const t = text(el);
    expect(el.querySelector('.badge-missing')).toBeNull();
    expect(t.split(NOT_CLASSIFIED)).toHaveLength(3);
    expect(el.querySelector('span.unknown[title="never"]')).not.toBeNull();
    expect(t).toContain(ROLE_LABEL.stored);
    expect(t).toContain('OPNsense-26.7-nano-amd64.img');
  });

  it('explains when there is no image directory yet', () => {
    const el = imageRetentionView({ available: false, images: [], released: [], limitations: ['no runtime root yet: images are downloaded during activation'], recorded_at: null });
    expect(text(el)).toContain('No image directory yet.');
    expect(text(el)).toContain('no runtime root yet');
    const bare = imageRetentionView({ available: false, images: [], released: [], limitations: [], recorded_at: null });
    expect(bare.querySelector('.warnings')).toBeNull();
  });
});
