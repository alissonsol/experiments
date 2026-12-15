// Requirements: IMG-002, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429f1c8e-68b9-4de4-8827-4af018f6a5a7
// OPNsense image retention (IMG-002): the verified installer images the
// controller keeps (the latest verified one and one previous image known to
// provision successfully, plus images an active operation uses), what the
// last retention run released and every retention limitation it reported.
import { h } from '../dom';
import { fmtTs } from '../format';
import type { ImageRetentionReport, RetainedImageRole } from '../generated/index';
import { resource } from '../store/resource';
import { grid, kv, loaded, panel, type ViewContext } from '../view';
import { badge, val } from './value';

/** Operator wording of each retention role. */
export const ROLE_LABEL: Record<RetainedImageRole, string> = {
  latest_verified: 'Latest verified installer',
  previous_known_good: 'Previous known-good image',
  in_use: 'Kept: used by an active operation',
  stored: 'Stored (not yet classified by retention)',
};

/** Shown for the retained roles before the first retention run. */
export const NOT_CLASSIFIED = 'not classified yet (retention has not run)';

/** The retention report body (also used without a resource in tests). */
export function imageRetentionView(r: ImageRetentionReport): HTMLElement {
  if (!r.available) {
    return h('div', null, h('p', { class: 'muted' }, 'No image directory yet.'), limitationsList(r.limitations));
  }
  const has = (role: RetainedImageRole): boolean => r.images.some((i) => i.role === role);
  // Before the first retention run every image is "stored": nothing is
  // classified yet, so nothing can be reported missing.
  const kept = (role: RetainedImageRole, absent: string): string | HTMLElement => {
    if (r.recorded_at === null) return h('span', { class: 'muted' }, NOT_CLASSIFIED);
    return has(role) ? 'kept' : badge(absent, 'missing');
  };
  return h(
    'div',
    null,
    kv([
      ['Latest verified installer', kept('latest_verified', 'missing')],
      ['Previous known-good image', kept('previous_known_good', 'not kept')],
      ['Last retention run', val(fmtTs(r.recorded_at), 'never')],
    ]),
    grid(
      ['Image', 'Version', 'Kind', 'Verified', 'Provisioned successfully', 'Retention'],
      r.images.map((i) => [h('code', null, i.file), i.version, i.kind, val(fmtTs(i.verified_at)), i.provisioned_ok ? 'yes' : 'no', ROLE_LABEL[i.role]]),
      'Stored OPNsense images',
    ),
    r.released.length ? h('p', null, `Released by the last run: ${r.released.join(', ')}`) : null,
    limitationsList(r.limitations),
  );
}

function limitationsList(limitations: readonly string[]): HTMLElement | null {
  if (limitations.length === 0) return null;
  return h(
    'div',
    { class: 'warnings', role: 'status' },
    h('strong', null, 'Retention limitations'),
    h('ul', null, limitations.map((l) => h('li', null, l))),
  );
}

/** The "OPNsense images" panel (Components & Compatibility, Monitoring ▸ OPNsense). */
export function imageRetentionPanel(ctx: ViewContext): HTMLElement {
  const res = resource(ctx.scope, ctx.store, () => ctx.api.images(), { topics: ['operations'] });
  return panel('OPNsense images (retention)', loaded(ctx, res, (r) => imageRetentionView(r)));
}
