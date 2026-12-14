// Requirements: CFG-001, CFG-002, PRE-001, PRE-002, APP-006, FAIL-001, SEC-002, PRX-005, CERT-001
// Setup wizard shown while the appliance is unconfigured (design 21.2):
// runtime root → prerequisites → interfaces & roles → WAN → LAN/VLANs →
// management → resources → DNS → firewall/port-forwards → failure policy
// (+disclosures) → IDS inventory approval → exclusions approval → CA
// creation → cache/AV → telemetry → startup → review plan → activate.
// Configuration steps edit one setup draft; activation runs its plan.
import { actionButton } from '../../components/action';
import { confirmDialog } from '../../components/dialog';
import type { FieldDef } from '../../components/form';
import { val } from '../../components/value';
import { h } from '../../dom';
import type { IdsRuleDecision } from '../../generated/index';
import { resource } from '../../store/resource';
import { signal } from '../../store/signal';
import { grid, kv, loaded, panel, reactive, toolbar, type ViewContext } from '../../view';
import { configEditor, planView } from './page';
import { CONFIRMATION_PHRASES as CONFIRM } from '../../generated/constants';
import { DISCLOSURE_TEXT, FIELDS } from './sections';

/** Typed confirmation of activation. */
export const ACTIVATE_PHRASE = CONFIRM.activate;

/** Kind of wizard step. */
export type StepKind = 'runtime-root' | 'prerequisites' | 'fields' | 'ids' | 'exclusions' | 'review';

/** One wizard step. */
export interface WizardStep {
  readonly id: string;
  readonly label: string;
  readonly kind: StepKind;
  readonly fields?: readonly FieldDef[];
  readonly note?: string;
}

const pick = (fields: readonly FieldDef[], prefix: string): FieldDef[] => fields.filter((x) => x.path.startsWith(prefix));

/** Wizard steps in their fixed order. */
export const WIZARD_STEPS: readonly WizardStep[] = Object.freeze([
  { id: 'runtime-root', label: 'Runtime root', kind: 'runtime-root' },
  { id: 'prerequisites', label: 'Prerequisites', kind: 'prerequisites' },
  { id: 'interfaces', label: 'Interfaces & roles', kind: 'fields', fields: pick(FIELDS.network, 'interfaces.') },
  { id: 'wan', label: 'WAN', kind: 'fields', fields: pick(FIELDS.network, 'wan.') },
  { id: 'lan', label: 'LAN/VLANs', kind: 'fields', fields: [...pick(FIELDS.network, 'lan.'), ...pick(FIELDS.network, 'vlans')] },
  { id: 'management', label: 'Management', kind: 'fields', fields: pick(FIELDS.network, 'mgmt') },
  { id: 'resources', label: 'Resources', kind: 'fields', fields: FIELDS.vm },
  { id: 'dns', label: 'DNS', kind: 'fields', fields: pick(FIELDS.network, 'dns.') },
  { id: 'firewall', label: 'Firewall/port-forwards', kind: 'fields', fields: FIELDS.firewall },
  {
    id: 'failure',
    label: 'Failure policy',
    kind: 'fields',
    fields: [
      { path: 'failure.policy', label: 'Failure policy', kind: 'select', options: ['fail_closed', 'fail_open'] },
      { path: 'failure.disclosures_acknowledged', label: 'Acknowledged disclosures (fail-open)', kind: 'list', help: 'absent_protections, explicit_proxy_unavailable' },
    ],
    note: Object.values(DISCLOSURE_TEXT).join(' '),
  },
  { id: 'ids', label: 'IDS inventory approval', kind: 'ids', fields: pick(FIELDS.inspection, 'ids.') },
  { id: 'exclusions', label: 'Exclusions approval', kind: 'exclusions', fields: pick(FIELDS.inspection, 'exclusions') },
  { id: 'ca', label: 'CA creation', kind: 'fields', fields: FIELDS.ca },
  { id: 'cache-av', label: 'Cache/AV', kind: 'fields', fields: [...FIELDS.proxyCache, ...FIELDS.antivirus] },
  { id: 'telemetry', label: 'Telemetry', kind: 'fields', fields: pick(FIELDS.storage, 'telemetry.') },
  { id: 'startup', label: 'Startup', kind: 'fields', fields: FIELDS.startup },
  { id: 'review', label: 'Review plan & activate', kind: 'review' },
] satisfies WizardStep[]);

function runtimeRootStep(ctx: ViewContext, current: string | null): HTMLElement {
  const input = h('input', { id: 'runtime-root', type: 'text', placeholder: '/srv/vopnsense', value: current ?? '' });
  return panel(
    'Runtime root',
    h('p', null, 'Directory that holds all persistent state, outside the project and system directories.'),
    h('div', { class: 'field' }, h('label', { for: 'runtime-root' }, 'Path'), input),
    actionButton({ label: 'Create runtime root', kind: 'primary', notify: ctx.notify, run: () => ctx.api.setRuntimeRoot({ path: input.value.trim() }) }),
  );
}

function prerequisitesStep(ctx: ViewContext): HTMLElement {
  const pre = resource(ctx.scope, ctx.store, () => ctx.api.prerequisites(), { topics: ['operations'] });
  return panel(
    'Prerequisites',
    loaded(ctx, pre, (p) => [
      grid(['Package', 'Installed', 'Candidate', 'Satisfied'], p.items.map((i) => [i.package, val(i.installed, 'not installed'), val(i.candidate), i.satisfied ? 'yes' : 'no']), 'Prerequisites'),
      p.conditions.length ? h('ul', { class: 'warnings' }, p.conditions.map((c) => h('li', null, c))) : null,
    ]),
    actionButton({ label: 'Install missing prerequisites', notify: ctx.notify, run: () => ctx.api.installPrerequisites() }),
  );
}

function idsStep(ctx: ViewContext): HTMLElement {
  const inv = resource(ctx.scope, ctx.store, () => ctx.api.idsInventory(), { topics: ['filtering'] });
  return panel(
    'IDS rule inventory',
    loaded(ctx, inv, (i) => [
      kv([
        ['Mode', i.mode.toUpperCase()],
        ['Inventory version', i.version],
        ['Rules', String(i.rules.length)],
        ['Pending review', String(i.pending_review)],
      ]),
      actionButton({
        label: 'Approve inventory as listed',
        kind: 'primary',
        notify: ctx.notify,
        run: () => {
          const decisions: IdsRuleDecision[] = i.rules.filter((r) => r.pending_review).map((r) => ({ sid: r.sid, action: r.action }));
          return ctx.api.reviewRules({ version: i.version, decisions });
        },
      }),
      h('p', null, h('a', { href: '#/filtering/rules' }, 'Review individual rules → Filtering › Rules')),
    ]),
  );
}

function exclusionsStep(ctx: ViewContext): HTMLElement {
  const ex = resource(ctx.scope, ctx.store, () => ctx.api.exclusions());
  return panel(
    'Exclusions',
    loaded(ctx, ex, (v) => [
      grid(['Category', 'Target', 'Reason'], v.policy.entries.map((e) => [e.category, e.target.kind === 'domain' ? e.target.name : e.target.net, e.reason]), 'Exclusions'),
      actionButton({ label: 'Approve exclusions', kind: 'primary', notify: ctx.notify, run: () => ctx.api.setExclusions(v) }),
    ]),
  );
}

function reviewStep(ctx: ViewContext): HTMLElement {
  const cs = ctx.config;
  return panel(
    'Review and activate',
    toolbar(
      actionButton({ label: 'Validate', notify: ctx.notify, run: () => cs.validate() }),
      actionButton({ label: 'Plan', notify: ctx.notify, run: () => cs.makePlan() }),
      actionButton({
        label: 'Activate',
        kind: 'primary',
        notify: ctx.notify,
        run: async () => {
          const d = await cs.ensureDraft();
          const plan = cs.plan.peek() ?? (await cs.makePlan());
          const ok = await confirmDialog({
            title: 'Activate vOPNsense',
            message: 'The host network is reconfigured and the OPNsense VM is provisioned. Forwarding is interrupted during activation.',
            phrase: ACTIVATE_PHRASE,
            danger: true,
            okLabel: 'Activate',
          });
          if (!ok) return null;
          return ctx.api.activate({ draft: d.id, plan_hash: plan.plan_hash, confirmation: ACTIVATE_PHRASE });
        },
      }),
    ),
    reactive(ctx.scope, () => {
      const issues = cs.issues.get();
      const plan = cs.plan.get();
      return [
        issues.length ? h('ul', { class: 'issues', role: 'alert' }, issues.map((i) => h('li', { class: `issue issue-${i.severity}` }, `${i.path}: ${i.message}`))) : null,
        plan ? planView(plan) : h('p', { class: 'muted' }, 'Create the plan to see the impact before activation.'),
      ];
    }),
  );
}

/** The setup wizard view. */
export function setupView(ctx: ViewContext): HTMLElement {
  const status = resource(ctx.scope, ctx.store, () => ctx.api.setupStatus(), { topics: ['operations', 'state'] });
  const index = signal(0);
  void ctx.config.load();
  ctx.scope.effect(() => {
    const st = status.state.get().value;
    if (st?.draft !== null && st?.draft !== undefined && ctx.config.draft.peek() === null) {
      void ctx.config.resume(st.draft).catch((e: unknown) => ctx.notify.error(e));
    }
  });
  const body = reactive(ctx.scope, (scope) => {
    const c: ViewContext = { ...ctx, scope };
    const st = status.state.get();
    if (st.value?.step === 'complete') {
      return panel('Setup complete', h('p', null, 'The appliance is configured. Use the sections of this tab to change settings.'), h('a', { href: '#/configuration/network' }, 'Network settings'));
    }
    const i = index.get();
    const step = WIZARD_STEPS[i] as WizardStep;
    let content: Node;
    switch (step.kind) {
      case 'runtime-root':
        content = runtimeRootStep(c, st.value?.runtime_root ?? null);
        break;
      case 'prerequisites':
        content = prerequisitesStep(c);
        break;
      case 'ids':
        content = h('div', null, configEditor(c, step.fields ?? [], true), idsStep(c));
        break;
      case 'exclusions':
        content = h('div', null, configEditor(c, step.fields ?? [], true), exclusionsStep(c));
        break;
      case 'review':
        content = reviewStep(c);
        break;
      case 'fields':
        content = h('div', null, step.note ? h('p', { class: 'note' }, step.note) : null, configEditor(c, step.fields ?? [], true));
        break;
    }
    return h(
      'div',
      { class: 'wizard' },
      h(
        'ol',
        { class: 'wizard-steps', 'aria-label': 'Setup steps' },
        WIZARD_STEPS.map((s, n) =>
          h('li', { 'aria-current': n === i ? 'step' : undefined, class: n < i ? 'done' : undefined }, h('button', { type: 'button', class: 'link', onclick: () => index.set(n) }, s.label)),
        ),
      ),
      h(
        'div',
        { class: 'wizard-body' },
        h('h2', null, `Step ${i + 1} of ${WIZARD_STEPS.length}: ${step.label}`),
        st.value ? kv([['Setup step', st.value.step], ['Prerequisites satisfied', st.value.prerequisites_ok ? 'yes' : 'no']]) : val(null, st.error ?? 'loading'),
        content,
        toolbar(
          h('button', { type: 'button', disabled: i === 0, onclick: () => index.set(Math.max(0, i - 1)) }, 'Back'),
          h('button', { type: 'button', class: 'primary', disabled: i === WIZARD_STEPS.length - 1, onclick: () => index.set(Math.min(WIZARD_STEPS.length - 1, i + 1)) }, 'Next'),
        ),
      ),
    );
  });
  return h('div', { class: 'setup' }, h('h1', null, 'Setup'), body);
}
