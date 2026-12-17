// Requirements: CFG-001, CFG-002, PRE-001, PRE-002, APP-006, FAIL-001, SEC-002, PRX-005, CERT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426cc70e-4c2a-489d-aacc-3fe1a94f9558
// Setup wizard shown while the appliance is unconfigured (design 4.3, 21.2).
// In setup mode (the controller runs in the operator's session before the
// system service exists) it has three steps: runtime root → operating-system
// check → install the service (Activate, polkit). Nothing else is collected
// there: packages are installed and the configuration is entered after the
// handover, in the installed controller, whose wizard runs
// runtime root → prerequisites → interfaces & roles → WAN → LAN/VLANs →
// management → resources → DNS → firewall/port-forwards → failure policy
// (+disclosures) → IDS inventory approval → exclusions approval → CA
// creation → cache/AV → telemetry → startup → review plan → activate.
// Configuration steps edit one setup draft; activation runs its plan.
import { actionButton } from '../../components/action';
import { activationAdvisories, advisoryList } from '../../components/advisories';
import { confirmDialog } from '../../components/dialog';
import type { FieldDef } from '../../components/form';
import { val } from '../../components/value';
import { h } from '../../dom';
import type { HostAdvisory, IdsRuleDecision, OperationId, SetupStatus } from '../../generated/index';
import { resource, sameData, type Resource } from '../../store/resource';
import { signal } from '../../store/signal';
import { grid, kv, loaded, panel, reactive, toolbar, type ViewContext } from '../../view';
import { configEditor, editFields, editStatus, planView } from './page';
import { CONFIRMATION_PHRASES as CONFIRM } from '../../generated/constants';
import { lanForm, mgmtForm, wanForm } from './net-forms';
import { nicRoles } from './nic-roles';
import { DISCLOSURE_TEXT, FIELDS } from './sections';

/** Typed confirmation of activation. */
export const ACTIVATE_PHRASE = CONFIRM.activate;

/** Kind of wizard step. */
export type StepKind = 'runtime-root' | 'prerequisites' | 'os-check' | 'install-service' | 'interfaces' | 'form' | 'fields' | 'ids' | 'exclusions' | 'review';

/** One wizard step. */
export interface WizardStep {
  readonly id: string;
  readonly label: string;
  readonly kind: StepKind;
  readonly fields?: readonly FieldDef[];
  /** The section form of a `form` step. */
  readonly form?: (ctx: ViewContext) => HTMLElement;
  readonly note?: string;
}

const pick = (fields: readonly FieldDef[], prefix: string): FieldDef[] => fields.filter((x) => x.path.startsWith(prefix));

/** Wizard steps of the installed controller in their fixed order. */
export const WIZARD_STEPS: readonly WizardStep[] = Object.freeze([
  { id: 'runtime-root', label: 'Runtime root', kind: 'runtime-root' },
  { id: 'prerequisites', label: 'Prerequisites', kind: 'prerequisites' },
  { id: 'interfaces', label: 'Interfaces & roles', kind: 'interfaces' },
  { id: 'wan', label: 'WAN', kind: 'form', form: wanForm },
  { id: 'lan', label: 'LAN/VLANs', kind: 'form', form: lanForm },
  { id: 'management', label: 'Management', kind: 'form', form: mgmtForm },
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

/** Wizard steps of a setup-mode controller (design 4.3). */
export const SETUP_MODE_STEPS: readonly WizardStep[] = Object.freeze([
  { id: 'runtime-root', label: 'Runtime root', kind: 'runtime-root' },
  { id: 'os-check', label: 'Operating-system check', kind: 'os-check' },
  { id: 'install-service', label: 'Install the service & hand over', kind: 'install-service' },
] satisfies WizardStep[]);

/** The steps the wizard shows for `status` (setup mode or installed controller). */
export function wizardSteps(status: SetupStatus | null): readonly WizardStep[] {
  return status?.setup_mode === true ? SETUP_MODE_STEPS : WIZARD_STEPS;
}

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
      advisoryList(p.advisories, p.notes),
    ]),
    actionButton({ label: 'Install missing prerequisites', notify: ctx.notify, run: () => ctx.api.installPrerequisites() }),
  );
}

function osCheckStep(ctx: ViewContext, status: Resource<SetupStatus>): HTMLElement {
  const pre = resource(ctx.scope, ctx.store, () => ctx.api.prerequisites(), { topics: ['operations'] });
  const st = status.data.get();
  return panel(
    'Operating-system check',
    h('p', null, 'vOPNsense runs only on Ubuntu 26.04 (x86_64). Nothing is installed in setup mode.'),
    kv([['Host operating system', st === null ? 'unknown' : st.os_supported ? 'supported' : 'not supported']]),
    loaded(ctx, pre, (p) => [
      p.conditions.length ? h('ul', { class: 'warnings' }, p.conditions.map((c) => h('li', null, c))) : null,
      advisoryList(p.advisories, p.notes),
      h(
        'p',
        { class: 'note' },
        'Missing packages are installed after the handover by the installed controller (Prerequisites step there), after your approval: ',
        p.items.filter((i) => !i.satisfied).map((i) => i.package).join(', ') || 'none',
      ),
    ]),
    actionButton({
      label: 'Check again',
      notify: ctx.notify,
      run: async () => {
        await pre.reload();
        await status.reload();
      },
    }),
  );
}

function operationOutcome(ctx: ViewContext, id: OperationId): HTMLElement {
  const op = resource(ctx.scope, ctx.store, () => ctx.api.operation(id), { topics: ['operations'], refreshMs: 2_000 });
  return loaded(ctx, op, (o) => [
    kv([
      ['Operation', o.id],
      ['State', o.state],
    ]),
    o.message !== null ? h('p', { class: o.state === 'succeeded' ? 'note' : 'warnings', role: 'status' }, o.message) : null,
  ]);
}

function installServiceStep(ctx: ViewContext, status: Resource<SetupStatus>): HTMLElement {
  const st = status.data.get();
  return panel(
    'Install the service and hand over',
    h(
      'p',
      null,
      'Activate installs the system service through polkit (administrator authentication; it also creates a root-owned runtime root). ' +
        'This setup-mode controller then stops and the service takes over. Reopen the GUI (./run.sh) afterwards: ' +
        'the installed controller installs the missing prerequisites and collects the network, failure-policy, IDS, exclusion, CA, cache/AV and telemetry settings before activation.',
    ),
    h('p', { class: 'note' }, 'Without a polkit agent (SSH login) run scripts/host/install-service.sh --runtime-root <path> --start in a terminal instead.'),
    actionButton({
      label: 'Activate',
      kind: 'primary',
      notify: ctx.notify,
      run: async () => {
        const ok = await confirmDialog({
          title: 'Install the vOPNsense service',
          message: 'The system service is installed with administrator rights and this setup-mode controller hands over to it.',
          phrase: ACTIVATE_PHRASE,
          danger: true,
          okLabel: 'Activate',
        });
        if (!ok) return null;
        // Setup mode ignores the draft and plan (design 4.3).
        return ctx.api.activate({ draft: st?.draft ?? 0, plan_hash: '', confirmation: ACTIVATE_PHRASE });
      },
      onDone: () => void status.reload(),
    }),
    st?.activation ? operationOutcome(ctx, st.activation) : null,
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

/** Text under the host warnings of the review step and the Activate dialog. */
export const ACKNOWLEDGE_NOTE =
  'Activation asks for an approval (type APPROVE in Approvals) before it changes the host when a warning above needs an acknowledgement; denying it stops the activation with nothing changed.';

/** The host warnings to read before Activate, or `null` when there are none. */
function activationWarnings(list: readonly HostAdvisory[]): HTMLElement | null {
  if (list.length === 0) return null;
  return h(
    'div',
    { class: 'activation-advisories' },
    h('p', null, 'Host warnings for this configuration:'),
    advisoryList(list),
    list.some((a) => a.ack_required) ? h('p', { class: 'note' }, ACKNOWLEDGE_NOTE) : null,
  );
}

function reviewStep(ctx: ViewContext): HTMLElement {
  const cs = ctx.config;
  // Until vOPNsense is activated (also after deactivate-and-restore, which
  // keeps the applied revision), the controller evaluates these with the
  // roles of the newest open draft, the one this step activates.
  const pre = resource(ctx.scope, ctx.store, () => ctx.api.prerequisites(), { topics: ['operations'] });
  return panel(
    'Review and activate',
    toolbar(
      actionButton({ label: 'Validate', notify: ctx.notify, run: () => cs.validate() }),
      actionButton({ label: 'Plan', notify: ctx.notify, run: () => cs.makePlan() }),
      actionButton({
        label: 'Activate',
        kind: 'primary',
        notify: ctx.notify,
        run: () => cs.activate(async (plan) => {
          // Fresh host facts for the draft's roles; activation does not
          // depend on them (it checks again itself).
          const current = await ctx.api.prerequisites().catch(() => null);
          const before = activationWarnings(activationAdvisories(current?.advisories));
          const what = 'Activation saves the Ubuntu network settings before changing the host and provisioning the VM. Forwarding is interrupted during activation. Use Restore Ubuntu networking in the header to recover offline.';
          return confirmDialog({
            title: 'Activate vOPNsense',
            message: h('div', null, h('p', null, what), before, planView(plan)),
            phrase: ACTIVATE_PHRASE,
            danger: true,
            okLabel: 'Activate',
          });
        }),
      }),
    ),
    loaded(ctx, pre, (p) => activationWarnings(activationAdvisories(p.advisories))),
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
  // Every saved field can advance the server draft number. Keep that
  // bookkeeping out of the wizard layout so the next input stays focused.
  const layout = signal<SetupStatus | null>(null, sameData);
  let checkedDraft = false;
  ctx.scope.effect(() => {
    const st = status.data.get();
    layout.set(st && { ...st, draft: null });
    if (!st || checkedDraft) return;
    checkedDraft = true;
    // Setup-mode drafts are not carried over the handover: nothing to resume.
    if (st.setup_mode || st.step === 'complete') return;
    if (st.draft !== null && ctx.config.draft.peek() === null) {
      void ctx.config.resume(st.draft, st.runtime_root).catch((e: unknown) => ctx.notify.error(e));
    }
  });
  const body = reactive(ctx.scope, (scope) => {
    const c: ViewContext = { ...ctx, scope };
    const value = layout.get();
    const st = value ? { value, error: undefined } : status.state.get();
    if (st.value?.step === 'complete') {
      return panel('Setup complete', h('p', null, 'The appliance is configured. Use the sections of this tab to change settings.'), h('a', { href: '#/configuration/network' }, 'Network settings'));
    }
    const steps = wizardSteps(st.value);
    const i = Math.min(index.get(), steps.length - 1);
    const step = steps[i] as WizardStep;
    let content: Node;
    switch (step.kind) {
      case 'runtime-root':
        content = runtimeRootStep(c, st.value?.runtime_root ?? null);
        break;
      case 'prerequisites':
        content = prerequisitesStep(c);
        break;
      case 'os-check':
        content = osCheckStep(c, status);
        break;
      case 'install-service':
        content = installServiceStep(c, status);
        break;
      case 'interfaces':
        content = nicRoles(c);
        break;
      case 'form':
        content = h(
          'div',
          null,
          (step.form as (ctx: ViewContext) => HTMLElement)(c),
          toolbar(
            actionButton({
              label: 'Validate',
              notify: c.notify,
              run: () => c.config.validate(),
              onDone: (valid) => (valid ? c.notify.success('Validation passed.') : c.notify.info('Validation found issues; they are shown next to the fields.')),
            }),
          ),
        );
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
        steps.map((s, n) =>
          h('li', { 'aria-current': n === i ? 'step' : undefined, class: n < i ? 'done' : undefined }, h('button', { type: 'button', class: 'link', onclick: () => index.set(n) }, s.label)),
        ),
      ),
      h(
        'div',
        { class: 'wizard-body' },
        h('h2', null, `Step ${i + 1} of ${steps.length}: ${step.label}`),
        st.value
          ? st.value.setup_mode
            ? kv([['Mode', 'setup mode (before the service is installed)'], ['Setup step', st.value.step]])
            : kv([['Setup step', st.value.step], ['Prerequisites satisfied', st.value.prerequisites_ok ? 'yes' : 'no']])
          : val(null, st.error ?? 'loading'),
        ['interfaces', 'form', 'fields', 'ids', 'exclusions', 'review'].includes(step.kind) ? editFields(c, content) : content,
        toolbar(
          h('button', { type: 'button', disabled: i === 0, onclick: () => index.set(Math.max(0, i - 1)) }, 'Back'),
          h('button', { type: 'button', class: 'primary', disabled: i === steps.length - 1, onclick: () => index.set(Math.min(steps.length - 1, i + 1)) }, 'Next'),
        ),
      ),
    );
  });
  return h('div', { class: 'setup' }, h('h1', null, 'Setup'), editStatus(ctx), body);
}
