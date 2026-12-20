// Requirements: CFG-001, NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421bdd20-6a3a-4e24-a30e-d77217a1467c
// One session for all configuration pages and the setup wizard. PATCH creates
// a replacement revision. Only the head of the queue may use a revision ID.
import type { ApiClient } from '../../api/client';
import type {
  ConfigView, ConflictBody, DesiredConfig, DiffEntry, DraftView, ImportConfig, Operation,
  OperationAccepted, Plan, RevisionList, ValidationIssue,
} from '../../generated/index';
import { describeError, isAccepted } from '../../components/notify';
import { mergePatchFor, mergePatches } from '../../components/form';
import { tracked, unavailable, type Tracked } from '../../store/freshness';
import { sameData } from '../../store/resource';
import { batch, signal } from '../../store/signal';
import { validOperation, type AppStore } from '../../store/store';
import { ApiError } from '../../transport/Transport';
import { CONFIRMATION_PHRASES as CONFIRM } from '../../generated/constants';

export const APPLY_PHRASE = CONFIRM.apply;

export function isDisruptive(plan: Plan): boolean {
  return plan.steps.some((s) => s.impact === 'forwarding_interruption' || s.impact === 'host_network');
}

export type PlanConfirm = (plan: Plan, disruptive: boolean) => Promise<string | null | false>;
type Patch = Record<string, unknown>;
interface Edit {
  patch: Patch;
  secrets?: Record<string, string>;
}
/** An unsaved edit. `parts` are the single edits merged into `edit`. */
interface PendingEdit {
  edit: Edit;
  parts: Edit[];
  before?: DesiredConfig;
}
/** Settings a form keeps until every required field is filled in. */
interface Incomplete {
  readonly label: string;
  readonly value: unknown;
  /** Complete and on its way to the controller. */
  readonly saving: boolean;
}
interface EditOrigin {
  visible: DesiredConfig | undefined;
  revision: number | null | undefined;
  generation: number;
}
const editable = (d: DraftView): boolean => ['draft', 'validated', 'planned'].includes(d.status);
const stale = (e: unknown): boolean =>
  e instanceof ApiError && !e.body?.conflict && (e.code === 'conflict' || e.code === 'invalid_state');
/** The controller read the edit and refused its values: repeating it cannot help. */
const refusal = (e: unknown): boolean => e instanceof ApiError && (e.status === 400 || e.status === 422);
const object = (v: unknown): v is Patch => v !== null && typeof v === 'object' && !Array.isArray(v);

function failedRead<T>(previous: Tracked<T>, error: unknown): Tracked<T> {
  return {
    ...previous, status: previous.value === null ? 'unavailable' : 'stale',
    error: error == null ? 'The controller did not return a result.' : describeError(error),
  };
}

function validIssues(issues: ValidationIssue[]): boolean {
  return Array.isArray(issues) && issues.every(i => typeof i?.path === 'string' && typeof i.message === 'string');
}

function checkedDraft(d: DraftView, expected?: number): DraftView {
  if (!Number.isSafeInteger(d?.id) || (expected !== undefined && d.id !== expected) || !object(d.config)
    || !validIssues(d.issues) || !['draft', 'validated', 'planned', 'approved', 'applying', 'applied', 'superseded', 'failed', 'rolled_back', 'discarded'].includes(d.status)) {
    throw new Error('Could not verify the saved draft. Reload the configuration.');
  }
  return d;
}

/** A lost PATCH response may have left a saved successor. Compare only the
 * requested fields. Write-only values always require explicit review. */
function alreadySaved(config: unknown, patch: unknown): boolean {
  if (object(config) && object(patch)) return Object.entries(patch).every(([key, value]) => alreadySaved(config[key], value));
  return sameData(config, patch);
}

/** Only consider fields the pending merge patch would write. Arrays and
 * switches of a tagged mode are atomic. Secrets never enter the diff. */
function overlaps(base: unknown, next: unknown, patch: unknown, path = ''): DiffEntry[] {
  if (sameData(base, next) || sameData(patch, next)) return [];
  if (object(patch) && object(base) && object(next) && base['kind'] === next['kind'] && !('kind' in patch && patch['kind'] !== base['kind'])) {
    return Object.entries(patch).flatMap(([k, v]) => overlaps(base[k], next[k], v, path ? path + '.' + k : k));
  }
  return [{ path, base: JSON.stringify(base) ?? null, ours: JSON.stringify(patch) ?? null, theirs: JSON.stringify(next) ?? null }];
}

function combineEdits(a: Edit, b: Edit): Edit {
  return {
    patch: mergePatches(a.patch, b.patch),
    secrets: a.secrets || b.secrets ? { ...a.secrets, ...b.secrets } : undefined,
  };
}

/** A single changed subfield cannot recreate a removed group or a
 * replaced WAN mode. Include the values the operator was editing so
 * "Keep my edit" can restore the whole group after explicit review. */
function completeGroups(base: unknown, next: unknown, patch: Patch): Patch {
  if (!object(base)) return patch;
  if (!object(next) || base['kind'] !== next['kind']) {
    const intended = 'kind' in patch && patch['kind'] !== base['kind'] ? { ...patch } : mergePatches(base, patch);
    if (object(next)) for (const key of Object.keys(next)) if (!(key in intended)) intended[key] = null;
    return intended;
  }
  return Object.fromEntries(Object.entries(patch).map(([key, value]) =>
    [key, object(value) ? completeGroups(base[key], next[key], value) : value]));
}

/** Selecting the newer values only drops conflicting fields. */
function disjoint(patch: Patch, conflicts: DiffEntry[], path = ''): Patch {
  const result: Patch = {};
  for (const [key, value] of Object.entries(patch)) {
    const field = path ? path + '.' + key : key;
    if (conflicts.some(c => c.path === field)) continue;
    if (object(value)) {
      const nested = disjoint(value, conflicts, field);
      if (Object.keys(nested).length) result[key] = nested;
    } else result[key] = value;
  }
  return result;
}

/** Two rapid edits to the same table may have been composed from the
 * same rendered array. Carry forward earlier local changes to other cells.
 * Never do this for a concurrent change from a different editor. */
function combineLocalEdits(before: unknown, input: unknown, current: unknown, inRow = false): unknown {
  if (inRow && sameData(input, before)) return current;
  if (Array.isArray(before) && Array.isArray(input) && Array.isArray(current)
    && before.length === current.length && input.length === current.length) {
    return input.map((v, i) => combineLocalEdits(before[i], v, current[i], true));
  }
  if (object(before) && object(input) && object(current)) {
    return Object.fromEntries(Object.entries(input).map(([k, v]) => [k, combineLocalEdits(before[k], v, current[k], inRow)]));
  }
  return input;
}

export class ConfigSession {
  readonly applied = signal<Tracked<ConfigView>>(unavailable(), (a, b) => a.error === b.error && sameData(a.value, b.value));
  readonly revisions = signal<Tracked<RevisionList>>(unavailable());
  readonly draft = signal<DraftView | null>(null);
  readonly plan = signal<Plan | null>(null);
  readonly issues = signal<readonly ValidationIssue[]>([], sameData);
  readonly conflict = signal<ConflictBody | null>(null);
  readonly editConflict = signal<DiffEntry[] | null>(null);
  readonly saveFailed = signal(false);
  readonly saving = signal(0);
  /** Why the controller refused the last edit, until a later edit is saved. */
  readonly refused = signal<string | null>(null);
  /** Changes with the settings held by {@link setIncomplete}. */
  readonly incompleteRevision = signal(0);
  private readonly incomplete = new Map<string, Incomplete>();
  readonly submitted = signal<{ id: string; draft: DraftView; kind: 'setup.activate' | 'config.apply' } | null>(null);
  readonly retry = signal<DraftView | null>(null);
  private awaitingReplacement?: string;
  private pendingEdit: PendingEdit | null = null;
  private externalChanges = 0;
  private origin?: EditOrigin;
  private tail = Promise.resolve();
  private loading = 0;

  constructor(private readonly api: ApiClient, private readonly store: AppStore) {}

  /** Do not let a failed request poison subsequent edits. */
  private queue<T>(run: () => Promise<T>): Promise<T> {
    const task = this.tail.then(run);
    this.tail = task.then(() => undefined, () => undefined);
    return task;
  }

  proposed(): DesiredConfig | undefined {
    return this.draft.get()?.config ?? this.submitted.get()?.draft.config ?? this.retry.get()?.config ?? this.applied.get().value?.config;
  }

  async load(): Promise<void> {
    const generation = ++this.loading;
    const [cfg, revs] = await Promise.allSettled([this.api.config(), this.api.revisions()]);
    if (generation !== this.loading) return;
    const now = this.store.now();
    batch(() => {
      if (cfg.status === 'fulfilled' && object(cfg.value?.config)
        && (cfg.value.revision === null || Number.isSafeInteger(cfg.value.revision))) {
        this.applied.set(tracked(cfg.value, now, now, 60_000));
      } else {
        this.applied.set(failedRead(this.applied.peek(), cfg.status === 'rejected' ? cfg.reason : 'Invalid configuration response.'));
      }
      if (revs.status === 'fulfilled' && Array.isArray(revs.value?.revisions)
        && revs.value.revisions.every(r => Number.isSafeInteger(r?.id))) {
        this.revisions.set(tracked(revs.value, now, now, 60_000));
      } else {
        this.revisions.set(failedRead(this.revisions.peek(), revs.status === 'rejected' ? revs.reason : 'Invalid revision history response.'));
      }
    });
  }

  /** Follow only replacements of this draft. Another editor can have an
   * independent proposal on the same base that must never be adopted. */
  private async latest(id: number): Promise<DraftView> {
    let d = checkedDraft(await this.api.draft(id), id);
    while ((d.status === 'discarded' || d.status === 'failed' || d.status === 'rolled_back') && d.replaced_by !== undefined) {
      if (!Number.isSafeInteger(d.replaced_by) || d.replaced_by <= d.id) throw new Error('Could not follow the saved draft. Reload the configuration.');
      d = checkedDraft(await this.api.draft(d.replaced_by), d.replaced_by);
    }
    return d;
  }

  resume(id: number, runtimeRoot?: string | null): Promise<DraftView | null> {
    return this.queue(async () => {
      if (this.pendingEdit || this.draft.peek() || this.submitted.peek() || this.retry.peek()) return this.draft.peek();
      const d = await this.latest(id);
      if (!editable(d)) return null;
      this.setDraft(d);
      // Older proposals can predate runtime-root selection. The path is
      // read-only in the wizard and must be present before validation.
      if (runtimeRoot && d.config.storage.runtime_root === null) {
        return this.write(d, { patch: { storage: { runtime_root: runtimeRoot } } });
      }
      return d;
    });
  }

  /** Re-check the actual outcome before another change, including when
   * operation events were missed while the GUI was disconnected. */
  async refreshSubmission(observed?: Operation): Promise<Operation | undefined> {
    const sent = this.submitted.peek();
    if (!sent) return;
    const op = observed ?? await this.api.operation(sent.id);
    if (sent !== this.submitted.peek()) return;
    if (!validOperation(op) || op.id !== sent.id || op.kind !== sent.kind) {
      throw new Error('Could not verify the operation result. Check Operations & events.');
    }
    if (op.state === 'running' || op.state === 'queued') return op;
    const generation = this.loading + 1;
    await this.load();
    if (sent !== this.submitted.peek()) return;
    const applied = this.applied.peek();
    // Terminal operation events can arrive before the corresponding
    // configuration snapshot. Never use an old snapshot as a fresh base.
    if (generation !== this.loading || applied.error !== undefined || !applied.value
      || (op.state === 'succeeded' && (applied.value.revision ?? 0) < sent.draft.id)) {
      throw new Error('Waiting for the controller to confirm the applied configuration.');
    }
    const retry = op.state !== 'succeeded' && applied.value.revision !== sent.draft.id;
    let replacement: DraftView | null = null;
    if (retry) {
      try { replacement = await this.latest(sent.draft.id); }
      catch (e) {
        if (!(e instanceof ApiError && e.status === 404)) throw e;
      }
    }
    if (sent !== this.submitted.peek()) return;
    if (generation !== this.loading) throw new Error('The configuration changed. Checking the result again.');
    // The operation can finish just before the failure hook links the
    // replacement. Give it one more poll before offering a local copy.
    if (sent.kind === 'setup.activate' && replacement?.id === sent.draft.id &&
      ['approved', 'applying', 'failed', 'rolled_back'].includes(replacement.status) && this.awaitingReplacement !== sent.id) {
      this.awaitingReplacement = sent.id;
      throw new Error('Checking for a recovered setup draft…');
    }
    batch(() => {
      // Activation can have already saved an unapproved replacement. Only
      // use a linked successor, never a separate proposal on the same base.
      if (replacement && replacement.id !== sent.draft.id && editable(replacement)) this.setDraft(replacement);
      else if (retry) this.retry.set(sent.draft);
      this.submitted.set(null);
    });
  }

  private async ready(): Promise<void> {
    if (this.submitted.peek()) await this.refreshSubmission();
    if (this.submitted.peek()) throw new Error('Wait for the current changes to finish before editing.');
    if (this.saveFailed.peek()) throw new Error('Retry or cancel the unsaved edit before continuing.');
    if (this.pendingEdit) throw new Error('Choose which version of the conflicting settings to keep.');
  }

  private async current(): Promise<DraftView> {
    await this.ready();
    const cur = this.draft.peek();
    if (cur) return cur;
    const retry = this.retry.peek();
    const base = retry ? retry.base : this.applied.peek().value?.revision ?? null;
    try {
      return this.setDraft(await this.api.createDraft({ base, config: retry?.config ?? null }));
    } catch (e) {
      // There are no local changes yet. A conflict when creating an
      // empty draft compares defaults, not the field the user just typed.
      if (!retry && e instanceof ApiError && e.body?.conflict) {
        await this.load();
        return this.setDraft(await this.api.createDraft({ base: e.body.conflict.current_revision, config: null }));
      }
      this.capture(e);
      throw e;
    }
  }

  importConfig(body: ImportConfig): Promise<DraftView> {
    return this.queue(async () => {
      await this.ready();
      const d = this.setDraft(await this.api.importConfig(body));
      this.dropIncomplete('');
      return d;
    });
  }

  private setDraft<T extends DraftView | null>(d: T): T {
    if (d) checkedDraft(d);
    batch(() => {
      this.draft.set(d);
      this.retry.set(null);
      this.issues.set(d?.issues ?? []);
      this.plan.set(null);
      this.conflict.set(null);
    });
    return d;
  }

  /** On a stale response, discard the cached plan. A frozen proposal can
   * only be copied to a fresh draft, never edited or approved in place. */
  private async recover(old: DraftView, e: unknown): Promise<DraftView> {
    this.capture(e);
    if (!stale(e)) throw e;
    this.plan.set(null);
    const next = await this.latest(old.id);
    this.externalChanges++;
    if (editable(next)) {
      if (next.id === old.id) throw new Error('The controller could not confirm the latest draft. Try again.', { cause: e });
      return this.setDraft(next);
    }
    if (next.status === 'applying') throw new Error('The configuration is being applied. Wait for it to finish.');
    await this.load();
    const copy = ['approved', 'failed', 'rolled_back'].includes(next.status);
    this.setDraft(null);
    if (copy) this.retry.set(next);
    return this.current();
  }

  edit(path: string, value: unknown, secrets?: Record<string, string>): Promise<DraftView> {
    return this.patch(mergePatchFor(path, value), secrets);
  }

  private snapshot(): EditOrigin {
    const draft = this.draft.peek();
    return {
      visible: this.proposed(),
      revision: draft ? draft.base : this.applied.peek().value?.revision,
      generation: this.externalChanges,
    };
  }

  /** An edit starts at focus, even if a previous save discovers another
   * window's changes before the browser dispatches the change event. */
  fieldCommit(): (commit: () => void) => void {
    const origin = this.snapshot();
    return (commit) => {
      this.origin = origin;
      try { commit(); } finally { this.origin = undefined; }
    };
  }

  patch(patch: Patch, secrets?: Record<string, string>): Promise<DraftView> {
    const { visible, revision, generation } = this.origin ?? this.snapshot();
    const queued = this.saving.peek() > 0;
    const seen = this.refused.peek();
    this.saving.update((n) => n + 1);
    this.plan.set(null);
    return this.queue(async () => {
      try {
        const pending = this.pendingEdit;
        if (pending) {
          pending.edit = combineEdits(pending.edit, { patch, secrets });
          pending.parts.push({ patch, secrets });
          if (this.saveFailed.peek()) throw new Error('Retry or cancel the unsaved edits before continuing.');
          return this.hold(pending.edit, pending.before, pending.parts);
        }
        const d = await this.current();
        if (visible && (generation !== this.externalChanges || (revision !== undefined && revision !== d.base))) {
          const fields = overlaps(visible, d.config, patch);
          if (fields.length || secrets) return this.hold({ patch, secrets }, visible);
        }
        const delta = queued ? combineLocalEdits(visible, patch, d.config) as Patch : patch;
        const saved = await this.write(d, { patch: delta, secrets });
        // An edit queued before the refusal does not answer it.
        if (this.refused.peek() === seen) this.refused.set(null);
        return saved;
      } catch (e) {
        if (refusal(e)) {
          // Nothing was lost: the operator corrects the value and goes on.
          this.refused.set(describeError(e));
        } else if (!this.pendingEdit) {
          this.pendingEdit = { edit: { patch, secrets }, parts: [{ patch, secrets }], before: visible };
          this.saveFailed.set(true);
        }
        throw e;
      } finally {
        this.saving.update((n) => n - 1);
      }
    });
  }

  /** Retain the input, including write-only values, only in this window. */
  private hold(edit: Edit, before?: DesiredConfig, parts: readonly Edit[] = [edit]): never {
    const next = this.draft.peek()?.config;
    const whole = (e: Edit): Edit => ({ ...e, patch: completeGroups(before, next, e.patch) });
    const held = whole(edit);
    const fields = before ? overlaps(before, next, held.patch) : [];
    this.pendingEdit = { edit: held, parts: parts.map(whole), before };
    this.editConflict.set(fields);
    throw new Error('Another editor changed the same setting. Review both versions before continuing.');
  }

  private async write(d: DraftView, edit: Edit): Promise<DraftView> {
    const send = (id: number) => this.api.patchDraft(id, { expected: id, ...edit });
    try {
      return this.setDraft(await send(d.id));
    } catch (e) {
      const next = await this.recover(d, e);
      if (!edit.secrets && alreadySaved(next.config, edit.patch)) return next;
      const fields = overlaps(d.config, next.config, edit.patch);
      if (fields.length || edit.secrets) return this.hold(edit, d.config);
      try {
        return this.setDraft(await send(next.id));
      } catch (again) {
        if (stale(again)) {
          await this.recover(next, again);
          return this.hold(edit, d.config);
        }
        throw again;
      }
    }
  }

  async resolveEdit(keepMine: boolean): Promise<void> {
    const pending = this.pendingEdit;
    if (!pending) return;
    const conflicts = this.editConflict.peek();
    const old = this.draft.peek();
    if (keepMine && !conflicts && old) {
      // Ask the controller before repeating a save whose response was lost.
      // Keep the pending edit intact if that read also fails.
      const next = await this.latest(old.id);
      if (pending !== this.pendingEdit || old !== this.draft.peek()) return;
      if (next.id !== old.id && editable(next)) {
        this.externalChanges++;
        this.setDraft(next);
        if (pending.edit.secrets || overlaps(old.config, next.config, pending.edit.patch).length) {
          this.saveFailed.set(false);
          return this.hold(pending.edit, old.config, pending.parts);
        }
        if (alreadySaved(next.config, pending.edit.patch)) {
          this.pendingEdit = null;
          this.saveFailed.set(false);
          return;
        }
      }
    }
    this.pendingEdit = null;
    this.editConflict.set(null);
    this.saveFailed.set(false);
    const kept = (e: Edit): Edit => keepMine ? e : { patch: conflicts ? disjoint(e.patch, conflicts) : {} };
    const edit = kept(pending.edit);
    if (edit.secrets || Object.keys(edit.patch).length) await this.resend(edit, pending.parts.map(kept));
    else if (!conflicts) {
      // A failed request can leave the browser displaying the unsaved
      // value. Refresh the controls on an explicit cancellation.
      const saved = this.draft.peek();
      if (saved) this.draft.set({ ...saved });
      else await this.load();
    }
  }

  /** Edits made while a save failed are sent together. When the controller
   * refuses them, send them one by one so that one bad value does not
   * discard the others. */
  private async resend(whole: Edit, parts: readonly Edit[]): Promise<void> {
    try {
      await this.patch(whole.patch, whole.secrets);
      return;
    } catch (e) {
      if (parts.length < 2 || !refusal(e)) throw e;
    }
    const errors: unknown[] = [];
    for (const p of parts) {
      if (!p.secrets && !Object.keys(p.patch).length) continue;
      // After a lost connection patch() keeps this and the remaining edits.
      try { await this.patch(p.patch, p.secrets); } catch (e) { errors.push(e); }
    }
    if (!errors.length) return;
    const refused = errors.filter(refusal);
    if (refused.length) this.refused.set(refused.map(describeError).join(' '));
    throw errors.find((e) => !refusal(e)) ?? errors[0];
  }

  // A form may offer a mode whose required fields are still empty. The
  // controller refuses such a draft, so the settings stay here, across the
  // wizard's steps, until they are complete or the operator undoes them.

  /** The held value of a group or new table row, if there is one. */
  incompleteEdit(key: string): Incomplete | undefined {
    return this.incomplete.get(key);
  }

  /** Labels of the settings that still miss required fields. */
  incompleteLabels(): string[] {
    this.incompleteRevision.get();
    return [...this.incomplete.values()].filter((x) => !x.saving).map((x) => x.label);
  }

  /** Re-render after the browser finished moving the focus: the forms
   * replace their controls, including the one that is about to get it. */
  private incompleteChanged(): void {
    setTimeout(() => this.incompleteRevision.update((n) => n + 1), 0);
  }

  /** Holds `value`. The forms already show what was typed: they render
   * again only for a new or differently labelled value, or with `redraw`
   * (the change shows or hides fields). */
  setIncomplete(key: string, label: string, value: unknown, redraw = false): void {
    const old = this.incomplete.get(key);
    this.incomplete.set(key, { label, value, saving: false });
    if (redraw || !old || old.saving || old.label !== label) this.incompleteChanged();
  }

  /** Forgets every held setting whose key starts with `prefix`. */
  dropIncomplete(prefix: string): void {
    const keys = [...this.incomplete.keys()].filter((key) => key.startsWith(prefix));
    for (const key of keys) this.incomplete.delete(key);
    if (keys.length) this.incompleteChanged();
  }

  /** Entry `index` of the array `list` was removed: later entries move up. */
  removeIncompleteIndex(list: string, index: number): void {
    const all = [...this.incomplete];
    this.incomplete.clear();
    for (const [key, held] of all) {
      const at = key.startsWith(`${list}[`) ? Number.parseInt(key.slice(list.length + 1), 10) : -1;
      if (at === index) continue;
      this.incomplete.set(at > index ? key.replace(`${list}[${at}]`, `${list}[${at - 1}]`) : key, held);
    }
    this.incompleteChanged();
  }

  /** Saves a group or row. One that was held stays visible until the
   * controller accepted it, and can be corrected when it was refused. */
  async saveCompleted(key: string, value: unknown, patch: Patch): Promise<DraftView> {
    const held = this.incomplete.get(key);
    if (!held) return this.patch(patch);
    const sent: Incomplete = { label: held.label, value, saving: true };
    this.incomplete.set(key, sent);
    try {
      const d = await this.patch(patch);
      if (this.incomplete.get(key) === sent) this.incomplete.delete(key);
      this.incompleteChanged();
      return d;
    } catch (e) {
      if (this.incomplete.get(key) === sent) {
        // An unsaved or conflicting edit is kept by this session already.
        if (this.pendingEdit) this.incomplete.delete(key);
        else this.setIncomplete(key, held.label, value);
      }
      throw e;
    }
  }

  private requireComplete(): void {
    const labels = this.incompleteLabels();
    if (labels.length) throw new Error(`Some settings are not saved yet. Fill in their required fields or undo them: ${labels.join(', ')}.`);
  }

  /** Only read/preview actions may be retried with a new revision. */
  private async preview<T>(run: (id: number) => Promise<T>): Promise<T> {
    this.requireComplete();
    const d = await this.current();
    try {
      return await run(d.id);
    } catch (e) {
      const next = await this.recover(d, e);
      try {
        return await run(next.id);
      } catch (again) {
        if (stale(again)) {
          await this.recover(next, again);
          throw new Error('The settings changed again. Review the latest values and try again.');
        }
        this.capture(again);
        throw again;
      }
    }
  }

  validate(): Promise<boolean> {
    return this.queue(async () => {
      const r = await this.preview((id) => this.api.validateDraft(id));
      if (typeof r?.valid !== 'boolean' || !validIssues(r.issues)) throw new Error('Incomplete validation report. Validate again.');
      this.issues.set(r.issues);
      return r.valid;
    });
  }

  private async computePlan(): Promise<Plan> {
    this.plan.set(null);
    const p = await this.preview((id) => this.api.planDraft(id));
    const current = this.draft.peek();
    if (!current || p?.draft !== current.id || p.base !== current.base
      || typeof p.plan_hash !== 'string' || !p.plan_hash.trim() || typeof p.requires_approval !== 'boolean'
      || (p.host_access !== undefined && (!Array.isArray(p.host_access) || !p.host_access.every(a =>
        typeof a?.id === 'string' && typeof a.message === 'string' && typeof a.ack_required === 'boolean' && ['warning', 'note'].includes(a.level))))
      || !Array.isArray(p.diff) || !p.diff.every(d => typeof d?.path === 'string')
      || !Array.isArray(p.steps) || !p.steps.every(s => typeof s?.name === 'string' && typeof s.description === 'string'
        && ['none', 'reload', 'brief_interruption', 'forwarding_interruption', 'host_network'].includes(s.impact))) {
      throw new Error('Could not verify the plan for this draft. Review the settings and plan again.');
    }
    this.plan.set(p);
    return p;
  }

  makePlan(): Promise<Plan> {
    return this.queue(() => this.computePlan());
  }

  /** Keep review, confirmation and submission bound to the exact same
   * revision. Never replay an approval or a disruptive request. */
  private submit(kind: 'setup.activate' | 'config.apply', run: (p: Plan) => Promise<OperationAccepted | null>): Promise<OperationAccepted | null> {
    return this.queue(async () => {
      await this.ready();
      this.requireComplete();
      const plan = this.plan.peek() ?? await this.computePlan();
      const draft = this.draft.peek();
      if (!draft || plan.draft !== draft.id) throw new Error('The settings changed. Review a new plan.');
      try {
        const accepted = await run(plan);
        if (accepted) batch(() => {
          this.submitted.set({ id: accepted.operation_id, draft, kind });
          this.setDraft(null);
        });
        return accepted;
      } catch (e) {
        this.plan.set(null);
        this.capture(e);
        if (stale(e)) {
          await this.recover(draft, e);
          throw new Error('The settings changed during review. Check the new values and plan again.');
        }
        throw e;
      }
    });
  }

  private async acknowledge(request: Promise<OperationAccepted>): Promise<OperationAccepted> {
    try {
      const accepted = await request;
      if (isAccepted(accepted) && accepted.operation_id.trim()) return accepted;
    } catch (e) {
      if (e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 408) throw e;
      throw new Error('The controller did not confirm the request. Check Operations & events before trying again. ' + describeError(e), { cause: e });
    }
    throw new Error('The controller returned no operation ID. Check Operations & events before trying again.');
  }

  apply(confirm: PlanConfirm): Promise<OperationAccepted | null> {
    return this.submit('config.apply', async (plan) => {
      const disruptive = isDisruptive(plan);
      const confirmation = await confirm(plan, disruptive);
      if (confirmation === false) return null;
      if (plan.requires_approval || disruptive) {
        await this.api.approveDraft(plan.draft, { plan_hash: plan.plan_hash, confirmation });
      }
      return this.acknowledge(this.api.applyDraft(plan.draft, { plan_hash: plan.plan_hash }));
    });
  }

  activate(confirm: (p: Plan) => Promise<boolean>): Promise<OperationAccepted | null> {
    return this.submit('setup.activate', async (plan) => (await confirm(plan))
      ? this.acknowledge(this.api.activate({ draft: plan.draft, plan_hash: plan.plan_hash, confirmation: CONFIRM.activate }))
      : null);
  }

  discard(): Promise<void> {
    return this.queue(async () => {
      const d = this.draft.peek();
      if (d) {
        try {
          await this.api.discardDraft(d.id);
        } catch (e) {
          if (!stale(e)) throw e;
          if (editable(checkedDraft(await this.api.draft(d.id), d.id))) {
            throw new Error('The draft is still saved. Review the current settings before trying to discard it again.', { cause: e });
          }
        }
      }
      this.pendingEdit = null;
      this.saveFailed.set(false);
      this.editConflict.set(null);
      this.refused.set(null);
      this.dropIncomplete('');
      this.setDraft(null);
    });
  }

  /** An applied-base conflict always gets an explicit three-way review. */
  rebase(): Promise<DraftView> {
    return this.queue(async () => {
      const c = this.conflict.peek();
      if (!c) throw new Error('no conflict to rebase');
      const old = this.draft.peek();
      let patch: Patch = {};
      for (const e of c.diff) {
        if (e.ours === e.base) continue;
        patch = mergePatches(patch, mergePatchFor(e.path, e.ours === null ? null : (JSON.parse(e.ours) as unknown)));
      }
      const fresh = await this.api.createDraft({ base: c.current_revision, config: null });
      const result = Object.keys(patch).length ? await this.write(fresh, { patch }) : this.setDraft(fresh);
      if (old) {
        try { await this.api.discardDraft(old.id); }
        catch (e) {
          if (!stale(e)) {
            await this.load();
            throw new Error(`Rebased settings saved as r${result.id}. Could not confirm removal of old draft r${old.id}. ${describeError(e)}`, { cause: e });
          }
        }
      }
      await this.load();
      return result;
    });
  }

  private capture(e: unknown): void {
    if (e instanceof ApiError) {
      if (e.body?.conflict) this.conflict.set(e.body.conflict);
      if (e.body?.issues.length) this.issues.set(e.body.issues);
    }
  }
}
