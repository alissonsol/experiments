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
import { mergePatchFor, mergePatches } from '../../components/form';
import { tracked, unavailable, type Tracked } from '../../store/freshness';
import { sameData } from '../../store/resource';
import { batch, signal } from '../../store/signal';
import type { AppStore } from '../../store/store';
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
interface EditOrigin {
  visible: DesiredConfig | undefined;
  revision: number | null | undefined;
  generation: number;
}
const editable = (d: DraftView): boolean => ['draft', 'validated', 'planned'].includes(d.status);
const stale = (e: unknown): boolean =>
  e instanceof ApiError && !e.body?.conflict && (e.code === 'conflict' || e.code === 'invalid_state');
const object = (v: unknown): v is Patch => v !== null && typeof v === 'object' && !Array.isArray(v);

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
  readonly submitted = signal<{ id: string; draft: DraftView } | null>(null);
  readonly retry = signal<DraftView | null>(null);
  private pendingEdit: { edit: Edit; before?: DesiredConfig } | null = null;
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
    if (cfg.status === 'fulfilled') this.applied.set(tracked(cfg.value, now, now, 60_000));
    else this.applied.set({ ...this.applied.peek(), error: String((cfg.reason as Error).message ?? cfg.reason) });
    if (revs.status === 'fulfilled') this.revisions.set(tracked(revs.value, now, now, 60_000));
  }

  /** Follow only replacements of this draft. Another editor can have an
   * independent proposal on the same base that must never be adopted. */
  private async latest(id: number): Promise<DraftView> {
    let d = await this.api.draft(id);
    while ((d.status === 'discarded' || d.status === 'failed') && d.replaced_by !== undefined) {
      const next = await this.api.draft(d.replaced_by);
      if (next.id !== d.replaced_by || next.id <= d.id) throw new Error('Could not follow the saved draft. Reload the configuration.');
      d = next;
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
  async refreshSubmission(): Promise<Operation | undefined> {
    const sent = this.submitted.peek();
    if (!sent) return;
    const op = await this.api.operation(sent.id);
    if (op.state === 'running' || op.state === 'queued') return op;
    await this.load();
    const retry = op.state !== 'succeeded' && this.applied.peek().value?.revision !== sent.draft.id;
    const replacement = retry ? await this.latest(sent.draft.id).catch(() => null) : null;
    if (sent !== this.submitted.peek()) return;
    batch(() => {
      // Activation can have already saved an unapproved replacement. Only
      // use a linked successor, never a separate proposal on the same base.
      if (replacement && replacement.id !== sent.draft.id && editable(replacement)) this.setDraft(replacement);
      if (retry) this.retry.set(sent.draft);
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
      return this.setDraft(await this.api.importConfig(body));
    });
  }

  private setDraft<T extends DraftView | null>(d: T): T {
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
      if (next.id === old.id) throw e;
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
    this.saving.update((n) => n + 1);
    this.plan.set(null);
    return this.queue(async () => {
      try {
        const pending = this.pendingEdit;
        if (pending) {
          pending.edit = combineEdits(pending.edit, { patch, secrets });
          if (this.saveFailed.peek()) throw new Error('Retry or cancel the unsaved edits before continuing.');
          return this.hold(pending.edit, pending.before);
        }
        const d = await this.current();
        if (visible && (generation !== this.externalChanges || (revision !== undefined && revision !== d.base))) {
          const fields = overlaps(visible, d.config, patch);
          if (fields.length || secrets) return this.hold({ patch, secrets }, visible);
        }
        const delta = queued ? combineLocalEdits(visible, patch, d.config) as Patch : patch;
        return await this.write(d, { patch: delta, secrets });
      } catch (e) {
        if (!this.pendingEdit) {
          this.pendingEdit = { edit: { patch, secrets }, before: visible };
          this.saveFailed.set(true);
        }
        throw e;
      } finally {
        this.saving.update((n) => n - 1);
      }
    });
  }

  /** Retain the input, including write-only values, only in this window. */
  private hold(edit: Edit, before?: DesiredConfig): never {
    const next = this.draft.peek()?.config;
    const patch = completeGroups(before, next, edit.patch);
    const fields = before ? overlaps(before, next, patch) : [];
    this.pendingEdit = { edit: { ...edit, patch }, before };
    this.editConflict.set(fields);
    throw new Error('Another editor changed the same setting. Review both versions before continuing.');
  }

  private async write(d: DraftView, edit: Edit): Promise<DraftView> {
    const send = (id: number) => this.api.patchDraft(id, { expected: id, ...edit });
    try {
      return this.setDraft(await send(d.id));
    } catch (e) {
      const next = await this.recover(d, e);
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
    this.pendingEdit = null;
    this.editConflict.set(null);
    this.saveFailed.set(false);
    const edit = keepMine ? pending.edit : { patch: conflicts ? disjoint(pending.edit.patch, conflicts) : {} };
    if (edit.secrets || Object.keys(edit.patch).length) await this.patch(edit.patch, edit.secrets);
    else if (!conflicts) {
      // A failed request can leave the browser displaying the unsaved
      // value. Refresh the controls on an explicit cancellation.
      const saved = this.draft.peek();
      if (saved) this.draft.set({ ...saved });
      else await this.load();
    }
  }

  /** Only read/preview actions may be retried with a new revision. */
  private async preview<T>(run: (id: number) => Promise<T>): Promise<T> {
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
      this.issues.set(r.issues);
      return r.valid;
    });
  }

  private async computePlan(): Promise<Plan> {
    this.plan.set(null);
    const p = await this.preview((id) => this.api.planDraft(id));
    this.plan.set(p);
    return p;
  }

  makePlan(): Promise<Plan> {
    return this.queue(() => this.computePlan());
  }

  /** Keep review, confirmation and submission bound to the exact same
   * revision. Never replay an approval or a disruptive request. */
  private submit(run: (p: Plan) => Promise<OperationAccepted | null>): Promise<OperationAccepted | null> {
    return this.queue(async () => {
      await this.ready();
      const plan = this.plan.peek() ?? await this.computePlan();
      const draft = this.draft.peek();
      if (!draft || plan.draft !== draft.id) throw new Error('The settings changed. Review a new plan.');
      try {
        const accepted = await run(plan);
        if (accepted) batch(() => {
          this.submitted.set({ id: accepted.operation_id, draft });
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

  apply(confirm: PlanConfirm): Promise<OperationAccepted | null> {
    return this.submit(async (plan) => {
      const disruptive = isDisruptive(plan);
      const confirmation = await confirm(plan, disruptive);
      if (confirmation === false) return null;
      if (plan.requires_approval || disruptive) {
        await this.api.approveDraft(plan.draft, { plan_hash: plan.plan_hash, confirmation });
      }
      return this.api.applyDraft(plan.draft, { plan_hash: plan.plan_hash });
    });
  }

  activate(confirm: (p: Plan) => Promise<boolean>): Promise<OperationAccepted | null> {
    return this.submit(async (plan) => (await confirm(plan))
      ? this.api.activate({ draft: plan.draft, plan_hash: plan.plan_hash, confirmation: CONFIRM.activate })
      : null);
  }

  discard(): Promise<void> {
    return this.queue(async () => {
      const d = this.draft.peek();
      if (d) {
        try {
          await this.api.discardDraft(d.id);
        } catch (e) {
          if (!stale(e) || editable(await this.api.draft(d.id))) throw e;
        }
      }
      this.pendingEdit = null;
      this.saveFailed.set(false);
      this.editConflict.set(null);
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
      if (old) await this.api.discardDraft(old.id).catch(() => undefined);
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
