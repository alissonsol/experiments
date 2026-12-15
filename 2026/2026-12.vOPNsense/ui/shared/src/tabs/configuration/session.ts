// Requirements: CFG-001, NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421bdd20-6a3a-4e24-a30e-d77217a1467c
// Configuration transaction state shared by every configuration page and
// the setup wizard (design 7.3): one draft keyed by its base revision,
// validation issues, the plan with its impact, approval with typed
// confirmation for disruptive plans, apply as an operation, and the 409
// three-way conflict, which is shown and never resolved silently.
import type { ApiClient } from '../../api/client';
import type {
  ConfigView,
  ConflictBody,
  DraftView,
  OperationAccepted,
  Plan,
  RevisionList,
  ValidationIssue,
} from '../../generated/index';
import { mergePatchFor, mergePatches } from '../../components/form';
import { tracked, unavailable, type Tracked } from '../../store/freshness';
import { signal } from '../../store/signal';
import type { AppStore } from '../../store/store';
import { ApiError } from '../../transport/Transport';
import { CONFIRMATION_PHRASES as CONFIRM } from '../../generated/constants';

/** Typed confirmation phrase for disruptive plans. */
export const APPLY_PHRASE = CONFIRM.apply;

/** True when a plan interrupts forwarding or changes host networking. */
export function isDisruptive(plan: Plan): boolean {
  return plan.steps.some((s) => s.impact === 'forwarding_interruption' || s.impact === 'host_network');
}

/** Asks the operator to confirm a plan; resolves the typed confirmation, `null` if none was needed, or `false` when cancelled. */
export type PlanConfirm = (plan: Plan, disruptive: boolean) => Promise<string | null | false>;

/** Shared configuration session. */
export class ConfigSession {
  readonly applied = signal<Tracked<ConfigView>>(unavailable());
  readonly revisions = signal<Tracked<RevisionList>>(unavailable());
  readonly draft = signal<DraftView | null>(null);
  readonly plan = signal<Plan | null>(null);
  readonly issues = signal<readonly ValidationIssue[]>([]);
  readonly conflict = signal<ConflictBody | null>(null);

  constructor(
    private readonly api: ApiClient,
    private readonly store: AppStore,
  ) {}

  /** Loads the applied configuration and the revision history. */
  async load(): Promise<void> {
    const [cfg, revs] = await Promise.allSettled([this.api.config(), this.api.revisions()]);
    const now = this.store.now();
    if (cfg.status === 'fulfilled') this.applied.set(tracked(cfg.value, now, now, 60_000));
    else this.applied.set({ ...this.applied.peek(), error: String((cfg.reason as Error).message ?? cfg.reason) });
    if (revs.status === 'fulfilled') this.revisions.set(tracked(revs.value, now, now, 60_000));
  }

  /** Resumes an existing draft (e.g. the setup draft) by an empty patch. */
  async resume(id: number): Promise<DraftView> {
    const d = await this.api.patchDraft(id, { expected: id, patch: {} });
    this.setDraft(d);
    return d;
  }

  /** The current draft, created from the applied revision when needed. */
  async ensureDraft(): Promise<DraftView> {
    const cur = this.draft.peek();
    if (cur) return cur;
    const d = await this.api.createDraft({ base: this.applied.peek().value?.revision ?? null, config: null });
    this.setDraft(d);
    return d;
  }

  /** Adopts a draft returned by the API (e.g. an import). */
  adopt(d: DraftView): void {
    this.setDraft(d);
    this.conflict.set(null);
  }

  private setDraft(d: DraftView | null): void {
    this.draft.set(d);
    this.issues.set(d?.issues ?? []);
    this.plan.set(null);
  }

  /** Sets one field of the draft (merge patch); secrets are write-only. */
  async edit(path: string, value: unknown, secrets?: Record<string, string>): Promise<DraftView> {
    return this.patch(mergePatchFor(path, value), secrets);
  }

  /** Applies a merge patch to the draft. */
  async patch(patch: Record<string, unknown>, secrets?: Record<string, string>): Promise<DraftView> {
    const d = await this.ensureDraft();
    const next = await this.api.patchDraft(d.id, secrets ? { expected: d.id, patch, secrets } : { expected: d.id, patch });
    this.setDraft(next);
    return next;
  }

  /** Validates the draft; issues are mapped to fields by the pages. */
  async validate(): Promise<boolean> {
    const d = await this.ensureDraft();
    const r = await this.api.validateDraft(d.id);
    this.issues.set(r.issues);
    return r.valid;
  }

  /** Computes the plan (impact before apply, CFG-001). */
  async makePlan(): Promise<Plan> {
    const d = await this.ensureDraft();
    try {
      const p = await this.api.planDraft(d.id);
      this.plan.set(p);
      return p;
    } catch (e) {
      this.capture(e);
      throw e;
    }
  }

  /**
   * Approves (with typed confirmation when disruptive) and applies the
   * planned draft. Resolves `null` when the operator cancelled.
   */
  async apply(confirm: PlanConfirm): Promise<OperationAccepted | null> {
    const d = await this.ensureDraft();
    const plan = this.plan.peek() ?? (await this.makePlan());
    const disruptive = isDisruptive(plan);
    const confirmation = await confirm(plan, disruptive);
    if (confirmation === false) return null;
    try {
      if (plan.requires_approval || disruptive) {
        await this.api.approveDraft(d.id, { plan_hash: plan.plan_hash, confirmation });
      }
      const accepted = await this.api.applyDraft(d.id, { plan_hash: plan.plan_hash });
      this.draft.set(null);
      this.plan.set(null);
      this.issues.set([]);
      return accepted;
    } catch (e) {
      this.capture(e);
      throw e;
    }
  }

  /** Discards the draft. */
  async discard(): Promise<void> {
    const d = this.draft.peek();
    if (d) await this.api.discardDraft(d.id);
    this.setDraft(null);
    this.conflict.set(null);
  }

  /**
   * After a conflict: starts a new draft on the currently applied revision
   * and re-applies the operator's own changed values for the listed paths.
   * The operator chooses this explicitly after reviewing the three-way diff.
   */
  async rebase(): Promise<DraftView> {
    const c = this.conflict.peek();
    if (!c) throw new Error('no conflict to rebase');
    const old = this.draft.peek();
    let patch: Record<string, unknown> = {};
    for (const e of c.diff) {
      if (e.ours === e.base) continue;
      patch = mergePatches(patch, mergePatchFor(e.path, e.ours === null ? null : (JSON.parse(e.ours) as unknown)));
    }
    if (old) await this.api.discardDraft(old.id).catch(() => undefined);
    const fresh = await this.api.createDraft({ base: c.current_revision, config: null });
    this.setDraft(fresh);
    this.conflict.set(null);
    await this.load();
    return Object.keys(patch).length ? this.patch(patch) : fresh;
  }

  private capture(e: unknown): void {
    if (e instanceof ApiError) {
      if (e.body?.conflict) this.conflict.set(e.body.conflict);
      if (e.body?.issues.length) this.issues.set(e.body.issues);
    }
  }
}
