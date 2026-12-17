// Requirements: GUI-001, GUI-002, NET-010, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ae3da4-aaed-4299-969e-6dd0d0c5740f
// Local Ubuntu network recovery is available independently of the editor,
// the applied revision, and guest connectivity.
import type { ApiClient } from '../api/client';
import { h } from '../dom';
import { fmtTs, humanize } from '../format';
import { CONFIRMATION_PHRASES } from '../generated/constants';
import type { HostCapture, Operation, OperationId } from '../generated/index';
import { resource } from '../store/resource';
import type { Scope } from '../store/scope';
import { signal, type ReadonlySignal } from '../store/signal';
import type { AppStore } from '../store/store';
import { ApiError } from '../transport/Transport';
import { grid, loaded, panel, reactive, type ViewContext } from '../view';
import { actionButton } from './action';
import { confirmDialog } from './dialog';
import { describeError } from './notify';

const TITLE = 'Restore Ubuntu networking';
const RESTORE_KIND = 'network.deactivate-restore';
const EMPTY = 'No Ubuntu network backup is listed. vOPNsense saves one before changing the host network. If it already changed, check that the original runtime storage is mounted.';
const CABLES = 'Reconnect the original cables and router if you moved them, then check Ubuntu’s network connection.';

export interface NetworkRestore {
  readonly busy: ReadonlySignal<boolean>;
  follow(id: OperationId, blocker?: boolean): void;
}

function recoveryMessage(op: Operation | null, blocked: boolean, error?: string): [string, string?] {
  if (error) return ['Operation status unavailable', 'Check the local controller with systemctl status vopnsensed before trying again.'];
  const pending = !op || op.state === 'running' || op.state === 'queued';
  if (blocked && op?.kind !== RESTORE_KIND) {
    return ['Restore has not started', pending
      ? 'Check Pending approvals if this operation needs a decision. Wait for it to finish, then request the restore again.'
      : 'The other operation ended. Select Restore Ubuntu networking again.'];
  }
  if (pending) return ['Restoring Ubuntu networking…'];
  if (op.state === 'succeeded') return ['Ubuntu network settings restored', CABLES];
  return ['Ubuntu network restore incomplete', 'Review the failed step below before retrying.'];
}

/** Keep following the operation across tab changes. The full operation carries
 * the helper’s step notes, which the final progress event omits. */
export function networkRestore(api: ApiClient, store: AppStore, scope: Scope): NetworkRestore & { el: HTMLElement } {
  const busy = signal(false);
  const task = signal<{ id: OperationId; blocker: boolean } | null>(null);
  let seen: OperationId | null = null;
  const follow = (id: OperationId, blocker = false): void => {
    seen = id;
    busy.set(true);
    task.set({ id, blocker });
  };
  // Reopening either GUI during a restore should resume progress.
  scope.effect(() => {
    for (const op of store.operations.get().values()) {
      if (op.kind === RESTORE_KIND && (op.state === 'running' || op.state === 'queued') && op.operation_id !== seen) {
        follow(op.operation_id);
      }
    }
  });
  const el = reactive(scope, (s) => {
    const current = task.get();
    if (!current) return null;
    const { id, blocker } = current;
    const poll = s.child();
    const query = resource(poll, store, () => api.operation(id), { topics: ['operations'], refreshMs: 2_000 });
    return reactive(s, () => {
      const { value: op, error } = query.state.get();
      const finished = op && op.state !== 'running' && op.state !== 'queued';
      if (finished || error) {
        poll.dispose();
        busy.set(false);
      }
      const [title, guidance] = recoveryMessage(op, blocker, error);
      return h('section', { class: 'restore-result', 'aria-label': 'Network recovery' },
        h('strong', null, title),
        guidance ? h('p', null, guidance) : null,
        error ? h('p', { role: 'alert' }, error) : null,
        h('p', null, op ? `${op.kind} · ${humanize(op.state)} · ${op.progress_pct}%` : `Operation ${id}`),
        op?.message && !op.steps.some((step) => step.message === op.message) ? h('p', null, op.message) : null,
        op?.steps.map((step) => step.message || step.state === 'running'
          ? h('p', null, h('strong', null, step.name), ' · ', step.message ?? humanize(step.state)) : null),
        h('a', { href: '#/monitoring/timeline' }, 'Operations & events'),
        error ? h('button', { type: 'button', onclick: () => follow(id, blocker) }, 'Check again') : null,
        finished || error ? h('button', { type: 'button', onclick: () => task.set(null) }, 'Dismiss') : null,
      );
    });
  }, { class: 'restore-progress' });
  return { busy, follow, el };
}

async function backups(api: ApiClient): Promise<HostCapture[]> {
  try {
    return (await api.hostCaptures()).captures;
  } catch (e) {
    if (e instanceof ApiError && e.status === 503 && await api.setupStatus().then((s) => s.setup_mode, () => false)) {
      throw new Error('Setup mode has no Ubuntu network backups. Reopen the GUI after the installed controller starts. It saves a backup before changing networking.');
    }
    throw new Error(`Cannot list Ubuntu network backups. ${describeError(e)}. Check the installed controller with systemctl status vopnsensed.`);
  }
}

/** The API preserves creation order even if the host clock moved backwards. */
function backupLabel(backup: HostCapture, original: boolean): string {
  return `${original ? 'Original backup' : backup.reason} · ${fmtTs(backup.captured_at)}`;
}

/** The header offers all backups with the original selected. A history row
 * opens the same confirmation for its specific backup. Always post the
 * explicit ID the operator saw, even if the list changes in the meantime. */
export function restoreButton(ctx: ViewContext, row?: { backup: HostCapture; original: boolean }): HTMLButtonElement {
  const button = actionButton({
    label: row ? row.original ? 'Restore original backup' : 'Restore this backup' : TITLE,
    kind: 'danger',
    notify: ctx.notify,
    run: async () => {
      const available = row ? [row.backup] : await backups(ctx.api);
      if (ctx.scope.disposed) return;
      const first = available[0];
      if (!first) throw new Error(EMPTY);
      const choice = h('select', { 'aria-label': 'Ubuntu network backup' }, available.map((b, i) =>
        h('option', { value: b.id }, backupLabel(b, row?.original ?? i === 0))));
      choice.value = first.id;
      const backupId = h('code', null, first.id);
      choice.addEventListener('change', () => {
        backupId.textContent = choice.value;
        const phrase = choice.form?.querySelector<HTMLInputElement>('input[name="confirmation"]');
        if (phrase) {
          phrase.value = '';
          phrase.dispatchEvent(new Event('input'));
        }
      });
      const confirmed = await confirmDialog({
        title: TITLE,
        message: h('div', { class: 'restore-confirm' },
          h('label', null, 'Ubuntu network backup', choice),
          h('small', { class: 'muted' }, 'Backup ID ', backupId),
          h('p', null, 'This replaces Ubuntu network settings with the selected backup. Changes made since that backup may be lost.'),
          h('p', null, 'vOPNsense stops the VM and disables automatic startup. Routing and protection through vOPNsense end. You keep the VM disks, configuration history, cache and telemetry.'),
          h('p', null, CABLES),
          h('p', { class: 'muted' }, 'No internet connection is needed. From a local terminal, ', h('code', null, 'scripts/ops/deactivate.sh'), ' restores the original backup through the same controller.'),
        ),
        phrase: CONFIRMATION_PHRASES.deactivate,
        okLabel: 'Deactivate and restore',
        danger: true,
      });
      if (!confirmed || ctx.scope.disposed) return;
      const result = await ctx.api.deactivateRestore({ capture_id: choice.value, confirmation: CONFIRMATION_PHRASES.deactivate });
      return result.operation_id;
    },
    onDone: (id) => { if (id) ctx.networkRestore?.follow(id); },
    onError: (e) => {
      if (ctx.networkRestore && e instanceof ApiError && e.code === 'operation_in_progress' && e.body?.operation_id) {
        ctx.networkRestore.follow(e.body.operation_id, true);
        return true;
      }
    },
  });
  if (!row) button.classList.add('restore-ubuntu');
  const recovery = ctx.networkRestore;
  if (recovery) ctx.scope.effect(() => {
    button.disabled = recovery.busy.get() || button.getAttribute('aria-busy') === 'true';
  });
  return button;
}

export function networkBackups(ctx: ViewContext): HTMLElement {
  const captures = resource(ctx.scope, ctx.store, () => backups(ctx.api), { topics: ['operations'] });
  return panel(
    TITLE,
    h('p', null, 'For the original Ubuntu network settings, choose the first backup. Later backups may already include vOPNsense changes.'),
    loaded(ctx, captures, (items) => items.length
      ? grid(['Backup', 'Saved', 'Reason', 'Files', ''], items.map((backup, i) => [
          i === 0 ? `Original · ${backup.id}` : backup.id, fmtTs(backup.captured_at), backup.reason, String(backup.files.length), restoreButton(ctx, { backup, original: i === 0 }),
        ]), 'Ubuntu network backups')
      : h('p', null, EMPTY)),
    actionButton({ label: 'Refresh backups', run: () => captures.reload() }),
  );
}
