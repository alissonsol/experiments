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
import { signal, type ReadonlySignal, type Signal } from '../store/signal';
import { validOperation, type AppStore } from '../store/store';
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
  readonly preparing: Signal<boolean>;
  readonly busy: ReadonlySignal<boolean>;
  readonly lastOperation: OperationId | null;
  refresh(): void;
  follow(id: OperationId, blocker?: boolean): void;
}

function recoveryMessage(op: Operation | null, blocked: boolean, stale: boolean): [string, string?] {
  if (stale) return ['Operation status unavailable', 'Still checking the local controller. The operation may still be running. Check systemctl status vopnsensed before trying again.'];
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
export function networkRestore(api: ApiClient, store: AppStore, scope: Scope, refresh: () => void): NetworkRestore & { el: HTMLElement } {
  const preparing = signal(false);
  const busy = signal(false);
  const task = signal<{ id: OperationId; blocker: boolean } | null>(null);
  let seen: OperationId | null = null;
  const follow = (id: OperationId, blocker = false): void => {
    // Progress can arrive on the event stream before the POST returns.
    if (scope.disposed || task.peek()?.id === id) return;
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
    const query = resource(poll, store, async () => {
      const op = await api.operation(id);
      if (!validOperation(op) || op.id !== id || (!blocker && op.kind !== RESTORE_KIND)) {
        throw new Error('The controller returned an unexpected operation status.');
      }
      return op;
    }, { topics: ['operations'], refreshMs: 2_000 });
    return reactive(s, () => {
      const { value: op, error } = query.state.get();
      const stale = error !== undefined || query.status.get() === 'stale';
      const finished = op && op.state !== 'running' && op.state !== 'queued';
      if (finished && !poll.disposed) {
        poll.dispose();
        store.finishOperation(op);
        if (store.connection.peek() !== 'open') refresh();
        busy.set(false);
      }
      const [title, guidance] = recoveryMessage(op, blocker, stale);
      return h('section', { class: 'restore-result', 'aria-label': 'Network recovery' },
        h('strong', null, title),
        guidance ? h('p', null, guidance) : null,
        error ? h('p', { role: 'alert' }, error) : null,
        h('p', null, op && stale ? 'Last reported · ' : null, op ? `${op.kind} · ${humanize(op.state)} · ${op.progress_pct}%` : `Operation ${id}`),
        op?.message && !op.steps.some((step) => step.message === op.message) ? h('p', null, op.message) : null,
        op?.steps.map((step) => step.message || step.state === 'running'
          ? h('p', null, h('strong', null, step.name), ' · ', step.message ?? humanize(step.state)) : null),
        h('a', { href: '#/monitoring/timeline' }, 'Operations & events'),
        error ? h('button', { type: 'button', disabled: query.loading.get(), onclick: () => void query.reload() }, 'Check again') : null,
        finished || error ? h('button', { type: 'button', onclick: () => {
          task.set(null);
          busy.set(false);
        } }, finished ? 'Dismiss' : 'Stop checking') : null,
      );
    });
  }, { class: 'restore-progress' });
  return { preparing, busy, get lastOperation() { return seen; }, follow, refresh, el };
}

async function backups(api: ApiClient): Promise<HostCapture[]> {
  try {
    const list = (await api.hostCaptures()).captures;
    if (!Array.isArray(list) || list.some((b) => typeof b?.id !== 'string' || !b.id || !Number.isFinite(b.captured_at)
      || typeof b.reason !== 'string' || !Array.isArray(b.files))) {
      throw new Error('The backup list is incomplete.');
    }
    return list;
  } catch (e) {
    if (e instanceof ApiError && e.status === 503 && await api.setupStatus().then((s) => s?.setup_mode === true, () => false)) {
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
  const recovery = ctx.networkRestore;
  const button = actionButton({
    label: row ? row.original ? 'Restore original backup' : 'Restore this backup' : TITLE,
    kind: 'danger',
    notify: ctx.notify,
    run: async () => {
      const lastOperation = recovery?.lastOperation;
      recovery?.preparing.set(true);
      const available = row ? [row.backup] : await backups(ctx.api);
      if (ctx.scope.disposed || recovery?.busy.peek()) return;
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
      if (!confirmed || ctx.scope.disposed || recovery?.busy.peek() || lastOperation !== recovery?.lastOperation) return;
      if (!available.some((b) => b.id === choice.value)) throw new Error('Select a listed Ubuntu network backup.');
      try {
        const result = await ctx.api.deactivateRestore({ capture_id: choice.value, confirmation: CONFIRMATION_PHRASES.deactivate });
        if (typeof result?.operation_id !== 'string' || !result.operation_id.trim()) throw new Error('Missing operation ID.');
        return result.operation_id;
      } catch (e) {
        if (e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 408) throw e;
        // A lost acknowledgement is not proof of a failed restore. Only
        // refresh reads. Never repeat the confirmed request.
        recovery?.refresh();
        throw new Error(`The controller did not confirm the restore request. It may be running. Check Operations & events before trying again. ${describeError(e)}`);
      }
    },
    onDone: (id) => {
      if (id) recovery?.follow(id);
      recovery?.preparing.set(false);
    },
    onError: (e) => {
      const blocker = e instanceof ApiError && e.code === 'operation_in_progress' && e.body?.operation_id;
      if (blocker) recovery?.follow(blocker, true);
      recovery?.preparing.set(false);
      return !!(blocker && recovery);
    },
  });
  if (!row) button.classList.add('restore-ubuntu');
  if (recovery) ctx.scope.effect(() => {
    button.disabled = recovery.preparing.get() || recovery.busy.get();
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
