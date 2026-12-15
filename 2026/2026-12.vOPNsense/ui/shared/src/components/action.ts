// Requirements: GUI-002, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a2949c-9d04-41b1-9daf-c55111837988
// Action buttons: pending state is set on click before any await, the
// controller acknowledges long-running work with an operation id within one
// second, and errors are reported where the operator acted.
import { h } from '../dom';
import { describeError, isAccepted, type Notifier } from './notify';

/** Options of an action button. */
export interface ActionOptions<R> {
  readonly label: string;
  readonly run: () => Promise<R>;
  /** Asked after the pending state is set; `false` cancels. */
  readonly confirm?: () => Promise<boolean>;
  readonly notify?: Notifier;
  readonly kind?: 'primary' | 'danger' | 'normal';
  readonly title?: string;
  readonly onDone?: (result: R) => void;
  readonly onError?: (e: unknown) => boolean | void;
}

/** A button running an action with immediate pending feedback. */
export function actionButton<R>(opts: ActionOptions<R>): HTMLButtonElement {
  const btn = h(
    'button',
    { type: 'button', class: `action ${opts.kind ?? 'normal'}`, title: opts.title },
    opts.label,
  );
  btn.addEventListener('click', () => {
    void runAction(btn, opts);
  });
  return btn;
}

/** Runs an action bound to a button (exported for keyboard shortcuts and tests). */
export async function runAction<R>(btn: HTMLButtonElement, opts: ActionOptions<R>): Promise<void> {
  if (btn.getAttribute('aria-busy') === 'true') return;
  btn.setAttribute('aria-busy', 'true');
  btn.classList.add('pending');
  btn.disabled = true;
  btn.textContent = `${opts.label}…`;
  const reset = (): void => {
    btn.removeAttribute('aria-busy');
    btn.classList.remove('pending');
    btn.disabled = false;
    btn.textContent = opts.label;
  };
  try {
    if (opts.confirm && !(await opts.confirm())) {
      reset();
      return;
    }
    const result = await opts.run();
    reset();
    if (isAccepted(result)) opts.notify?.info(`${opts.label}: accepted as operation ${result.operation_id}`);
    opts.onDone?.(result);
  } catch (e) {
    reset();
    const handled = opts.onError?.(e);
    if (handled !== true) opts.notify?.error(e);
    if (!opts.notify && handled !== true) btn.title = describeError(e);
  }
}
