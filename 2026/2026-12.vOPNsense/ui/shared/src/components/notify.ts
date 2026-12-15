// Requirements: GUI-002, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429f3a3e-08e1-4548-bb64-7226c65fc3ff
// Inline notifications: acknowledgements of accepted operations and
// actionable error messages (including validation issues and partial
// results reported by the API).
import { h } from '../dom';
import type { OperationAccepted } from '../generated/index';
import { ApiError } from '../transport/Transport';

/** Human-readable description of an error. */
export function describeError(e: unknown): string {
  if (e instanceof ApiError) {
    const issues = e.body?.issues ?? [];
    const extra = issues.length ? `: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}` : '';
    const op = e.body?.operation_id ? ` (operation ${e.body.operation_id} holds the resource)` : '';
    return `${e.message}${extra}${op}`;
  }
  return e instanceof Error ? e.message : String(e);
}

/** True when a value is an `OperationAccepted` body. */
export function isAccepted(v: unknown): v is OperationAccepted {
  return typeof v === 'object' && v !== null && typeof (v as Record<string, unknown>)['operation_id'] === 'string';
}

/** Message list with ARIA live region. */
export class Notifier {
  readonly el: HTMLElement;
  private readonly ttlMs: number;

  constructor(ttlMs = 10_000) {
    this.ttlMs = ttlMs;
    this.el = h('div', { class: 'notices', role: 'status', 'aria-live': 'polite' });
  }

  private push(kind: 'info' | 'error' | 'success', text: string): HTMLElement {
    const item = h(
      'div',
      { class: `notice notice-${kind}` },
      h('span', null, text),
      h('button', { type: 'button', class: 'link', 'aria-label': 'Dismiss', onclick: () => item.remove() }, '×'),
    );
    this.el.appendChild(item);
    setTimeout(() => item.remove(), kind === 'error' ? this.ttlMs * 3 : this.ttlMs);
    return item;
  }

  info(text: string): HTMLElement {
    return this.push('info', text);
  }
  success(text: string): HTMLElement {
    return this.push('success', text);
  }
  error(e: unknown): HTMLElement {
    return this.push('error', describeError(e));
  }
}
