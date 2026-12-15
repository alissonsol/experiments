// Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d2e76d-933e-4adb-8d15-02ec700240be
// View test harness: builds a ViewContext over the fake transport, mounts a
// tab view into the document, and drives buttons and dialogs the way an
// operator would (click, type, submit).
import { ApiClient } from '../src/api/client';
import { Notifier } from '../src/components/notify';
import type { Route, TabId } from '../src/routes';
import { Scope } from '../src/store/scope';
import { AppStore } from '../src/store/store';
import { TABS } from '../src/tabs/index';
import { ConfigSession } from '../src/tabs/configuration/session';
import type { ViewContext } from '../src/view';
import { FakeTransport, flush, NOW, type Responder } from './fixtures';

/** A mounted view with its fakes. */
export interface Mounted {
  readonly el: HTMLElement;
  readonly ctx: ViewContext;
  readonly transport: FakeTransport;
  readonly store: AppStore;
  readonly saved: { name: string; blob: Blob }[];
  readonly navigations: Route[];
  dispose(): void;
}

/** Builds a view context. */
export function makeCtx(over: Record<string, Responder> = {}): Omit<Mounted, 'el' | 'dispose'> & { scope: Scope } {
  const transport = new FakeTransport(over);
  const store = new AppStore({ now: () => NOW });
  const api = new ApiClient(transport);
  const scope = new Scope();
  const saved: { name: string; blob: Blob }[] = [];
  const navigations: Route[] = [];
  const ctx: ViewContext = {
    api,
    store,
    scope,
    notify: new Notifier(),
    config: new ConfigSession(api, store),
    navigate: (r) => navigations.push(r),
    save: (blob, name) => saved.push({ name, blob }),
  };
  return { ctx, transport, store, saved, navigations, scope };
}

/** Mounts one view of a tab and lets its loads settle. */
export async function mountView(tab: TabId, view: string, over: Record<string, Responder> = {}, prepare?: (m: ReturnType<typeof makeCtx>) => void): Promise<Mounted> {
  const m = makeCtx(over);
  prepare?.(m);
  const mod = TABS.find((t) => t.tab === tab);
  const factory = mod?.views[view];
  if (!factory) throw new Error(`no view ${tab}/${view}`);
  const el = factory(m.ctx) as HTMLElement;
  document.body.appendChild(el);
  document.body.appendChild(m.ctx.notify.el);
  await settle();
  return {
    ...m,
    el,
    dispose: () => {
      m.scope.dispose();
      document.body.innerHTML = '';
    },
  };
}

/** Lets pending promises (fake transport, effects) settle. */
export async function settle(): Promise<void> {
  await flush(40);
}

/** Finds a button by its label (exact, or prefix with `…`). */
export function button(root: ParentNode, label: string | RegExp): HTMLButtonElement {
  const all = [...root.querySelectorAll('button')];
  const b = all.find((x) => (typeof label === 'string' ? x.textContent === label : label.test(x.textContent ?? '')));
  if (!b) throw new Error(`no button ${String(label)} among: ${all.map((x) => x.textContent).join(' | ')}`);
  return b;
}

/** Clicks a button and lets the action progress. */
export async function click(root: ParentNode, label: string | RegExp): Promise<void> {
  button(root, label).click();
  await settle();
}

/** The open dialog form, if any. */
export function openDialog(): HTMLFormElement | null {
  return document.querySelector<HTMLFormElement>('.overlay form.dialog');
}

/**
 * Fills the open dialog and submits (or cancels) it. Boolean values set
 * checkboxes; `confirmation` types the confirmation phrase.
 */
export async function answerDialog(values: Record<string, string | boolean> = {}, submit = true): Promise<void> {
  await settle();
  const form = openDialog();
  if (!form) throw new Error('no dialog open');
  for (const [name, v] of Object.entries(values)) {
    const el = form.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[name="${name}"]`);
    if (!el) throw new Error(`no dialog field ${name}`);
    if (typeof v === 'boolean') (el as HTMLInputElement).checked = v;
    else el.value = v;
    el.dispatchEvent(new Event('input'));
  }
  if (submit) form.dispatchEvent(new Event('submit', { cancelable: true }));
  else button(form, 'Cancel').click();
  await settle();
}

/** Text content of an element with whitespace collapsed. */
export function text(el: Element): string {
  return (el.textContent ?? '').replace(/\s+/g, ' ');
}

/** Number of "—" unknown markers below `el`. */
export function unknownCount(el: ParentNode): number {
  return el.querySelectorAll('span.unknown').length;
}
