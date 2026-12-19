// Requirements: CFG-001, CFG-002, GUI-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f2ee74-4b6e-4179-9cdd-ab4cce1bab19
// Modal dialogs: confirmation with typed confirmation for destructive or
// disruptive actions (CFG-002), and small input forms. Dialogs resolve a
// promise and never block navigation.
import { h, type Child } from '../dom';

/** One input of a form dialog. */
export interface DialogField {
  readonly name: string;
  readonly label: string;
  readonly type?: 'text' | 'password' | 'number' | 'checkbox' | 'textarea';
  readonly required?: boolean;
  readonly value?: string;
  readonly placeholder?: string;
  /** Minimum length (characters) of a non-empty value. */
  readonly minLength?: number;
}

/** Options of a dialog. */
export interface DialogOptions {
  readonly title: string;
  readonly message?: Child;
  readonly fields?: readonly DialogField[];
  /** Phrase the operator must type exactly before OK is enabled. */
  readonly phrase?: string;
  readonly okLabel?: string;
  /** Checked on OK: a message keeps the dialog and its input open. */
  readonly check?: (values: Readonly<Record<string, string>>) => string | null;
  readonly danger?: boolean;
  /** Host element (default `document.body`). */
  readonly host?: HTMLElement;
}

let seq = 0;

/** Opens a dialog; resolves with the field values, or `null` when cancelled. */
export function formDialog(opts: DialogOptions): Promise<Record<string, string> | null> {
  return new Promise((resolve) => {
    const id = `dlg-${++seq}`;
    const inputs = new Map<string, HTMLInputElement | HTMLTextAreaElement>();
    const host = opts.host ?? document.body;
    let phraseInput: HTMLInputElement | null = null;
    const ok = h('button', { type: 'submit', class: opts.danger ? 'danger' : 'primary' }, opts.okLabel ?? 'OK');

    const valid = (): boolean => {
      if (phraseInput && phraseInput.value !== opts.phrase) return false;
      for (const f of opts.fields ?? []) {
        const el = inputs.get(f.name);
        if (!el || f.type === 'checkbox') continue;
        if (f.required && el.value.trim() === '') return false;
        if (f.minLength !== undefined && el.value !== '' && [...el.value].length < f.minLength) return false;
      }
      return true;
    };
    const refresh = (): void => {
      ok.disabled = !valid();
    };

    const rows: HTMLElement[] = [];
    for (const f of opts.fields ?? []) {
      const fid = `${id}-${f.name}`;
      let el: HTMLInputElement | HTMLTextAreaElement;
      if (f.type === 'textarea') {
        el = h('textarea', { id: fid, name: f.name, rows: 6, placeholder: f.placeholder, oninput: refresh });
        el.value = f.value ?? '';
      } else {
        el = h('input', {
          id: fid,
          name: f.name,
          type: f.type ?? 'text',
          placeholder: f.placeholder,
          oninput: refresh,
          onchange: refresh,
        });
        if (f.type === 'checkbox') (el as HTMLInputElement).checked = f.value === 'true';
        else el.value = f.value ?? '';
      }
      inputs.set(f.name, el);
      let hint: HTMLElement | null = null;
      if (f.minLength !== undefined) {
        const min = f.minLength;
        const hid = `${fid}-hint`;
        hint = h('span', { id: hid, class: 'field-hint', 'aria-live': 'polite' });
        el.setAttribute('aria-describedby', hid);
        const field = el;
        const update = (): void => {
          const short = field.value !== '' && [...field.value].length < min;
          (hint as HTMLElement).textContent = short ? `At least ${min} characters.` : '';
          field.setAttribute('aria-invalid', short ? 'true' : 'false');
        };
        field.addEventListener('input', update);
      }
      rows.push(h('div', { class: 'field' }, h('label', { for: fid }, f.label), el, hint));
    }
    if (opts.phrase !== undefined) {
      const pid = `${id}-phrase`;
      phraseInput = h('input', { id: pid, name: 'confirmation', autocomplete: 'off', oninput: refresh });
      rows.push(
        h(
          'div',
          { class: 'field' },
          h('label', { for: pid }, 'Type ', h('code', null, opts.phrase), ' to confirm'),
          phraseInput,
        ),
      );
    }

    const problem = h('p', { class: 'field-error', role: 'alert' });
    const close = (result: Record<string, string> | null): void => {
      overlay.remove();
      resolve(result);
    };
    const cancel = h('button', { type: 'button', onclick: () => close(null) }, 'Cancel');
    const form = h(
      'form',
      {
        class: 'dialog',
        role: 'dialog',
        'aria-modal': 'true',
        'aria-labelledby': `${id}-title`,
        onsubmit: (ev: Event) => {
          ev.preventDefault();
          if (!valid()) return;
          const out: Record<string, string> = {};
          for (const [name, el] of inputs) {
            out[name] = el instanceof HTMLInputElement && el.type === 'checkbox' ? String(el.checked) : el.value;
          }
          if (phraseInput) out['confirmation'] = phraseInput.value;
          const wrong = opts.check?.(out) ?? null;
          if (wrong !== null) {
            problem.textContent = wrong;
            return;
          }
          close(out);
        },
        onkeydown: (ev: KeyboardEvent) => {
          if (ev.key === 'Escape') close(null);
        },
      },
      h('h2', { id: `${id}-title` }, opts.title),
      opts.message ? h('div', { class: 'dialog-message' }, opts.message) : null,
      rows,
      problem,
      h('div', { class: 'dialog-actions' }, cancel, ok),
    );
    const overlay = h('div', { class: 'overlay' }, form);
    host.appendChild(overlay);
    refresh();
    const first = phraseInput ?? inputs.values().next().value ?? ok;
    first.focus();
  });
}

/** Confirmation; with `phrase`, OK stays disabled until it is typed exactly. */
export async function confirmDialog(opts: Omit<DialogOptions, 'fields'>): Promise<boolean> {
  return (await formDialog(opts)) !== null;
}
