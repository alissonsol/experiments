// Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425a0b30-7f25-4a05-b1ff-db20d0839285
// Minimal DOM helpers for the framework-free GUI (design D03): element
// construction with attributes, ARIA and event handlers, SVG elements and
// child replacement. No innerHTML is used anywhere, so controller-provided
// strings are always inserted as text.

/** A child accepted by {@link h}; falsy values are skipped. */
export type Child = Node | string | number | null | undefined | false | readonly Child[];

/** Attributes, properties and `on<event>` handlers of an element. */
export type Attrs = Record<string, unknown>;

const PROPS = new Set(['value', 'checked', 'disabled', 'selected', 'indeterminate', 'tabIndex']);

function applyAttrs(el: Element, attrs: Attrs | null | undefined): void {
  if (!attrs) return;
  for (const [key, val] of Object.entries(attrs)) {
    if (val === undefined || val === null || val === false) continue;
    if (key.startsWith('on') && typeof val === 'function') {
      el.addEventListener(key.slice(2).toLowerCase(), val as EventListener);
    } else if (key === 'class') {
      el.setAttribute('class', String(val));
    } else if (key === 'style') {
      // CSSOM, not a style attribute: allowed under CSP `default-src 'self'`.
      (el as HTMLElement).style.cssText = String(val);
    } else if (key === 'dataset' && typeof val === 'object') {
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        if (v !== undefined && v !== null) (el as HTMLElement).dataset[k] = String(v);
      }
    } else if (PROPS.has(key)) {
      (el as unknown as Record<string, unknown>)[key] = val;
    } else {
      el.setAttribute(key, val === true ? '' : String(val));
    }
  }
}

function append(el: Node, children: readonly Child[]): void {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    if (Array.isArray(c)) append(el, c);
    else if (c instanceof Node) el.appendChild(c);
    else el.appendChild(document.createTextNode(String(c)));
  }
}

/** Creates an HTML element. */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Attrs | null,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  applyAttrs(el, attrs);
  append(el, children);
  return el;
}

const SVG_NS = 'http://www.w3.org/2000/svg';

/** Creates an SVG element (inline charts, no chart library). */
export function svg(tag: string, attrs?: Attrs | null, ...children: Child[]): SVGElement {
  const el = document.createElementNS(SVG_NS, tag) as SVGElement;
  applyAttrs(el, attrs);
  append(el, children);
  return el;
}

/** Replaces all children of `el`. */
export function replace(el: Node, ...children: Child[]): void {
  while (el.firstChild) el.removeChild(el.firstChild);
  append(el, children);
}
