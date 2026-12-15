// Requirements: FLT-001, PXY-002, PXY-003, MON-001, GUI-002, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cd37e1-d279-4ffc-a697-e1f5506ffea9
// Virtualised, sortable, filterable table. Only the visible window of rows
// is in the DOM. Unknown cells render as "—". Export runs through the API
// (`POST /telemetry/export`), never from the client-side copy.
import { h, replace, type Child } from '../dom';
import type { ExportFormat } from '../generated/index';
import { actionButton } from './action';
import type { Notifier } from './notify';
import { val } from './value';

/** A cell value used for sorting and filtering. */
export type CellValue = string | number | null;

/** One column. */
export interface Column<T> {
  readonly id: string;
  readonly label: string;
  readonly value: (row: T) => CellValue;
  /** Custom rendering (default: the value as text, "—" when null). */
  readonly render?: (row: T) => Child;
  readonly sortable?: boolean;
  readonly title?: string;
}

/** Sort state. */
export interface SortState {
  readonly id: string;
  readonly dir: 'asc' | 'desc';
}

/** Table options. */
export interface TableOptions<T> {
  readonly label: string;
  readonly columns: readonly Column<T>[];
  readonly rowKey: (row: T) => string;
  readonly rowHeight?: number;
  /** Height of the scroll viewport in px. */
  readonly height?: number;
  readonly initialSort?: SortState;
  readonly selectable?: boolean;
  readonly onSelectionChange?: (keys: ReadonlySet<string>) => void;
  /** Export through the API in the given formats. */
  readonly exporter?: (format: ExportFormat) => Promise<unknown>;
  readonly notify?: Notifier;
  readonly emptyText?: string;
  readonly toolbar?: Child;
  /** Extra class per row. */
  readonly rowClass?: (row: T) => string | undefined;
}

const OVERSCAN = 8;

/** Compares cell values; nulls sort last in both directions. */
export function compareCells(a: CellValue, b: CellValue, dir: 'asc' | 'desc'): number {
  if (a === null && b === null) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  const r = typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b), 'en', { numeric: true });
  return dir === 'asc' ? r : -r;
}

/** A data table. */
export class DataTable<T> {
  readonly el: HTMLElement;
  private rows: readonly T[] = [];
  private view: T[] = [];
  private sort: SortState | null;
  private filter = '';
  private readonly selection = new Set<string>();
  private readonly opts: TableOptions<T>;
  private readonly rowHeight: number;
  private readonly height: number;
  private readonly scroller: HTMLElement;
  private readonly tbody: HTMLTableSectionElement;
  private readonly thead: HTMLTableSectionElement;
  private readonly count: HTMLElement;
  private readonly filterInput: HTMLInputElement;

  constructor(opts: TableOptions<T>) {
    this.opts = opts;
    this.rowHeight = opts.rowHeight ?? 28;
    this.height = opts.height ?? 420;
    this.sort = opts.initialSort ?? null;
    this.filterInput = h('input', {
      type: 'search',
      class: 'table-filter',
      placeholder: 'Filter',
      'aria-label': `Filter ${opts.label}`,
      oninput: () => this.setFilter(this.filterInput.value),
    });
    this.count = h('span', { class: 'table-count', 'aria-live': 'polite' });
    const exportButtons = opts.exporter
      ? (['csv', 'jsonl'] as const).map((f) =>
          actionButton({
            label: f === 'csv' ? 'Export CSV' : 'Export JSON',
            run: () => (opts.exporter as (fmt: ExportFormat) => Promise<unknown>)(f),
            ...(opts.notify ? { notify: opts.notify } : {}),
          }),
        )
      : [];
    this.thead = h('thead');
    this.tbody = h('tbody');
    this.scroller = h(
      'div',
      { class: 'table-scroll', style: `max-height:${this.height}px`, onscroll: () => this.renderBody() },
      h('table', { class: 'data', 'aria-label': opts.label, 'aria-rowcount': 0 }, this.thead, this.tbody),
    );
    this.el = h(
      'div',
      { class: 'table' },
      h('div', { class: 'table-toolbar' }, this.filterInput, this.count, exportButtons, opts.toolbar ?? null),
      this.scroller,
    );
    this.renderHead();
    this.recompute();
  }

  /** Replaces the rows. */
  setRows(rows: readonly T[]): void {
    this.rows = rows;
    const keys = new Set(rows.map(this.opts.rowKey));
    let changed = false;
    for (const k of [...this.selection]) {
      if (!keys.has(k)) {
        this.selection.delete(k);
        changed = true;
      }
    }
    if (changed) this.opts.onSelectionChange?.(this.selection);
    this.recompute();
  }

  /** Sorts by a column; toggles direction when it is already the sort column. */
  sortBy(id: string, dir?: 'asc' | 'desc'): void {
    const next = dir ?? (this.sort?.id === id && this.sort.dir === 'asc' ? 'desc' : 'asc');
    this.sort = { id, dir: next };
    this.renderHead();
    this.recompute();
  }

  /** Sets the filter text. */
  setFilter(text: string): void {
    this.filter = text.trim().toLowerCase();
    if (this.filterInput.value !== text) this.filterInput.value = text;
    this.recompute();
  }

  /** Rows after filtering and sorting. */
  visibleRows(): readonly T[] {
    return this.view;
  }

  /** Selected row keys. */
  selected(): ReadonlySet<string> {
    return this.selection;
  }

  /** Number of row elements currently in the DOM. */
  renderedRowCount(): number {
    return this.tbody.querySelectorAll('tr.row').length;
  }

  private renderHead(): void {
    const cells: HTMLElement[] = [];
    if (this.opts.selectable) cells.push(h('th', { scope: 'col', class: 'select' }, h('span', { class: 'sr-only' }, 'Select')));
    for (const c of this.opts.columns) {
      const active = this.sort?.id === c.id;
      const ariaSort = active ? (this.sort?.dir === 'asc' ? 'ascending' : 'descending') : 'none';
      const sortable = c.sortable !== false;
      cells.push(
        h(
          'th',
          { scope: 'col', 'aria-sort': sortable ? ariaSort : undefined, title: c.title, dataset: { col: c.id } },
          sortable
            ? h('button', { type: 'button', class: 'sort', onclick: () => this.sortBy(c.id) }, c.label, active ? (this.sort?.dir === 'asc' ? ' ▲' : ' ▼') : '')
            : c.label,
        ),
      );
    }
    replace(this.thead, h('tr', null, cells));
  }

  private recompute(): void {
    const cols = this.opts.columns;
    let v = this.filter
      ? this.rows.filter((r) =>
          cols.some((c) => {
            const x = c.value(r);
            return x !== null && String(x).toLowerCase().includes(this.filter);
          }),
        )
      : [...this.rows];
    const sort = this.sort;
    const col = sort ? cols.find((c) => c.id === sort.id) : undefined;
    if (sort && col) v = v.sort((a, b) => compareCells(col.value(a), col.value(b), sort.dir));
    this.view = v;
    this.count.textContent = `${v.length} of ${this.rows.length} rows`;
    this.scroller.querySelector('table')?.setAttribute('aria-rowcount', String(v.length));
    this.renderBody();
  }

  private renderBody(): void {
    const total = this.view.length;
    const span = this.opts.columns.length + (this.opts.selectable ? 1 : 0);
    if (total === 0) {
      replace(this.tbody, h('tr', null, h('td', { colspan: span, class: 'muted' }, this.opts.emptyText ?? 'No rows.')));
      return;
    }
    const visible = Math.ceil(this.height / this.rowHeight);
    const start = Math.max(0, Math.floor(this.scroller.scrollTop / this.rowHeight) - OVERSCAN);
    const end = Math.min(total, start + visible + OVERSCAN * 2);
    const rows: HTMLElement[] = [];
    if (start > 0) rows.push(h('tr', { class: 'spacer', style: `height:${start * this.rowHeight}px`, 'aria-hidden': 'true' }));
    for (let i = start; i < end; i += 1) rows.push(this.renderRow(this.view[i] as T, i));
    if (end < total) rows.push(h('tr', { class: 'spacer', style: `height:${(total - end) * this.rowHeight}px`, 'aria-hidden': 'true' }));
    replace(this.tbody, rows);
  }

  private renderRow(row: T, index: number): HTMLElement {
    const key = this.opts.rowKey(row);
    const cells: HTMLElement[] = [];
    if (this.opts.selectable) {
      cells.push(
        h(
          'td',
          { class: 'select' },
          h('input', {
            type: 'checkbox',
            'aria-label': `Select ${key}`,
            checked: this.selection.has(key),
            onchange: (ev: Event) => {
              if ((ev.target as HTMLInputElement).checked) this.selection.add(key);
              else this.selection.delete(key);
              this.opts.onSelectionChange?.(this.selection);
            },
          }),
        ),
      );
    }
    for (const c of this.opts.columns) {
      const content = c.render ? c.render(row) : val(((x) => (x === null ? null : String(x)))(c.value(row)));
      cells.push(h('td', { dataset: { col: c.id } }, content));
    }
    return h(
      'tr',
      { class: ['row', this.opts.rowClass?.(row)].filter(Boolean).join(' '), 'aria-rowindex': index + 1, style: `height:${this.rowHeight}px` },
      cells,
    );
  }
}
