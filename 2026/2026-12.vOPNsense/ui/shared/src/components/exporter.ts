// Requirements: LOG-002, FLT-001, PXY-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420fdbce-bc72-41be-9fe3-f8257203ffc0
// Export through the API: `POST /telemetry/export` starts an operation; the
// result file is downloaded through the authenticated transport once ready.
import type { ApiClient } from '../api/client';
import type { ExportDataset, ExportFormat, TelemetryExportStatus } from '../generated/index';

/** Saves a blob as a file (browser download or native save). */
export type SaveFn = (blob: Blob, fileName: string) => void;

/** Default save: an object URL on a temporary anchor. */
export function saveBlob(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Export options. */
export interface ExportOptions {
  readonly from?: number | null;
  readonly to?: number | null;
  readonly pollMs?: number;
  readonly maxPolls?: number;
  readonly save?: SaveFn;
}

function wait(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/** Runs an export and saves the file; resolves with the final status. */
export async function exportDataset(
  api: ApiClient,
  dataset: ExportDataset,
  format: ExportFormat,
  opts: ExportOptions = {},
): Promise<TelemetryExportStatus> {
  const accepted = await api.telemetryExport({ dataset, format, from: opts.from ?? null, to: opts.to ?? null });
  const maxPolls = opts.maxPolls ?? 120;
  for (let i = 0; i < maxPolls; i += 1) {
    const st = await api.telemetryExportStatus(accepted.operation_id);
    if (st.ready && st.download) {
      const blob = await api.transport.download(st.download.replace(/^\/api\/v1/, ''));
      (opts.save ?? saveBlob)(blob, `${dataset}.${format === 'csv' ? 'csv' : 'jsonl'}`);
      return st;
    }
    await wait(opts.pollMs ?? 1000);
  }
  throw new Error(`export ${accepted.operation_id} did not complete in time`);
}
