// Requirements: APP-003, GUI-001, GUI-002, MON-001, CFG-001, CFG-002, FLT-001, FLT-002, PXY-001, PXY-002, PXY-003, PRX-008, UPD-002, DAT-003
// Typed client of the administrative API (design 20.2) on top of a
// Transport. Payload types are the generated contract types only.
import type * as T from '../generated/index';
import type { Transport } from '../transport/Transport';

/** Encodes one path segment. */
export function seg(id: string | number): string {
  return encodeURIComponent(String(id));
}

/** Query string from an object; `null`/`undefined`/'' values are skipped. */
export function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(params)) {
    if (v === null || v === undefined || v === '') continue;
    parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
  }
  return parts.length ? `?${parts.join('&')}` : '';
}

/**
 * `GET /updates` body: the contract report plus the item ids that update the
 * virtualization stack (QEMU, libvirt, OVMF; effective after a VM restart).
 * `virtualization` is a controller extension of `UpdatesReport`; it is
 * optional so an older controller is still understood.
 */
export type UpdatesView = T.UpdatesReport & { readonly virtualization?: readonly string[] };

/** Options of `POST /updates/apply` (controller query extension). */
export interface ApplyUpdatesOptions {
  /**
   * Proceed with a guest firmware update when the guest `config.xml` cannot
   * be exported, relying on the system-disk snapshot alone.
   */
  readonly snapshotOnly?: boolean;
}

/** Options of `POST /backups/{id}/restore` (controller query extension). */
export interface RestoreOptions {
  /** Keep the active inspection CA even if the backup holds another one. */
  readonly keepCa?: boolean;
}

/** Typed API client. Long-running endpoints answer `OperationAccepted`. */
export class ApiClient {
  constructor(readonly transport: Transport) {}

  private get<R>(path: string): Promise<R> {
    return this.transport.request<R>('GET', path);
  }
  private post<R>(path: string, body?: unknown): Promise<R> {
    return this.transport.request<R>('POST', path, body);
  }
  private put<R>(path: string, body: unknown): Promise<R> {
    return this.transport.request<R>('PUT', path, body);
  }

  // session
  login(body: T.LoginRequest): Promise<T.SessionInfo> { return this.post('/session/login', body); }
  logout(): Promise<T.Ack> { return this.post('/session/logout'); }
  session(): Promise<T.SessionInfo> { return this.get('/session'); }

  // state
  state(): Promise<T.StateSnapshot> { return this.get('/state'); }
  capabilities(): Promise<T.CapabilityList> { return this.get('/capabilities'); }
  alarms(): Promise<T.AlarmList> { return this.get('/alarms'); }
  ackAlarm(id: T.AlarmId): Promise<T.Ack> { return this.post(`/alarms/${seg(id)}/ack`); }
  events(q: Partial<T.EventsQuery>): Promise<T.EventsPage> {
    return this.get(`/events${qs({ since: q.since, kind: q.kind, limit: q.limit })}`);
  }

  // operations
  operations(): Promise<T.OperationList> { return this.get('/operations'); }
  operation(id: T.OperationId): Promise<T.Operation> { return this.get(`/operations/${seg(id)}`); }
  cancelOperation(id: T.OperationId): Promise<T.Ack> { return this.post(`/operations/${seg(id)}/cancel`); }

  // attention (D11)
  attention(): Promise<T.AttentionList> { return this.get('/attention'); }
  ackAttention(id: T.AttentionId): Promise<T.Ack> { return this.post(`/attention/${seg(id)}/ack`); }
  ackAllAttention(): Promise<T.AckAllResult> { return this.post('/attention/ack-all'); }
  attentionPrefs(): Promise<T.UserAttentionPrefs> { return this.get('/attention/preferences'); }
  setAttentionPrefs(body: T.SetAttentionPreferences): Promise<T.UserAttentionPrefs> {
    return this.put('/attention/preferences', body);
  }

  // approvals
  approvals(): Promise<T.ApprovalList> { return this.get('/approvals'); }
  decideApproval(id: T.ApprovalId, approve: boolean, body: T.ApprovalDecisionRequest): Promise<T.ApprovalDecisionResponse> {
    return this.post(`/approvals/${seg(id)}/${approve ? 'approve' : 'deny'}`, body);
  }

  // discovery and setup
  hostInventory(): Promise<T.HostInventory> { return this.get('/host/inventory'); }
  rediscover(): Promise<T.OperationAccepted> { return this.post('/host/rediscover'); }
  prerequisites(): Promise<T.PrerequisiteReport> { return this.get('/host/prerequisites'); }
  installPrerequisites(): Promise<T.OperationAccepted> { return this.post('/host/prerequisites/install'); }
  setupStatus(): Promise<T.SetupStatus> { return this.get('/setup/status'); }
  setRuntimeRoot(body: T.RuntimeRootRequest): Promise<T.OperationAccepted> { return this.post('/setup/runtime-root', body); }
  activate(body: T.ActivateRequest): Promise<T.OperationAccepted> { return this.post('/setup/activate', body); }

  // configuration (CFG-001)
  config(): Promise<T.ConfigView> { return this.get('/config'); }
  revisions(): Promise<T.RevisionList> { return this.get('/config/revisions'); }
  createDraft(body: T.CreateDraft): Promise<T.DraftView> { return this.post('/config/drafts', body); }
  patchDraft(id: T.RevisionId, body: T.PatchDraft): Promise<T.DraftView> {
    return this.transport.request('PATCH', `/config/drafts/${seg(id)}`, body);
  }
  validateDraft(id: T.RevisionId): Promise<T.ValidationReport> { return this.post(`/config/drafts/${seg(id)}/validate`); }
  planDraft(id: T.RevisionId): Promise<T.Plan> { return this.post(`/config/drafts/${seg(id)}/plan`); }
  approveDraft(id: T.RevisionId, body: T.ApproveDraft): Promise<T.Ack> { return this.post(`/config/drafts/${seg(id)}/approve`, body); }
  applyDraft(id: T.RevisionId, body: T.ApplyDraft): Promise<T.OperationAccepted> { return this.post(`/config/drafts/${seg(id)}/apply`, body); }
  discardDraft(id: T.RevisionId): Promise<T.Ack> { return this.post(`/config/drafts/${seg(id)}/discard`); }
  importConfig(body: T.ImportConfig): Promise<T.DraftView> { return this.post('/config/import', body); }
  exportConfigPath(q: T.ExportConfigQuery): string { return `/config/export${qs({ format: q.format })}`; }
  protectedExport(body: T.ProtectedExportRequest): Promise<T.OperationAccepted> { return this.post('/config/export', body); }
  /** One-time download of the sealed protected export of operation `id`. */
  protectedExportPath(id: T.OperationId): string { return `/config/exports/${seg(id)}`; }

  // VM (CFG-002)
  vm(): Promise<T.VmStatus> { return this.get('/vm'); }
  vmAction(action: 'start' | 'stop' | 'restart' | 'force-stop', body: T.VmActionRequest): Promise<T.OperationAccepted> {
    return this.post(`/vm/${action}`, body);
  }
  consoleTail(): Promise<T.ConsoleTail> { return this.get('/vm/console-tail'); }
  foreignVms(): Promise<T.ForeignVmReport> { return this.get('/vm/foreign'); }

  // network
  interfaces(): Promise<T.InterfaceList> { return this.get('/network/interfaces'); }
  mgmtProposal(): Promise<T.MgmtProposal> { return this.get('/network/mgmt-proposal'); }
  deactivateRestore(body: T.DeactivateRestoreRequest): Promise<T.OperationAccepted> {
    return this.post('/network/deactivate-restore', body);
  }
  hostCaptures(): Promise<T.HostCaptureList> { return this.get('/network/host-captures'); }

  // failure behavior
  failure(): Promise<T.FailureStatus> { return this.get('/failure'); }
  setFailurePolicy(body: T.SetFailurePolicyRequest): Promise<T.OperationAccepted> { return this.put('/failure/policy', body); }
  failureEvents(): Promise<T.FailureEventList> { return this.get('/failure/events'); }

  // filtering (FLT-001/002, SEC-002)
  securityEvents(q: Partial<T.SecurityEventQuery>): Promise<T.SecurityEventPage> {
    return this.get(
      `/filtering/events${qs({
        from: q.from, to: q.to, component: q.component, severity: q.severity, action: q.action,
        addr: q.addr, q: q.q, sort: q.sort, cursor: q.cursor, limit: q.limit,
      })}`,
    );
  }
  filteringStats(): Promise<T.FilteringStats> { return this.get('/filtering/stats'); }
  coverage(): Promise<T.CoverageReport> { return this.get('/filtering/coverage'); }
  idsInventory(): Promise<T.IdsInventory> { return this.get('/ids/inventory'); }
  reviewRules(body: T.IdsRuleReview): Promise<T.OperationAccepted> { return this.post('/ids/rules/review', body); }
  setIdsMode(body: T.SetIdsMode): Promise<T.OperationAccepted> { return this.put('/ids/mode', body); }
  exceptions(): Promise<T.ExceptionList> { return this.get('/exceptions'); }
  createException(body: T.CreateExceptionRequest): Promise<T.OperationAccepted> { return this.post('/exceptions', body); }
  removeException(id: T.ExceptionId): Promise<T.OperationAccepted> {
    return this.transport.request('DELETE', `/exceptions/${seg(id)}`);
  }

  // proxy and clients (PRX-008, PXY-001..003)
  clients(): Promise<T.ClientList> { return this.get('/clients'); }
  authorizeClient(body: T.AuthorizeClientRequest): Promise<T.OperationAccepted> { return this.post('/clients', body); }
  clientAction(id: T.ClientId, action: 'probe-arm' | 'disable' | 'enable'): Promise<T.OperationAccepted> {
    return this.post(`/clients/${seg(id)}/${action}`);
  }
  verifyCode(id: T.ClientId, body: T.VerifyCodeRequest): Promise<T.ClientView> { return this.post(`/clients/${seg(id)}/verify-code`, body); }
  deEnroll(id: T.ClientId, body: T.DeEnrollRequest): Promise<T.OperationAccepted> { return this.post(`/clients/${seg(id)}/de-enroll`, body); }
  proxyTransactions(q: Partial<T.ProxyTransactionQuery>): Promise<T.ProxyTransactionPage> {
    return this.get(
      `/proxy/transactions${qs({ from: q.from, to: q.to, result: q.result, client: q.client, host: q.host, cursor: q.cursor, limit: q.limit })}`,
    );
  }
  proxyMetrics(): Promise<T.ProxyMetrics> { return this.get('/proxy/metrics'); }
  exclusions(): Promise<T.ExclusionsView> { return this.get('/proxy/exclusions'); }
  setExclusions(body: T.ExclusionsView): Promise<T.OperationAccepted> { return this.put('/proxy/exclusions', body); }

  // CA (CERT, CFG-001)
  ca(): Promise<T.CaStatus> { return this.get('/ca'); }
  caPackagePath(): string { return '/ca/package'; }
  downloadPage(): Promise<T.EnrollPageStatus> { return this.get('/ca/download-page'); }
  setDownloadPage(body: T.SetEnrollPage): Promise<T.OperationAccepted> { return this.put('/ca/download-page', body); }
  caRotate(): Promise<T.OperationAccepted> { return this.post('/ca/rotate'); }
  caRotation(action: 'commit' | 'abort'): Promise<T.OperationAccepted> { return this.post(`/ca/rotation/${action}`); }
  caCompromised(body: T.MarkCompromised): Promise<T.OperationAccepted> { return this.post('/ca/compromised', body); }

  // cache (PXY-001/002, CACHE-008)
  cacheInventory(q: Partial<T.CacheInventoryQuery>): Promise<T.CacheInventoryResponse> {
    return this.get(`/cache/inventory${qs({ q: q.q, sort: q.sort, dir: q.dir, state: q.state, cursor: q.cursor, limit: q.limit })}`);
  }
  removeCacheObject(key: string): Promise<T.OperationAccepted> {
    return this.transport.request('DELETE', `/cache/objects/${seg(key)}`);
  }
  purgeCache(body: T.PurgeCacheRequest): Promise<T.OperationAccepted> { return this.post('/cache/purge', body); }
  cacheCapacity(): Promise<T.CapacityReport> { return this.get('/cache/capacity'); }
  quarantine(): Promise<T.QuarantineView> { return this.get('/cache/quarantine'); }
  reinspect(id: T.QuarantineId): Promise<T.OperationAccepted> { return this.post(`/cache/quarantine/${seg(id)}/reinspect`); }

  // antivirus
  avLimits(): Promise<T.AvLimitsReport> { return this.get('/av/limits'); }
  verifyAvLimits(): Promise<T.OperationAccepted> { return this.post('/av/limits/verify'); }

  // maintenance (CFG-002, UPD)
  updates(): Promise<UpdatesView> { return this.get('/updates'); }
  checkUpdates(): Promise<T.OperationAccepted> { return this.post('/updates/check'); }
  applyUpdates(body: T.ApplyUpdates, opts: ApplyUpdatesOptions = {}): Promise<T.OperationAccepted> {
    return this.post(`/updates/apply${qs({ snapshot_only: opts.snapshotOnly ? true : null })}`, body);
  }
  versions(): Promise<T.VersionsReport> { return this.get('/versions'); }
  advisories(): Promise<T.AdvisoryList> { return this.get('/advisories'); }
  backups(): Promise<T.BackupList> { return this.get('/backups'); }
  createBackup(body: T.CreateBackup): Promise<T.OperationAccepted> { return this.post('/backups', body); }
  restoreBackup(id: string, body: T.RestoreBackup, opts: RestoreOptions = {}): Promise<T.OperationAccepted> {
    return this.post(`/backups/${seg(id)}/restore${qs({ keep_ca: opts.keepCa ? true : null })}`, body);
  }
  diagnostics(body: T.DiagnosticsRequest): Promise<T.OperationAccepted> { return this.post('/diagnostics', body); }

  // telemetry export (LOG-002)
  telemetryExport(body: T.TelemetryExportRequest): Promise<T.OperationAccepted> { return this.post('/telemetry/export', body); }
  telemetryExportStatus(id: T.OperationId): Promise<T.TelemetryExportStatus> { return this.get(`/telemetry/exports/${seg(id)}`); }

  // startup
  setStartup(body: T.StartupRequest): Promise<T.OperationAccepted> { return this.put('/startup', body); }
}
