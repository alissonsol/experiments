// Requirements: APP-006, GUI-002, FLT-001, PRX-008, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420cd35e-ed89-4a44-8815-70f3101b4c00
// English labels for contract enums. Labels distinguish what the
// specification requires to be distinguishable: fail-open vs fail-closed,
// alert vs blocked vs terminated, treatment kinds and direct reasons.
import type {
  Action,
  AppState,
  Availability,
  CapabilityId,
  CapStatus,
  DirectReason,
  EventCategory,
  FailurePolicy,
  FlowTreatment,
  InspectionOutcome,
  ProxyResult,
} from '../generated/index';
import { fmtBytes, humanize } from '../format';

/** Application state labels (APP-006). */
export const STATE_LABEL: Record<AppState, string> = {
  starting: 'Starting',
  checking_prerequisites: 'Checking prerequisites',
  awaiting_authorization: 'Awaiting authorization',
  installing: 'Installing',
  updating: 'Updating',
  configuration_required: 'Configuration required',
  provisioning: 'Provisioning',
  operational: 'Operational',
  degraded: 'Degraded',
  fail_open: 'Fail-open',
  fail_closed: 'Fail-closed',
  recovering: 'Recovering',
  maintenance: 'Maintenance',
  stopped: 'Stopped',
  error: 'Error',
};

/** Failure policy labels. */
export const POLICY_LABEL: Record<FailurePolicy, string> = {
  fail_closed: 'Fail-closed',
  fail_open: 'Fail-open',
};

/** Availability labels. */
export const AVAILABILITY_LABEL: Record<Availability, string> = {
  available: 'available',
  reduced: 'reduced',
  unavailable: 'unavailable',
  unknown: 'unknown',
};

/** Capability status labels. */
export const CAP_STATUS_LABEL: Record<CapStatus, string> = {
  verified: 'verified',
  degraded: 'degraded',
  failed: 'failed',
  unknown: 'unknown',
  disabled: 'disabled',
};

/** Capability labels. */
export function capabilityLabel(id: CapabilityId): string {
  const special: Partial<Record<CapabilityId, string>> = {
    routing4: 'IPv4 routing',
    routing6: 'IPv6 routing',
    nat4: 'IPv4 NAT',
    dhcp4: 'DHCPv4',
    dhcp6_ra: 'DHCPv6 / RA',
    dns: 'DNS',
    vlan: 'VLANs',
    wan: 'WAN',
    lan: 'LAN',
    ids_network: 'Network IDS/IPS',
    ids_payload: 'Payload IDS/IPS',
    tls_inspection: 'TLS inspection',
    icap: 'ICAP',
    ca_identity: 'CA identity',
    vm: 'VM',
    gui: 'GUI',
  };
  return special[id] ?? humanize(id);
}

/** Event category labels (FLT-001: distinct badges). */
export const CATEGORY_LABEL: Record<EventCategory, string> = {
  routed_ids: 'Routed IDS/IPS',
  payload_ids: 'Payload IDS/IPS',
  firewall: 'Firewall',
  malware: 'Malware',
  tls_limitation: 'TLS limitation',
  policy_exception: 'Exception',
  failure_policy: 'Failure policy',
  direct_routing: 'Direct routing',
  enrollment: 'Enrollment',
  ca: 'CA',
};

/**
 * Action label (FLT-001): a signature alert is never shown as blocked, and a
 * terminated transfer shows how many bytes had been delivered.
 */
export function actionLabel(action: Action, bytesBefore: number | null): string {
  switch (action) {
    case 'alerted':
      return 'alert';
    case 'blocked':
      return 'blocked';
    case 'terminated': {
      const b = fmtBytes(bytesBefore);
      return b === null ? 'terminated (delivered bytes unknown)' : `terminated (${b} delivered)`;
    }
    case 'allowed':
      return 'allowed';
    case 'quarantined':
      return 'quarantined';
    case 'excepted':
      return 'exception applied';
  }
}

/** Flow treatment labels (PRX-008). */
export const TREATMENT_LABEL: Record<FlowTreatment, string> = {
  transparent_interception: 'Transparent interception',
  explicit_interception: 'Explicit interception',
  approved_tunnel: 'Approved undecrypted tunnel',
  direct_route: 'Direct route',
  failure_fallback: 'Failure fallback',
};

/** Direct-routing reason labels (PRX-008). */
export function directReasonLabel(r: DirectReason | null): string | null {
  if (r === null) return null;
  switch (r.kind) {
    case 'unknown':
      return 'unknown';
    case 'pending':
      return 'pending';
    case 'opted_out':
      return 'opted out';
    case 'incompatible':
      return 'incompatible';
    case 'approved_flow_exclusion':
      return 'approved flow exclusion';
    case 'configured':
      return `configured policy: ${r.note}`;
  }
}

/** Inspection outcome labels. */
export function outcomeLabel(o: InspectionOutcome): string {
  switch (o.kind) {
    case 'clean':
      return 'clean';
    case 'malware_detected':
      return `malware: ${o.name}`;
    case 'ips_blocked':
      return `IPS blocked (sid ${o.sid} rev ${o.rev})`;
    case 'alerted':
      return `alerted (sid ${o.sid} rev ${o.rev})`;
    case 'uninspectable':
      return `not inspectable: ${o.reason}`;
    case 'limit_exceeded_known':
      return 'scan limit exceeded (known size)';
    case 'limit_exceeded_late': {
      const b = fmtBytes(o.released);
      return b === null ? 'scan limit exceeded late' : `scan limit exceeded late (${b} released)`;
    }
    case 'quarantined':
      return 'quarantined';
    case 'scan_error':
      return `incomplete scan: ${o.detail}`;
    case 'excluded':
      return `excluded (exception ${o.exception_id})`;
    case 'cached_verdict':
      return 'cached verdict';
    case 'not_applicable':
      return 'not applicable';
  }
}

/** Proxy result labels (PXY-003). */
export const RESULT_LABEL: Record<ProxyResult, string> = {
  hit: 'hit',
  miss: 'miss',
  revalidated_hit: 'revalidated hit',
  revalidated_miss: 'revalidated miss',
  excluded: 'excluded',
  rejected: 'rejected',
  incomplete: 'incomplete',
  quarantined: 'quarantined',
  tunnel: 'tunnel (not eligible)',
};

/** Tooltip of an unknown value. */
export const UNAVAILABLE_TOOLTIP = 'unavailable';
