//! Requirements: MON-001, GUI-002, PXY-003, SEC-005, AV-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b6f557-2bfb-4556-aeff-319f379cb5df
//!
//! Monitoring metric names (`MetricSample.name`, design 19 "Monitoring
//! metrics"). Producers (`vop-telemetry`, the controller) and the GUIs use
//! these constants; [`crate::ts_export`] writes them to
//! `ui/shared/src/generated/constants.ts` (`METRIC_NAMES`).
//!
//! Labels: `host.disk.*` carry `path`; `nic.*` carry `iface`.

/// Host uptime (seconds).
pub const HOST_UPTIME: &str = "host.uptime";
/// Host CPU utilisation (percent).
pub const HOST_CPU_UTIL: &str = "host.cpu.util";
/// Host memory total (bytes).
pub const HOST_MEM_TOTAL: &str = "host.mem.total";
/// Host memory used (bytes).
pub const HOST_MEM_USED: &str = "host.mem.used";
/// Host memory utilisation (percent).
pub const HOST_MEM_UTIL: &str = "host.mem.util";
/// Host disk total (bytes; label `path`).
pub const HOST_DISK_TOTAL: &str = "host.disk.total";
/// Host disk used (bytes; label `path`).
pub const HOST_DISK_USED: &str = "host.disk.used";
/// Host disk utilisation (percent; label `path`).
pub const HOST_DISK_UTIL: &str = "host.disk.util";
/// VM CPU utilisation (libvirt `domstats`).
pub const VM_CPU_UTIL: &str = "vm.cpu.util";
/// VM actual memory (libvirt balloon).
pub const VM_MEM_ACTUAL: &str = "vm.mem.actual";
/// Guest CPU utilisation.
pub const GUEST_CPU_UTIL: &str = "guest.cpu.util";
/// Guest memory utilisation.
pub const GUEST_MEM_UTIL: &str = "guest.mem.util";
/// Guest disk utilisation.
pub const GUEST_DISK_UTIL: &str = "guest.disk.util";
/// NIC received bytes (counter; label `iface`).
pub const NIC_RX_BYTES: &str = "nic.rx.bytes";
/// NIC transmitted bytes (counter; label `iface`).
pub const NIC_TX_BYTES: &str = "nic.tx.bytes";
/// NIC received packets (counter; label `iface`).
pub const NIC_RX_PACKETS: &str = "nic.rx.packets";
/// NIC transmitted packets (counter; label `iface`).
pub const NIC_TX_PACKETS: &str = "nic.tx.packets";
/// NIC receive rate (bits/s; label `iface`).
pub const NIC_RX_RATE: &str = "nic.rx.rate";
/// NIC transmit rate (bits/s; label `iface`).
pub const NIC_TX_RATE: &str = "nic.tx.rate";
/// NIC receive packet rate (label `iface`).
pub const NIC_RX_PPS: &str = "nic.rx.pps";
/// NIC transmit packet rate (label `iface`).
pub const NIC_TX_PPS: &str = "nic.tx.pps";
/// NIC errors (label `iface`).
pub const NIC_ERRORS: &str = "nic.errors";
/// NIC drops (label `iface`).
pub const NIC_DROPPED: &str = "nic.dropped";
/// NIC carrier (1/0; label `iface`).
pub const NIC_LINK_UP: &str = "nic.link.up";
/// NIC link speed (bits/s; label `iface`).
pub const NIC_LINK_SPEED: &str = "nic.link.speed";
/// pf states.
pub const FW_STATES: &str = "fw.states";
/// pf blocks.
pub const FW_BLOCKS: &str = "fw.blocks";
/// Network IDS alerts.
pub const IDS_ALERTS: &str = "ids.alerts";
/// Network IDS blocks (IPS drops).
pub const IDS_BLOCKS: &str = "ids.blocks";
/// Age of the last successful IDS rule update (seconds).
pub const IDS_RULES_AGE: &str = "ids.rules.age";
/// Payload IDS inspected transactions.
pub const PAYLOAD_IDS_INSPECTED: &str = "payload_ids.inspected";
/// Payload IDS uninspectable transactions.
pub const PAYLOAD_IDS_UNINSPECTABLE: &str = "payload_ids.uninspectable";
/// AV scans.
pub const AV_SCANS: &str = "av.scans";
/// AV detections.
pub const AV_DETECTIONS: &str = "av.detections";
/// AV incomplete scans.
pub const AV_INCOMPLETE: &str = "av.incomplete";
/// Age of the last ClamAV signature update (seconds).
pub const AV_SIGNATURES_AGE: &str = "av.signatures.age";
/// Proxy requests.
pub const PROXY_REQUESTS: &str = "proxy.requests";
/// Cache utilisation (percent).
pub const CACHE_UTIL: &str = "cache.util";

/// Every metric with its key in the generated TypeScript table
/// (`METRIC_NAMES.<key>`; the keys of `ui/shared/src/tabs/monitoring/metrics.ts`).
pub const ALL: [(&str, &str); 38] = [
    ("hostUptime", HOST_UPTIME),
    ("hostCpu", HOST_CPU_UTIL),
    ("hostMemTotal", HOST_MEM_TOTAL),
    ("hostMemUsed", HOST_MEM_USED),
    ("hostMemUtil", HOST_MEM_UTIL),
    ("hostDiskTotal", HOST_DISK_TOTAL),
    ("hostDiskUtil", HOST_DISK_UTIL),
    ("hostDiskUsed", HOST_DISK_USED),
    ("vmCpu", VM_CPU_UTIL),
    ("vmMemActual", VM_MEM_ACTUAL),
    ("guestCpu", GUEST_CPU_UTIL),
    ("guestMemUtil", GUEST_MEM_UTIL),
    ("guestDiskUtil", GUEST_DISK_UTIL),
    ("nicRxBytes", NIC_RX_BYTES),
    ("nicTxBytes", NIC_TX_BYTES),
    ("nicRxPackets", NIC_RX_PACKETS),
    ("nicTxPackets", NIC_TX_PACKETS),
    ("nicRxRate", NIC_RX_RATE),
    ("nicTxRate", NIC_TX_RATE),
    ("nicRxPps", NIC_RX_PPS),
    ("nicTxPps", NIC_TX_PPS),
    ("nicErrors", NIC_ERRORS),
    ("nicDropped", NIC_DROPPED),
    ("nicLinkUp", NIC_LINK_UP),
    ("nicLinkSpeed", NIC_LINK_SPEED),
    ("fwStates", FW_STATES),
    ("fwBlocks", FW_BLOCKS),
    ("idsAlerts", IDS_ALERTS),
    ("idsBlocks", IDS_BLOCKS),
    ("idsRulesAge", IDS_RULES_AGE),
    ("payloadInspected", PAYLOAD_IDS_INSPECTED),
    ("payloadUninspectable", PAYLOAD_IDS_UNINSPECTABLE),
    ("avScans", AV_SCANS),
    ("avDetections", AV_DETECTIONS),
    ("avIncomplete", AV_INCOMPLETE),
    ("avSignaturesAge", AV_SIGNATURES_AGE),
    ("proxyRequests", PROXY_REQUESTS),
    ("cacheUtil", CACHE_UTIL),
];

/// Label carrying the mount path of `host.disk.*`.
pub const LABEL_PATH: &str = "path";
/// Label carrying the interface of `nic.*`.
pub const LABEL_IFACE: &str = "iface";

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn names_and_keys_are_unique_and_dotted() {
        let keys: BTreeSet<&str> = ALL.iter().map(|(k, _)| *k).collect();
        let names: BTreeSet<&str> = ALL.iter().map(|(_, n)| *n).collect();
        assert_eq!(keys.len(), ALL.len());
        assert_eq!(names.len(), ALL.len());
        for (k, n) in ALL {
            assert!(k.bytes().all(|b| b.is_ascii_alphanumeric()), "{k}");
            assert!(
                n.contains('.')
                    && n.bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_'),
                "{n}"
            );
        }
    }

    #[test]
    fn telemetry_emits_its_names() {
        // vop-telemetry is the producer of host.* and nic.*; read its source
        // as text (no dependency) so a rename on either side fails here.
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../services/telemetry/src/metrics.rs"
        );
        let Ok(src) = std::fs::read_to_string(path) else {
            eprintln!("skipping: {path} not available");
            return;
        };
        for (_, n) in ALL
            .iter()
            .filter(|(_, n)| n.starts_with("host.") || n.starts_with("nic."))
        {
            assert!(
                src.contains(&format!("\"{n}\"")),
                "{n} not emitted by vop-telemetry"
            );
        }
    }
}
