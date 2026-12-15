//! Requirements: FAIL-004, NET-005, NET-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425e5a71-feed-4a8e-9570-2542c06f1317
//!
//! Parser for the fallback dnsmasq lease file, turning it into the guest
//! contract's [`Leases`] that `FallbackDeactivate` returns to the
//! controller (which imports them into the guest, design 13.3).
//!
//! dnsmasq writes one lease per line:
//!
//! ```text
//! <expiry> <mac> <ipv4> <hostname|*> <client-id|*>      DHCPv4
//! duid <server duid>                                    DHCPv6 server
//! <expiry> <iaid> <ipv6> <hostname|*> <client duid>     DHCPv6
//! ```
//!
//! `<expiry>` is in seconds since the epoch; `0` means an infinite lease.
//! The output follows the guest contract exactly as `vop-guestd` produces
//! it from the same file (`services/opnsense/guestd/src/leases.rs`):
//! client IDs and DUIDs are lowercase hex without separators, and infinite
//! leases expire at [`NEVER`] (9999-12-31T23:59:59Z), so the guest's lease
//! renderers (which re-insert `:` every two hex digits and format the
//! expiry for the DHCP backends) receive the values they expect.
//! Each address is assigned to the protected network whose fallback
//! gateway address contains it ([`ActiveFallback::addresses`]); lines that
//! do not parse or match no protected network are skipped and counted.

use crate::fallback_profile::ActiveFallback;
use std::net::IpAddr;
use vop_contracts::guest::{Lease4, Lease6, Leases};
use vop_domain::network::MacAddr;
use vop_domain::units::UtcTimestamp;

/// Expiry used for dnsmasq's infinite leases (`0`): 9999-12-31T23:59:59Z,
/// the guest contract's [`vop_contracts::guest::LEASE_NEVER_EXPIRES`]
/// (also used by `vop-guestd`).
pub const NEVER: UtcTimestamp = vop_contracts::guest::LEASE_NEVER_EXPIRES;

fn expiry(field: &str) -> Option<UtcTimestamp> {
    match field.parse::<i64>().ok()? {
        0 => Some(NEVER),
        s if s > 0 => Some(UtcTimestamp::from_secs(s)),
        _ => None,
    }
}

fn optional(field: &str) -> Option<String> {
    (field != "*" && !field.is_empty()).then(|| field.to_owned())
}

/// The network (name, or the interface when unnamed) whose fallback
/// gateway address contains `ip`.
/// A dnsmasq client ID / DUID (`01:02:0a:…`) as the guest contract's hex
/// form (`01020a…`), as `vop-guestd` normalises it.
fn hex_id(field: &str) -> Option<String> {
    optional(field)
        .map(|c| c.replace(':', "").to_ascii_lowercase())
        .filter(|c| !c.is_empty())
}

fn network_of(st: &ActiveFallback, ip: IpAddr) -> Option<String> {
    st.addresses
        .iter()
        .find(|(_, cidr)| cidr.contains(&ip))
        .map(|(iface, _)| st.network_of(iface))
}

/// Parses a dnsmasq lease file. Returns the leases and the number of
/// skipped lines.
pub fn parse_dnsmasq_leases(text: &str, st: &ActiveFallback, now: UtcTimestamp) -> (Leases, usize) {
    let mut leases = Leases {
        collected_at: now,
        ..Leases::default()
    };
    let mut skipped = 0;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.first() == Some(&"duid") {
            continue;
        }
        let parsed = match f.as_slice() {
            [exp, id, ip, host, client] => parse_line(st, exp, id, ip, host, client, &mut leases),
            _ => None,
        };
        if parsed.is_none() {
            skipped += 1;
        }
    }
    (leases, skipped)
}

fn parse_line(
    st: &ActiveFallback,
    exp: &str,
    id: &str,
    ip: &str,
    host: &str,
    client: &str,
    out: &mut Leases,
) -> Option<()> {
    let expires_at = expiry(exp)?;
    let ip: IpAddr = ip.parse().ok()?;
    let network = network_of(st, ip)?;
    match ip {
        IpAddr::V4(ip) => out.dhcp4.push(Lease4 {
            network,
            mac: id.parse::<MacAddr>().ok()?,
            ip,
            hostname: optional(host),
            client_id: hex_id(client),
            expires_at,
        }),
        IpAddr::V6(ip) => out.dhcp6.push(Lease6 {
            network,
            duid: hex_id(client)?,
            iaid: id.parse().ok()?,
            ip,
            expires_at,
        }),
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> ActiveFallback {
        ActiveFallback {
            profile_id: "r1".into(),
            addresses: vec![
                ("br-lan".into(), "192.168.1.1/24".parse().expect("net")),
                ("br-lan".into(), "2001:db8:1::1/64".parse().expect("net")),
                ("br-lan.20".into(), "192.168.20.1/24".parse().expect("net")),
            ],
            networks: vec![("br-lan".into(), "LAN".into())],
            ..ActiveFallback::default()
        }
    }

    #[test]
    fn parses_v4_and_v6() {
        let text = "1797170400 02:00:00:00:00:20 192.168.1.120 * *\n\
                    0 02:00:00:00:00:21 192.168.1.121 laptop 01:02:00:00:00:00:21\n\
                    1797163800 02:00:00:00:00:50 192.168.20.150 bulb *\n\
                    duid 00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:01\n\
                    1797163800 305419896 2001:db8:1::50 phone 00:03:00:01:02:00:00:00:00:21\n\
                    \n";
        let (l, skipped) = parse_dnsmasq_leases(text, &state(), UtcTimestamp::from_secs(5));
        assert_eq!(skipped, 0);
        assert_eq!(l.collected_at, UtcTimestamp::from_secs(5));
        assert_eq!(l.dhcp4.len(), 3);
        assert_eq!(l.dhcp4[0].network, "LAN");
        assert_eq!(l.dhcp4[0].hostname, None);
        assert_eq!(
            l.dhcp4[0].expires_at,
            UtcTimestamp::from_secs(1_797_170_400)
        );
        assert_eq!(l.dhcp4[1].hostname.as_deref(), Some("laptop"));
        assert_eq!(l.dhcp4[1].client_id.as_deref(), Some("01020000000021"));
        assert_eq!(l.dhcp4[1].expires_at, NEVER);
        assert_eq!(
            l.dhcp4[2].network, "br-lan.20",
            "unnamed interface labels the lease"
        );
        assert_eq!(l.dhcp6.len(), 1);
        assert_eq!(l.dhcp6[0].iaid, 305_419_896);
        assert_eq!(l.dhcp6[0].duid, "00030001020000000021");
        assert_eq!(l.dhcp6[0].network, "LAN");
    }

    #[test]
    fn never_matches_guestd_sentinel() {
        // The shared contract sentinel: 9999-12-31T23:59:59Z.
        assert_eq!(NEVER, vop_contracts::guest::LEASE_NEVER_EXPIRES);
        assert_eq!(NEVER.as_millis(), 253_402_300_799_000);
        let (l, _) = parse_dnsmasq_leases(
            "0 02:00:00:00:00:21 192.168.1.121 * *",
            &state(),
            UtcTimestamp::from_secs(1),
        );
        assert_eq!(l.dhcp4[0].expires_at.as_millis() / 1000, 253_402_300_799);
    }

    #[test]
    fn ids_are_normalised_hex() {
        let text = "5 02:00:00:00:00:21 192.168.1.121 * 01:AB:CD\n\
                    5 02:00:00:00:00:22 192.168.1.122 * :\n\
                    5 9 2001:db8:1::9 * 00:03:0A:0b\n";
        let (l, skipped) = parse_dnsmasq_leases(text, &state(), UtcTimestamp::from_secs(1));
        assert_eq!(skipped, 0);
        assert_eq!(l.dhcp4[0].client_id.as_deref(), Some("01abcd"));
        assert_eq!(
            l.dhcp4[1].client_id, None,
            "a bare separator is no client id"
        );
        assert_eq!(l.dhcp6[0].duid, "00030a0b");
    }

    /// `vop-guestd`'s dnsmasq renderers (`dnsmasq_line4` / `dnsmasq_line6`
    /// in `services/opnsense/guestd/src/leases.rs`), reproduced verbatim
    /// in format: hex IDs are re-split into `:`-separated octets and the
    /// expiry is written in seconds.
    fn guestd_line4(l: &Lease4) -> String {
        let id = l
            .client_id
            .as_deref()
            .map_or_else(|| "*".to_owned(), colon_pairs);
        format!(
            "{} {} {} {} {}",
            l.expires_at.as_millis() / 1000,
            l.mac,
            l.ip,
            l.hostname.as_deref().unwrap_or("*"),
            id
        )
    }

    fn guestd_line6(l: &Lease6) -> String {
        format!(
            "{} {} {} * {}",
            l.expires_at.as_millis() / 1000,
            l.iaid,
            l.ip,
            colon_pairs(&l.duid)
        )
    }

    fn colon_pairs(hex: &str) -> String {
        hex.as_bytes()
            .chunks(2)
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect::<Vec<_>>()
            .join(":")
    }

    #[test]
    fn round_trips_through_guestd_renderer() {
        let v4 = [
            "1797170400 02:00:00:00:00:20 192.168.1.120 * *",
            "1797170400 02:00:00:00:00:21 192.168.1.121 laptop 01:02:00:00:00:00:21",
        ];
        let v6 = ["1797163800 305419896 2001:db8:1::50 * 00:03:00:01:02:00:00:00:00:21"];
        let text = format!("{}\nduid 00:01\n{}\n", v4.join("\n"), v6.join("\n"));
        let (l, skipped) = parse_dnsmasq_leases(&text, &state(), UtcTimestamp::from_secs(1));
        assert_eq!(skipped, 0);
        let got4: Vec<String> = l.dhcp4.iter().map(guestd_line4).collect();
        let got6: Vec<String> = l.dhcp6.iter().map(guestd_line6).collect();
        assert_eq!(got4, v4);
        assert_eq!(got6, v6);
        // re-parsing the rendered lines is a fixed point
        let again = format!("{}\nduid 00:01\n{}\n", got4.join("\n"), got6.join("\n"));
        let (l2, _) = parse_dnsmasq_leases(&again, &state(), UtcTimestamp::from_secs(1));
        assert_eq!(l2, l);
    }

    #[test]
    fn skips_bad_lines() {
        let text = "garbage\n\
                    -5 02:00:00:00:00:20 192.168.1.120 * *\n\
                    1 nomac 192.168.1.120 * *\n\
                    1 02:00:00:00:00:20 10.9.9.9 * *\n\
                    1 02:00:00:00:00:20 notanip * *\n\
                    1 x 2001:db8:1::5 * 00:01\n\
                    1 7 2001:db8:1::5 * *\n";
        let (l, skipped) = parse_dnsmasq_leases(text, &state(), UtcTimestamp::from_secs(1));
        assert_eq!(skipped, 7);
        assert!(l.dhcp4.is_empty() && l.dhcp6.is_empty());
    }
}
