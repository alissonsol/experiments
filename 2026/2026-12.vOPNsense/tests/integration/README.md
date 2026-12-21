<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 4279653c-3ed2-405b-b7e5-e7c0ebde225e -->
# Integration (`vop-itest`)

Cross-component tests (design 24.1). They put the controller (`vopnsensed`
library) on its real transports and run it against controlled doubles. No
root, no network except 127.0.0.1 servers the tests start, and every path
is in a temporary directory.

| Part | What runs |
|---|---|
| hypervisor | `vop_virt` `FakeHypervisor`, borrowed from a donor `AppContext::fake_with` |
| privileged helper | the **real** `vopnsense-privileged` server on a SEQPACKET socket in the tempdir, with the controller's production `SeqpacketPrivileged` client. A modelled host (`src/hostmodel.rs`) stands in for the executor: nft, sysctl, ip, udevadm, systemd-run, systemctl and networkctl, with fault injection |
| guest agent | `FakeGuestd` (`src/guestd.rs`): axum `/v1/*` over mTLS with the provisioned management material and scripted failures. `RealGuestd` (`src/realguest.rs`): the real `vop-guestd` library with its fakes |
| kernel network (NET-004 only) | a veth pair and VLAN sub-interfaces in an unprivileged user+network namespace (`src/netns.rs`); never the host's interfaces |
| API | the controller router on a Unix socket (peer credentials), plus loopback HTTPS when requested (browser session, CSRF, Host) |
| icapd | the real `vop-icapd` with a Squid-like ICAP client, a pcap sink and a fake payload Suricata (`src/icap.rs`) |

## Scenarios (`tests/`)

| File | Scenario |
|---|---|
| `activation_rollback.rs` | activation plan; failed step ⇒ rollback in reverse order (helper journal); refused helper topology aborts before the boot guard |
| `config_conflict.rs` | two GUIs (socket and HTTPS) patch one draft ⇒ one 200, one 409; stale draft after an apply ⇒ 409 with three-way diff |
| `vm_crash_limit.rs` | VM crash ×4 in 10 min ⇒ `Error`, fail-closed kept, operator restart clears |
| `failopen_sequencing.rs` | fail-open entry (activate, then verify) and exit (deactivate, then lease import, then links up) through the real helper |
| `runtime_root_removal.rs` | root removed ⇒ capability failed, critical alarm, recovery `RuntimeStorage` (config blocked), `Error` under fail-closed; heartbeat stops ⇒ policy applied; never re-created; restore clears |
| `sse_fanout_resync.rs` | fan-out to several subscribers, kind filter, `?since=` replay, `resync` after lag and then live events |
| `auth.rs` | peercred and a configurable admin group (live lookup), OTT login (single use, socket only), 401/403 CSRF/421 Host/403 Origin, logout |
| `instance_lock.rs` | lock and abstract socket held by a child process ⇒ `prepare` exits 75; released when the holder dies |
| `no_outbound_telemetry.rs` | no socket with a non-loopback peer during activation, API, SSE and export (live loopback UDP socket in `/proc/self/net` and a synthetic external peer, works without a default route) |
| `attention_flow.rs` | long operator operation ⇒ attention item ⇒ SSE to two subscribers ⇒ browser ack ⇒ broadcast; idempotent |
| `openapi_drift.rs` | served `/api/v1/openapi.json` == `docs/api/openapi.json` == generated; documented GETs are routed |
| `guest_contract.rs` | controller `GuestLink` against the real guest agent over mTLS; foreign or missing client certificates are refused |
| `rogue_dhcp_netns.rs` | NET-004 on real kernel interfaces without root: each scenario re-executes itself in an unprivileged user+network+mount namespace (`unshare -Urnm`, `src/netns.rs`) with a veth pair `vop0` ↔ `vop1`, 802.1Q sub-interfaces `vop1.<vid>` and kernel-socket DHCPv4/DHCPv6 responders. The production `RawDhcpProber` on `vop0`: no server ⇒ complete without offers after the listen window; servers untagged and on VLAN 7 ⇒ offers with their address and MAC per segment (the DHCPv6 ADVERTISE arrives only because the prober answers the server's Neighbor Solicitation: `vop0` has IPv6 disabled); VLAN 9 quiet; missing NIC ⇒ incomplete. The controller gate through the real helper (in a private tmpfs root, because the helper refuses the overflow-uid `/`) refuses with the server addresses and the critical `rogue-dhcp-server` alarm naming the MAC, and passes and clears the alarm once the servers are gone. Skipped with the reason printed when user namespaces are disabled (`VOP_ITEST_REQUIRE_NETNS=1` fails instead) |
| `icapd_e2e.rs` | OPTIONS, clean streaming with pcap continuity and event log, IPS termination plus purge, IDS alert. The clamd scan is skipped, with the reason printed, when no clamd socket is reachable |

## Running

```sh
cargo test -p vop-itest --locked
```

`docs/api/openapi.json` is a copy of `shared/contracts/src/openapi.json`.
Refresh it whenever the contract changes, or `openapi_drift` fails.
