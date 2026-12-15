//! Requirements: PXY-001, PXY-002, CACHE-007, AV-005, AV-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a04776-cb0a-4ba5-be0f-da87bf06280c
//!
//! Reconciliation scenario tests for the inventory engine, including
//! restart and truncated-dump handling.

use super::*;
use crate::access_log::parse_line as access;
use crate::mgr_objects::parse_stream as mgr_stream;
use crate::store_log::parse_line as store;
use crate::swap_meta::build;
use crate::verify::fakes::{FakeManager, FakeSwapFiles};
use crate::verify::{full_reconcile, identify_unknown, verify_pending};
use vop_domain::cache::{QuarantineReason, QuarantineState};

const K1: &str = "4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C";
const K2: &str = "0123456789ABCDEF0123456789ABCDEF";
const K3: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const U1: &str = "https://download.example.com/pkg/tool-1.2.3.tar.gz";
const U2: &str = "https://cdn.example.net/lib/app.js?v=3";
const U3: &str = "http://mirror.example.org/iso/os.iso";

fn t(s: i64) -> UtcTimestamp {
    UtcTimestamp::from_secs(1_765_584_000 + s)
}

fn swapout(key: &str, file: u32, size: u64, url: &str, at: i64) -> StoreLogEntry {
    store(&format!(
        "{}.000 SWAPOUT 00 {file:08X} {key}  200 1765583999 1700000000 1765590000 application/octet-stream {size}/{size} GET {url}",
        1_765_584_000 + at
    ))
    .expect("swapout")
}

fn release(key: &str, file: u32, at: i64) -> StoreLogEntry {
    store(&format!(
        "{}.000 RELEASE 00 {file:08X} {key}   ?         ?         ?         ? ?/? ?/? ? ?",
        1_765_584_000 + at
    ))
    .expect("release")
}

fn md5_bytes(k: &str) -> [u8; 16] {
    let v = hex::decode(k).expect("hex");
    let mut a = [0u8; 16];
    a.copy_from_slice(&v);
    a
}

fn swap_file(k: &str, url: &str, body: u64) -> Vec<u8> {
    let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {body}\r\n\r\n");
    let mut h = build(&md5_bytes(k), url, Some(reply.len() as u64 + body));
    h.extend_from_slice(reply.as_bytes());
    h.resize(h.len() + body as usize, b'x');
    h
}

fn dump(entries: &[(&str, u32)]) -> String {
    let mut s = String::from("HTTP/1.1 200 OK\r\n\r\n");
    for (k, f) in entries {
        s.push_str(&format!(
            "KEY {k}\n\tSTORE_OK      NOT_IN_MEMORY SWAPOUT_DONE PING_NONE\n\tVALIDATED\n\tLV:1765583999 LU:1765584000 LM:-1 EX:-1\n\t0 locks, 0 clients, 1 refs\n\tSwap Dir 0, File 0X{f:06X}\n\n"
        ));
    }
    s
}

fn verdict(url: &str, outcome: InspectionOutcome) -> ObjectVerdict {
    ObjectVerdict {
        key_hash: cache_key_hash("GET", url),
        sanitized_url: sanitize_url(url),
        origin_host: origin_host(url).unwrap_or_default(),
        filename: "tool.tar.gz".into(),
        size: Bytes(1000),
        body_sha256: "00".repeat(32),
        etag: Some("\"abc\"".into()),
        av_sig_version: "27500".into(),
        payload_rules_version: "r12".into(),
        policy_version: "p3".into(),
        outcome,
        ts: t(0),
    }
}

fn listed(inv: &Inventory, now: UtcTimestamp) -> Vec<String> {
    let mut v: Vec<String> = inv
        .query(&CacheInventoryQuery::default(), now)
        .objects
        .into_iter()
        .map(|o| o.sanitized_url)
        .collect();
    v.sort();
    v
}

fn new_inv() -> Inventory {
    Inventory::new(InventoryConfig::default(), t(-100))
}

#[test]
fn event_then_verification_then_eviction() {
    let mut inv = new_inv();
    let files = FakeSwapFiles::default();
    assert!(
        inv.apply_store(&swapout(K1, 0x1a, 1000, U1, 1), t(1))
            .is_empty()
    );
    // Pending entries are never listed as resident (PXY-001).
    assert!(listed(&inv, t(2)).is_empty());
    assert_eq!(inv.stats(t(2)).pending, 1);
    assert_eq!(inv.verification_requests()[0].swap, Some((0, 0x1a)));

    files.put(0, 0x1a, swap_file(K1, U1, 1000));
    let out = verify_pending(&mut inv, &files, t(5));
    assert_eq!(out.changes.len(), 1);
    assert_eq!(out.changes[0].kind, ChangeKind::Added);
    assert_eq!(out.changes[0].cause, ChangeCause::Verified);
    assert_eq!(out.changes[0].to_event().change, ChangeKind::Added);
    let o = inv
        .object(&cache_key_hash("GET", U1), t(6))
        .expect("object");
    assert!(o.is_verified_resident());
    assert_eq!(o.residency_verified_at, Some(t(5)));
    assert_eq!(o.size, Bytes(1000));
    assert_eq!(o.first_retrieved, t(1));
    assert_eq!(o.origin_host, "download.example.com");
    assert_eq!(o.name, "tool-1.2.3.tar.gz");
    assert_eq!(
        o.freshness,
        Freshness::Fresh {
            until: Some(UtcTimestamp::from_secs(1_765_590_000))
        }
    );
    assert!(matches!(
        o.inspection,
        InspectionOutcome::Uninspectable { .. }
    ));
    assert_eq!(listed(&inv, t(6)), vec![U1.to_owned()]);
    let s = inv.stats(t(6));
    assert_eq!(
        (s.resident_objects, s.resident_bytes, s.pending),
        (1, Bytes(1000), 0)
    );

    // Eviction by Squid.
    let ch = inv.apply_store(&release(K1, 0x1a, 10), t(10));
    assert_eq!(ch.len(), 1);
    assert!(ch[0].is_eviction());
    assert_eq!(ch[0].object.state, CacheEntryState::Unavailable);
    assert!(listed(&inv, t(11)).is_empty());
    let q = CacheInventoryQuery {
        state: Some(CacheEntryState::Unavailable),
        ..CacheInventoryQuery::default()
    };
    assert_eq!(inv.query(&q, t(11)).objects.len(), 1);
    // A stale RELEASE for an older file of a re-admitted key is ignored.
    inv.apply_store(&swapout(K1, 0x1b, 1000, U1, 12), t(12));
    assert!(inv.apply_store(&release(K1, 0x1a, 13), t(13)).is_empty());
    assert_eq!(inv.verification_requests().len(), 1);
    // Freshness becomes stale after Expires.
    files.put(0, 0x1b, swap_file(K1, U1, 1000));
    verify_pending(&mut inv, &files, t(14));
    let late = UtcTimestamp::from_secs(1_765_590_001);
    assert_eq!(
        inv.object(&cache_key_hash("GET", U1), late)
            .expect("o")
            .freshness,
        Freshness::Stale
    );
}

#[test]
fn verification_failures() {
    let mut inv = new_inv();
    let files = FakeSwapFiles::default();
    inv.apply_store(&swapout(K1, 1, 1000, U1, 1), t(1));
    inv.apply_store(&swapout(K2, 2, 50, U2, 1), t(1));
    inv.apply_store(&swapout(K3, 3, 5000, U3, 1), t(1));
    // K1: file missing. K2: slot reused by another key. K3: truncated file.
    files.put(0, 2, swap_file(K1, U1, 50));
    let mut short = build(&md5_bytes(K3), U3, None);
    short.resize(short.len() + 10, 0);
    files.put(0, 3, short);
    let out = verify_pending(&mut inv, &files, t(5));
    assert!(
        out.changes.is_empty(),
        "never-listed entries produce no visible change"
    );
    assert_eq!(inv.stats(t(5)).history, 3);
    assert!(listed(&inv, t(5)).is_empty());

    // I/O errors defer; entries without location wait for reconciliation.
    inv.apply_store(&swapout(K1, 4, 10, U1, 6), t(6));
    *files.fail.lock().expect("lock") = true;
    let out = verify_pending(&mut inv, &files, t(7));
    assert_eq!(out.deferred, 1);
    assert_eq!(inv.stats(t(7)).pending, 1);
    *files.fail.lock().expect("lock") = false;
    // Garbage in the slot is not evidence.
    files.put(0, 4, b"not a swap file".to_vec());
    verify_pending(&mut inv, &files, t(8));
    assert_eq!(inv.stats(t(8)).pending, 0);

    // Manager evidence: wrong location or not resident fails.
    inv.apply_store(&swapout(K2, 9, 10, U2, 9), t(9));
    let wrong = mgr_stream(dump(&[(K2, 10)]).as_bytes())
        .next()
        .expect("1")
        .expect("ok");
    assert!(
        inv.apply_evidence(K2, Evidence::Manager(wrong), t(10))
            .is_none()
    );
    assert_eq!(inv.stats(t(10)).pending, 0);
    assert!(
        inv.apply_evidence(K2, Evidence::Missing, t(11)).is_none(),
        "not live any more"
    );
    assert!(
        inv.apply_evidence("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", Evidence::Missing, t(11))
            .is_none()
    );
}

#[test]
fn swap_meta_size_rules() {
    let mut inv = new_inv();
    // Size unknown in the event (no memory object): header size suffices.
    let mut e = swapout(K1, 1, 0, U1, 1);
    e.real_len = None;
    inv.apply_store(&e, t(1));
    let meta = crate::swap_meta::parse(&build(&md5_bytes(K1), U1, None)).expect("meta");
    let hl = meta.header_len as u64;
    assert!(
        inv.apply_evidence(
            K1,
            Evidence::SwapFile {
                meta: meta.clone(),
                file_size: hl + 5,
                body_size: None
            },
            t(2)
        )
        .is_none()
    );
    let s = inv.stats(t(2));
    assert_eq!(
        (s.pending, s.unidentified),
        (0, 1),
        "verified, but unsized entries are not listed"
    );
    // Known size without OBJSIZE: the file must hold the body.
    let mut inv = new_inv();
    inv.apply_store(&swapout(K1, 1, 100, U1, 1), t(1));
    assert!(
        inv.apply_evidence(
            K1,
            Evidence::SwapFile {
                meta: meta.clone(),
                file_size: hl + 99,
                body_size: None
            },
            t(2)
        )
        .is_none()
    );
    assert_eq!(inv.stats(t(2)).history, 1);
    // Body size contradicting the event fails.
    let mut inv = new_inv();
    inv.apply_store(&swapout(K1, 1, 100, U1, 1), t(1));
    assert!(
        inv.apply_evidence(
            K1,
            Evidence::SwapFile {
                meta: meta.clone(),
                file_size: hl + 300,
                body_size: Some(99)
            },
            t(2)
        )
        .is_none()
    );
    assert_eq!(inv.stats(t(2)).history, 1);
    let mut inv = new_inv();
    inv.apply_store(&swapout(K1, 1, 100, U1, 1), t(1));
    let ch = inv
        .apply_evidence(
            K1,
            Evidence::SwapFile {
                meta,
                file_size: hl + 300,
                body_size: Some(100),
            },
            t(2),
        )
        .expect("verified");
    assert_eq!(ch.kind, ChangeKind::Added);
    // Unknown size and no URL: verified but not listed until identified
    // and sized (PXY-002 fields are never invented).
    let mut inv = new_inv();
    let mut e = swapout(K2, 7, 0, U2, 1);
    e.real_len = None;
    e.url = None;
    e.method = None;
    inv.apply_store(&e, t(1));
    let files = FakeSwapFiles::default();
    files.put(0, 7, build(&md5_bytes(K2), U2, None)); // no OBJSIZE: body unknown
    let out = verify_pending(&mut inv, &files, t(2));
    assert!(out.changes.is_empty());
    let s = inv.stats(t(2));
    assert_eq!((s.resident_objects, s.unidentified), (0, 1));
    // Neither a HEAD hit (empty body), nor a miss (possibly a replacing
    // representation), nor a partial response sizes the stored object.
    for l in [
        format!(
            "1765584010.000 192.168.1.2 1 - - TCP_HIT/200 300 100 HEAD \"{U2}\" text/javascript - 0 300 - bump HIER_NONE"
        ),
        format!(
            "1765584010.000 192.168.1.2 1 - - TCP_MISS/200 900 100 GET \"{U2}\" text/javascript - 555 345 - bump HIER_DIRECT"
        ),
        format!(
            "1765584010.000 192.168.1.2 1 - - TCP_HIT/206 300 100 GET \"{U2}\" text/javascript - 0 290 - bump HIER_NONE"
        ),
        format!(
            "1765584010.000 192.168.1.2 1 - - TCP_HIT_ABORTED/200 300 100 GET \"{U2}\" text/javascript - 0 290 - bump HIER_NONE"
        ),
    ] {
        assert!(matches!(
            inv.apply_access(&access(&l).expect("rec")),
            Attribution::Counted(_)
        ));
        assert_eq!(inv.stats(t(3)).resident_objects, 0, "{l}");
    }
    // Size arrives from a complete 200 GET hit in the access log
    // (body = %<st - %<sh = 900 - 123).
    let rec = access(&format!(
        "1765584010.000 192.168.1.2 1 - - TCP_HIT/200 900 100 GET \"{U2}\" text/javascript - 0 123 - bump HIER_NONE"
    ))
    .expect("rec");
    assert!(matches!(inv.apply_access(&rec), Attribution::Counted(_)));
    assert_eq!(inv.stats(t(3)).resident_objects, 1);
    assert_eq!(
        inv.object(&cache_key_hash("GET", U2), t(3))
            .expect("o")
            .size,
        Bytes(777)
    );
}

#[test]
fn full_reconciliation_drops_confirms_and_discovers() {
    let mut inv = new_inv();
    let files = FakeSwapFiles::default();
    inv.apply_store(&swapout(K1, 1, 1000, U1, 1), t(1));
    inv.apply_store(&swapout(K2, 2, 2000, U2, 1), t(1));
    files.put(0, 1, swap_file(K1, U1, 1000));
    files.put(0, 2, swap_file(K2, U2, 2000));
    verify_pending(&mut inv, &files, t(2));
    assert_eq!(listed(&inv, t(3)).len(), 2);
    assert!(inv.uncertain(t(3)), "never reconciled");
    assert!(inv.reconciliation_due(t(3)));

    // K2 vanished without a RELEASE record; K3 is resident but unknown.
    let mgr = FakeManager {
        dump: dump(&[(K1, 1), (K3, 3)]),
        fail_after: None,
        unavailable: false,
    };
    let (rep, changes) = full_reconcile(&mut inv, &mgr, t(100)).expect("reconcile");
    assert_eq!(
        (
            rep.confirmed,
            rep.dropped,
            rep.discovered,
            rep.changed_during_dump
        ),
        (1, 1, 1, 0)
    );
    let removed: Vec<_> = changes
        .iter()
        .filter(|c| c.kind == ChangeKind::Removed)
        .collect();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].cause, ChangeCause::ReconciliationDropped);
    assert!(!removed[0].is_eviction());
    assert_eq!(listed(&inv, t(101)), vec![U1.to_owned()]);
    let o = inv.object(&cache_key_hash("GET", U1), t(101)).expect("o");
    assert_eq!(o.residency_verified_at, Some(t(100)));
    assert_eq!(inv.last_reconciled(), Some(t(100)));
    assert!(!inv.uncertain(t(101)));
    assert!(!inv.reconciliation_due(t(101)));
    assert!(inv.reconciliation_due(t(100 + 15 * 60)));
    assert!(
        inv.uncertain(t(100 + 31 * 60)),
        "overdue reconciliation is uncertain"
    );

    // K3 is verified but unidentified until its swap header is read.
    assert_eq!(inv.stats(t(101)).unidentified, 1);
    let rec = access(&format!("1765584103.000 192.168.1.2 1 - - TCP_HIT/200 300 100 GET \"{U3}\" application/x-iso9660-image - 0 236 - - HIER_NONE"))
        .expect("rec");
    assert!(matches!(inv.apply_access(&rec), Attribution::Counted(_)));
    assert_eq!(
        inv.stats(t(101)).unidentified,
        1,
        "a hit for an unidentified entry sets nothing"
    );
    files.put(0, 3, swap_file(K3, U3, 64));
    let out = identify_unknown(&mut inv, &files, t(102));
    assert_eq!(out.changes.len(), 1, "{:?}", out.changes);
    assert_eq!(out.changes[0].kind, ChangeKind::Added);
    assert_eq!(inv.stats(t(102)).unidentified, 0);
    let o = inv.object(&cache_key_hash("GET", U3), t(102)).expect("o");
    assert_eq!((o.size, o.requests, o.hits), (Bytes(64), 1, 1));
    assert!(inv.identification_requests().is_empty());
}

#[test]
fn changes_during_dump_and_aborted_dumps() {
    let mut inv = new_inv();
    let files = FakeSwapFiles::default();
    inv.apply_store(&swapout(K1, 1, 10, U1, 1), t(1));
    files.put(0, 1, swap_file(K1, U1, 10));
    verify_pending(&mut inv, &files, t(2));

    // Truncated dump (squidclient failed): nothing is dropped.
    let mgr = FakeManager {
        dump: dump(&[(K2, 2)]),
        fail_after: Some(40),
        unavailable: false,
    };
    assert!(full_reconcile(&mut inv, &mgr, t(10)).is_err());
    assert_eq!(listed(&inv, t(11)).len(), 1);
    let down = FakeManager {
        dump: String::new(),
        fail_after: None,
        unavailable: true,
    };
    assert!(full_reconcile(&mut inv, &down, t(12)).is_err());

    // A SWAPOUT that lands while the dump runs is kept pending.
    let mut rec = inv.begin_reconciliation(t(20));
    for item in mgr_stream(dump(&[(K1, 1)]).as_bytes()) {
        rec.observe(item);
    }
    rec.observe(Err(crate::error::ParseError::new("mgr:objects", "bad key")));
    assert_eq!(rec.seen(), 1);
    inv.apply_store(&swapout(K2, 2, 10, U2, 21), t(21));
    // K1 released during the dump must not be resurrected by it.
    inv.apply_store(&release(K1, 1, 22), t(22));
    let (rep, _) = inv.finish_reconciliation(rec, t(25)).expect("finish");
    assert_eq!(rep.changed_during_dump, 1);
    assert_eq!(rep.parse_errors, 1);
    assert_eq!(rep.discovered, 0);
    assert_eq!(rep.confirmed, 0);
    assert!(listed(&inv, t(26)).is_empty());
    assert_eq!(inv.stats(t(26)).pending, 1);
}

#[test]
fn restart_requires_reconciliation_before_listing() {
    let mut inv = new_inv();
    let files = FakeSwapFiles::default();
    inv.apply_store(&swapout(K1, 1, 10, U1, 1), t(1));
    inv.apply_store(&swapout(K2, 2, 20, U2, 1), t(1));
    files.put(0, 1, swap_file(K1, U1, 10));
    files.put(0, 2, swap_file(K2, U2, 20));
    verify_pending(&mut inv, &files, t(2));
    inv.apply_verdict(&verdict(U1, InspectionOutcome::Clean), t(3));
    let rec = access(&format!(
        "1765584004.000 192.168.1.2 1 - - TCP_HIT/200 300 100 GET \"{U1}\" x - 0 290 - - HIER_NONE"
    ))
    .expect("r");
    inv.apply_access(&rec);
    let mgr = FakeManager {
        dump: dump(&[(K1, 1), (K2, 2)]),
        fail_after: None,
        unavailable: false,
    };
    full_reconcile(&mut inv, &mgr, t(5)).expect("ok");
    assert_eq!(listed(&inv, t(6)).len(), 2);

    // Controller restart: persisted state is imported unverified.
    let state = inv.export();
    let json = serde_json::to_string(&state).expect("ser");
    let back: InventoryState = serde_json::from_str(&json).expect("de");
    assert_eq!(back, state);
    let mut inv2 = Inventory::import(InventoryConfig::default(), back);
    assert!(
        listed(&inv2, t(7)).is_empty(),
        "no residency asserted before reconciliation"
    );
    assert!(inv2.uncertain(t(7)));
    assert_eq!(inv2.stats(t(7)).pending, 2);

    // Squid restarted meanwhile and K2 was lost.
    let mgr = FakeManager {
        dump: dump(&[(K1, 1)]),
        fail_after: None,
        unavailable: false,
    };
    let (rep, changes) = full_reconcile(&mut inv2, &mgr, t(60)).expect("ok");
    assert_eq!((rep.confirmed, rep.dropped), (1, 1));
    assert_eq!(
        changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Added)
            .count(),
        1
    );
    assert_eq!(listed(&inv2, t(61)), vec![U1.to_owned()]);
    // Counters and verdict enrichment survived the restart.
    let o = inv2.object(&cache_key_hash("GET", U1), t(61)).expect("o");
    assert_eq!((o.requests, o.hits), (1, 1));
    assert_eq!(o.inspection, InspectionOutcome::Clean);
    assert_eq!(o.name, "tool.tar.gz");
    assert_eq!(o.tracking_since, t(-100));

    // Guest restart notification on a live engine.
    let ch = inv2.require_reverification(t(70));
    assert_eq!(ch.len(), 1);
    assert_eq!(ch[0].kind, ChangeKind::Removed);
    assert_eq!(ch[0].cause, ChangeCause::AwaitingReverification);
    assert!(listed(&inv2, t(71)).is_empty());
    assert_eq!(inv2.last_reconciled(), None);
    let out = verify_pending(&mut inv2, &files, t(72));
    assert_eq!(out.changes.len(), 1);
    assert_eq!(listed(&inv2, t(73)), vec![U1.to_owned()]);
}

#[test]
fn verdict_enrichment_and_invalidation() {
    let mut inv = new_inv();
    let files = FakeSwapFiles::default();
    // Verdict before the object is known: held and applied later.
    assert!(
        inv.apply_verdict(&verdict(U1, InspectionOutcome::Clean), t(0))
            .is_none()
    );
    inv.apply_store(&swapout(K1, 1, 10, U1, 1), t(1));
    files.put(0, 1, swap_file(K1, U1, 10));
    verify_pending(&mut inv, &files, t(2));
    let o = inv.object(&cache_key_hash("GET", U1), t(3)).expect("o");
    assert_eq!(o.name, "tool.tar.gz");
    assert_eq!(o.inspection, InspectionOutcome::Clean);
    assert_eq!(
        o.verdict_versions
            .as_ref()
            .map(|v| v.av_sig_version.as_str()),
        Some("27500")
    );

    let ch = inv
        .apply_verdict(&verdict(U1, InspectionOutcome::Clean), t(4))
        .expect("updated");
    assert_eq!(
        (ch.kind, ch.cause),
        (ChangeKind::Updated, ChangeCause::Enriched)
    );
    // Malware invalidates (AV-003/AV-006: never a malicious hit).
    let ch = inv
        .apply_verdict(
            &verdict(
                U1,
                InspectionOutcome::MalwareDetected {
                    name: "Eicar".into(),
                },
            ),
            t(5),
        )
        .expect("inv");
    assert_eq!(
        (ch.kind, ch.cause),
        (ChangeKind::Removed, ChangeCause::Invalidated)
    );
    assert_eq!(ch.object.state, CacheEntryState::Invalidated);
    assert!(listed(&inv, t(6)).is_empty());
    let q = CacheInventoryQuery {
        state: Some(CacheEntryState::Invalidated),
        ..CacheInventoryQuery::default()
    };
    assert_eq!(inv.query(&q, t(6)).objects.len(), 1);
    // Verdict for a non-live entry updates silently.
    assert!(
        inv.apply_verdict(&verdict(U1, InspectionOutcome::Clean), t(7))
            .is_none()
    );
    // A verdict that supplies the missing size makes an entry listable.
    let mut inv = new_inv();
    let mut e = swapout(K2, 7, 0, U1, 1);
    e.real_len = None;
    inv.apply_store(&e, t(1));
    let meta = crate::swap_meta::parse(&build(&md5_bytes(K2), U1, None)).expect("meta");
    let hl = meta.header_len as u64;
    assert!(
        inv.apply_evidence(
            K2,
            Evidence::SwapFile {
                meta,
                file_size: hl,
                body_size: None
            },
            t(2)
        )
        .is_none()
    );
    let ch = inv
        .apply_verdict(&verdict(U1, InspectionOutcome::Clean), t(3))
        .expect("added");
    assert_eq!(
        (ch.kind, ch.cause),
        (ChangeKind::Added, ChangeCause::Enriched)
    );
    assert_eq!(ch.object.size, Bytes(1000));
    // Pending verdicts are bounded.
    let mut small = Inventory::new(
        InventoryConfig {
            pending_verdict_limit: 1,
            ..InventoryConfig::default()
        },
        t(0),
    );
    small.apply_verdict(&verdict("https://a/1", InspectionOutcome::Clean), t(0));
    small.apply_verdict(&verdict("https://a/2", InspectionOutcome::Clean), t(0));
    small.apply_store(&swapout(K2, 2, 10, "https://a/2", 1), t(1));
    let f = FakeSwapFiles::default();
    f.put(0, 2, swap_file(K2, "https://a/2", 10));
    verify_pending(&mut small, &f, t(2));
    assert!(matches!(
        small
            .object(&cache_key_hash("GET", "https://a/2"), t(3))
            .expect("o")
            .inspection,
        InspectionOutcome::Uninspectable { .. }
    ));
}

/// A malware-invalidated object still in Squid's store must never come
/// back as reusable (AV-005/AV-006, PXY-001/002), neither through a
/// reconciliation, nor after a restart, nor after history pruning.
#[test]
fn invalidated_object_still_in_store_stays_invalidated() {
    let malware = || {
        verdict(
            U1,
            InspectionOutcome::MalwareDetected {
                name: "Eicar-Test-Signature".into(),
            },
        )
    };
    let k1 = cache_key_hash("GET", U1);
    let mut inv = Inventory::new(
        InventoryConfig {
            history_limit: 1,
            ..InventoryConfig::default()
        },
        t(-100),
    );
    let files = FakeSwapFiles::default();
    inv.apply_store(&swapout(K1, 1, 10, U1, 1), t(1));
    files.put(0, 1, swap_file(K1, U1, 10));
    verify_pending(&mut inv, &files, t(2));
    let ch = inv.apply_verdict(&malware(), t(3)).expect("invalidated");
    assert_eq!(ch.kind, ChangeKind::Removed);

    // PURGE not issued (or failed): the dump still lists the object.
    let mgr = FakeManager {
        dump: dump(&[(K1, 1)]),
        fail_after: None,
        unavailable: false,
    };
    let (rep, changes) = full_reconcile(&mut inv, &mgr, t(10)).expect("ok");
    assert_eq!(rep.discovered, 0);
    assert_eq!(
        rep.invalidated_still_resident,
        vec![k1.clone()],
        "controller re-issues the PURGE"
    );
    assert!(changes.is_empty(), "{changes:?}");
    assert!(listed(&inv, t(11)).is_empty());
    let o = inv.object(&k1, t(11)).expect("o");
    assert_eq!(o.state, CacheEntryState::Invalidated);
    assert!(matches!(
        o.inspection,
        InspectionOutcome::MalwareDetected { .. }
    ));
    assert!(o.verdict_versions.is_some());

    // History pressure does not prune it while Squid holds it.
    for i in 0..3u32 {
        let k = format!("{:032X}", i + 500);
        let u = format!("https://p.example/{i}");
        inv.apply_store(&swapout(&k, i + 50, 1, &u, 12), t(12));
        inv.apply_store(&release(&k, i + 50, 13), t(13));
    }
    assert_eq!(
        inv.object(&k1, t(14)).expect("kept").state,
        CacheEntryState::Invalidated
    );

    // Controller restart: import, then reconcile with the md5 still present.
    let mut inv2 = Inventory::import(
        InventoryConfig {
            history_limit: 1,
            ..InventoryConfig::default()
        },
        inv.export(),
    );
    let (rep, _) = full_reconcile(&mut inv2, &mgr, t(20)).expect("ok");
    assert_eq!(rep.invalidated_still_resident, vec![k1.clone()]);
    assert!(listed(&inv2, t(21)).is_empty());
    assert!(matches!(
        inv2.object(&k1, t(21)).expect("o").inspection,
        InspectionOutcome::MalwareDetected { .. }
    ));

    // The PURGE lands (RELEASE): now gone and prunable.
    assert!(inv2.apply_store(&release(K1, 1, 30), t(30)).is_empty());
    assert!(
        inv2.object(&k1, t(31)).is_none(),
        "pruned once released (history limit 1)"
    );
    let empty = FakeManager {
        dump: dump(&[]),
        fail_after: None,
        unavailable: false,
    };
    let (rep, _) = full_reconcile(&mut inv2, &empty, t(40)).expect("ok");
    assert!(rep.invalidated_still_resident.is_empty());

    // Reconciliation that no longer sees it marks it released.
    let mut inv3 = Inventory::new(InventoryConfig::default(), t(-100));
    inv3.apply_store(&swapout(K1, 1, 10, U1, 1), t(1));
    verify_pending(&mut inv3, &files, t(2));
    inv3.apply_verdict(&malware(), t(3));
    let (rep, _) = full_reconcile(&mut inv3, &empty, t(10)).expect("ok");
    assert!(rep.invalidated_still_resident.is_empty());
    assert!(inv3.export().entries.iter().all(|e| e.store_released));
    // ... and if it shows up again later it is still not reusable.
    let (rep, _) = full_reconcile(&mut inv3, &mgr, t(20)).expect("ok");
    assert_eq!(rep.invalidated_still_resident, vec![k1.clone()]);
    assert!(listed(&inv3, t(21)).is_empty());

    // A malware verdict for an entry already unavailable (unconfirmed)
    // still invalidates it, so a rediscovery keeps the label.
    let mut inv4 = Inventory::new(InventoryConfig::default(), t(-100));
    inv4.apply_store(&swapout(K1, 1, 10, U1, 1), t(1));
    assert!(inv4.apply_evidence(K1, Evidence::Missing, t(2)).is_none());
    assert!(inv4.apply_verdict(&malware(), t(3)).is_none());
    let (rep, changes) = full_reconcile(&mut inv4, &mgr, t(10)).expect("ok");
    assert_eq!(
        (rep.discovered, rep.invalidated_still_resident.len()),
        (0, 1)
    );
    assert!(changes.is_empty());
    assert!(listed(&inv4, t(11)).is_empty());
}

#[test]
fn access_counters_and_stripped_urls() {
    let mut inv = new_inv();
    let files = FakeSwapFiles::default();
    inv.apply_store(&swapout(K1, 1, 10, U1, 1), t(1));
    inv.apply_store(&swapout(K2, 2, 10, U2, 1), t(1));
    files.put(0, 1, swap_file(K1, U1, 10));
    files.put(0, 2, swap_file(K2, U2, 10));
    verify_pending(&mut inv, &files, t(2));
    let line = |tag: &str, method: &str, url: &str, at: i64| {
        access(&format!(
            "{}.000 192.168.1.2 1 - - {tag} 300 100 {method} \"{url}\" x - 0 290 - - HIER_NONE",
            1_765_584_000 + at
        ))
        .expect("rec")
    };
    let k1 = cache_key_hash("GET", U1);
    assert_eq!(
        inv.apply_access(&line("TCP_MISS/200", "GET", U1, 3)),
        Attribution::Counted(k1.clone())
    );
    inv.apply_access(&line("TCP_HIT/200", "HEAD", U1, 5));
    inv.apply_access(&line("TCP_REFRESH_UNMODIFIED/200", "GET", U1, 4));
    let o = inv.object(&k1, t(6)).expect("o");
    assert_eq!((o.requests, o.hits), (3, 2));
    assert_eq!(o.last_request, Some(t(5)));
    assert_eq!(o.last_hit, Some(t(5)));
    assert_eq!(o.freshness, Freshness::Revalidated { at: t(4) });

    // Query stripped by strip_query_terms: unique base → attributed.
    let k2 = cache_key_hash("GET", U2);
    assert_eq!(
        inv.apply_access(&line(
            "TCP_HIT/200",
            "GET",
            "https://cdn.example.net/lib/app.js?",
            7
        )),
        Attribution::Counted(k2.clone())
    );
    assert_eq!(inv.object(&k2, t(8)).expect("o").hits, 1);
    // Two cached variants of the same base → ambiguous, not invented.
    inv.apply_store(
        &swapout(K3, 3, 10, "https://cdn.example.net/lib/app.js?v=4", 8),
        t(8),
    );
    assert_eq!(
        inv.apply_access(&line(
            "TCP_HIT/200",
            "GET",
            "https://cdn.example.net/lib/app.js?",
            9
        )),
        Attribution::Ambiguous
    );
    assert_eq!(inv.stats(t(9)).unattributed, 1);
    // A stripped URL with no candidate is counted under its own key.
    assert!(matches!(
        inv.apply_access(&line("TCP_MISS/200", "GET", "https://x.example/none?", 9)),
        Attribution::Counted(_)
    ));
    // Tunnels and setup records are never attributed.
    let tun = access("1765584010.000 192.168.1.2 1 198.51.100.7 443 TCP_TUNNEL/200 88000 1200 CONNECT \"bank.example.com:443\" - - 85000 2500 - splice ORIGINAL_DST").expect("t");
    assert_eq!(inv.apply_access(&tun), Attribution::Untracked);

    // Counter limit: new keys beyond it are untracked and later keys
    // start their own tracking interval.
    let mut small = Inventory::new(
        InventoryConfig {
            counter_limit: 1,
            ..InventoryConfig::default()
        },
        t(0),
    );
    assert!(matches!(
        small.apply_access(&line("TCP_MISS/200", "GET", "https://a/1", 1)),
        Attribution::Counted(_)
    ));
    assert_eq!(
        small.apply_access(&line("TCP_MISS/200", "GET", "https://a/2", 2)),
        Attribution::Untracked
    );
    let st = small.export();
    assert_eq!(st.counters.values().next().expect("c").tracking_since, t(0));
}

#[test]
fn query_search_sort_page() {
    let mut inv = new_inv();
    let files = FakeSwapFiles::default();
    let urls = [
        ("https://b.example/z.bin", 300u64),
        ("https://a.example/y.iso", 100),
        ("https://c.example/x.tar", 200),
    ];
    for (i, (u, size)) in urls.iter().enumerate() {
        let k = format!("{:032X}", i + 1);
        let f = i as u32 + 1;
        inv.apply_store(&swapout(&k, f, *size, u, i as i64), t(i as i64));
        files.put(0, f, swap_file(&k, u, *size));
    }
    verify_pending(&mut inv, &files, t(10));
    let q = |sort, dir, text: Option<&str>| CacheInventoryQuery {
        q: text.map(str::to_owned),
        sort: Some(sort),
        dir,
        ..CacheInventoryQuery::default()
    };
    let names =
        |r: CacheInventoryResponse| r.objects.into_iter().map(|o| o.name).collect::<Vec<_>>();
    assert_eq!(
        names(inv.query(&q(CacheSortKey::Size, SortDir::Asc, None), t(11))),
        vec!["y.iso", "x.tar", "z.bin"]
    );
    assert_eq!(
        names(inv.query(&q(CacheSortKey::Origin, SortDir::Desc, None), t(11))),
        vec!["x.tar", "z.bin", "y.iso"]
    );
    assert_eq!(
        names(inv.query(
            &q(CacheSortKey::Name, SortDir::Asc, Some(" A.EXAMPLE ")),
            t(11)
        )),
        vec!["y.iso"]
    );
    assert_eq!(
        names(inv.query(&q(CacheSortKey::Name, SortDir::Asc, Some("tar")), t(11))),
        vec!["x.tar"]
    );
    assert_eq!(
        names(inv.query(&q(CacheSortKey::Retrieved, SortDir::Asc, Some("")), t(11))).len(),
        3
    );
    let p1 = inv.query(
        &CacheInventoryQuery {
            limit: Some(2),
            sort: Some(CacheSortKey::Size),
            dir: SortDir::Asc,
            ..Default::default()
        },
        t(11),
    );
    assert_eq!(p1.objects.len(), 2);
    assert_eq!(p1.next_cursor.as_deref(), Some("2"));
    let p2 = inv.query(
        &CacheInventoryQuery {
            limit: Some(2),
            cursor: p1.next_cursor,
            sort: Some(CacheSortKey::Size),
            dir: SortDir::Asc,
            ..Default::default()
        },
        t(11),
    );
    assert_eq!(names(p2.clone()), vec!["z.bin"]);
    assert_eq!(p2.next_cursor, None);
    assert!(p2.uncertain);
    assert_eq!(inv.objects(t(11)).len(), 3);
    let q0 = CacheInventoryQuery {
        limit: Some(0),
        ..Default::default()
    };
    assert_eq!(
        inv.query(&q0, t(11)).objects.len(),
        1,
        "limit clamps to at least one"
    );
    let qq = CacheInventoryQuery {
        state: Some(CacheEntryState::Quarantined),
        ..Default::default()
    };
    assert!(
        inv.query(&qq, t(11)).objects.is_empty(),
        "quarantine is listed separately"
    );
}

#[test]
fn quarantine_listed_separately_and_history_pruned() {
    let mut inv = Inventory::new(
        InventoryConfig {
            history_limit: 2,
            ..InventoryConfig::default()
        },
        t(0),
    );
    let item = |n: i64| QuarantineItem {
        id: QuarantineId::new(),
        key_hash: cache_key_hash("GET", "https://ex.com/big.iso"),
        sanitized_url: "https://ex.com/big.iso".into(),
        origin_host: "ex.com".into(),
        size: Bytes(100 * n as u64),
        declared_length: Some(Bytes(100)),
        stored_at: t(n),
        reason: QuarantineReason::KnownOversize,
        state: QuarantineState::Quarantined,
        last_reinspect_at: None,
        last_outcome: None,
    };
    let a = item(1);
    let b = item(2);
    inv.apply_quarantine(a.clone());
    inv.apply_quarantine(b.clone());
    let v = inv.quarantine_view(Bytes(10_000));
    assert_eq!(
        v.items.iter().map(|i| i.id).collect::<Vec<_>>(),
        vec![b.id, a.id]
    );
    assert_eq!((v.used, v.quota), (Bytes(300), Bytes(10_000)));
    assert_eq!(inv.stats(t(3)).quarantined, 2);
    assert_eq!(inv.remove_quarantine(a.id).map(|i| i.id), Some(a.id));
    assert!(
        listed(&inv, t(3)).is_empty(),
        "quarantine never appears as resident"
    );
    assert_eq!(inv.export().quarantine.len(), 1);

    for i in 0..5u32 {
        let k = format!("{:032X}", i + 100);
        let u = format!("https://h.example/{i}?q=1");
        inv.apply_store(&swapout(&k, i + 10, 1, &u, i64::from(i)), t(i64::from(i)));
        inv.apply_store(
            &release(&k, i + 10, 20 + i64::from(i)),
            t(20 + i64::from(i)),
        );
    }
    assert_eq!(inv.stats(t(30)).history, 2);
    assert_eq!(inv.export().entries.len(), 2);
}

#[test]
fn replacement_and_swapin() {
    let mut inv = new_inv();
    let files = FakeSwapFiles::default();
    inv.apply_store(&swapout(K1, 1, 10, U1, 1), t(1));
    files.put(0, 1, swap_file(K1, U1, 10));
    verify_pending(&mut inv, &files, t(2));
    // Same key swapped out again to a new file: the old file is gone.
    let ch = inv.apply_store(&swapout(K1, 5, 12, U1, 3), t(3));
    assert_eq!(ch.len(), 1);
    assert_eq!(ch[0].kind, ChangeKind::Removed);
    assert!(listed(&inv, t(4)).is_empty());
    files.remove(0, 1);
    files.put(0, 5, swap_file(K1, U1, 12));
    verify_pending(&mut inv, &files, t(5));
    assert_eq!(
        inv.object(&cache_key_hash("GET", U1), t(6))
            .expect("o")
            .size,
        Bytes(12)
    );
    // A duplicate SWAPOUT for the same file keeps the verification.
    assert!(inv.apply_store(&swapout(K1, 5, 12, U1, 7), t(7)).is_empty());
    assert_eq!(listed(&inv, t(8)).len(), 1);

    // SWAPIN for an unknown key (after restart) becomes pending.
    let mut sw = swapout(K2, 9, 5, U2, 9);
    sw.action = StoreAction::Swapin;
    inv.apply_store(&sw, t(9));
    assert_eq!(
        inv.verification_requests()
            .iter()
            .map(|r| r.md5.as_str())
            .collect::<Vec<_>>(),
        vec![K2]
    );
    // SO_FAIL marks it unavailable; CREATE is ignored.
    let mut f = sw.clone();
    f.action = StoreAction::SoFail;
    assert!(inv.apply_store(&f, t(10)).is_empty());
    let mut c = sw;
    c.action = StoreAction::Create;
    assert!(inv.apply_store(&c, t(11)).is_empty());
    assert!(inv.verification_requests().is_empty());
    // Memory-only SWAPOUT (no swap file) is not a disk resident.
    let mut m = swapout(K3, 0, 5, U3, 12);
    m.dir = -1;
    m.file = None;
    assert!(inv.apply_store(&m, t(12)).is_empty());
    assert!(inv.purge_target(&cache_key_hash("GET", U3)).is_none());
    assert_eq!(
        inv.purge_target(&cache_key_hash("GET", U1)),
        Some(("GET".to_owned(), U1.to_owned()))
    );
}
