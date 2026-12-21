//! Requirements: PRX-003, PRX-007, PRX-008, DAT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42293a8a-91ea-48c7-a1d3-b519737d6f5a
//!
//! Persistence of clients and their identity bindings in the `client` and
//! `client_binding` tables (design 5.2, 15.3).
//!
//! The `client.status` column of migration 0001 has no value for
//! `authorized_unverified`. Such a client is stored as `pending` and the
//! `reason` column carries a JSON object ([`StoredReason`]) with the
//! authorization flag, the trust-failure flag and the direct-routing
//! reason, so every [`Client`] field round-trips.

use crate::db::Db;
use crate::error::internal;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::UtcTimestamp;
use vop_domain::enrollment::{
    Client, ClientBinding, ClientKind, ClientStatus, DirectReason, ProbeResult,
};
use vop_domain::ids::ClientId;

/// Content of the `client.reason` column.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StoredReason {
    /// Status `pending` means `authorized_unverified`.
    #[serde(default)]
    pub authorized: bool,
    /// PRX-007 trust failure flag.
    #[serde(default)]
    pub trust_failed: bool,
    /// Direct-routing reason.
    #[serde(default)]
    pub reason: Option<DirectReason>,
}

fn db_err(e: rusqlite::Error) -> ApiError {
    internal(format!("client store: {e}"))
}

fn enum_text<T: Serialize>(v: &T) -> Result<String, ApiError> {
    match serde_json::to_value(v).map_err(internal)? {
        serde_json::Value::String(s) => Ok(s),
        other => Err(internal(format!("not a unit enum: {other}"))),
    }
}

fn enum_parse<T: for<'de> Deserialize<'de>>(text: &str) -> Result<T, ApiError> {
    serde_json::from_value(serde_json::Value::String(text.to_owned()))
        .map_err(|e| internal(format!("stored value {text:?}: {e}")))
}

fn status_columns(c: &Client) -> Result<(String, String), ApiError> {
    let (status, authorized) = match c.status {
        ClientStatus::Pending => ("pending", false),
        ClientStatus::AuthorizedUnverified => ("pending", true),
        ClientStatus::Active => ("active", false),
        ClientStatus::Disabled => ("disabled", false),
        ClientStatus::Direct => ("direct", false),
    };
    let reason = StoredReason {
        authorized,
        trust_failed: c.trust_failed,
        reason: c.reason.clone(),
    };
    Ok((
        status.to_owned(),
        serde_json::to_string(&reason).map_err(internal)?,
    ))
}

type ClientRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<i64>,
    Option<String>,
    i64,
    i64,
);

type BindingRow = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<i64>,
    Option<String>,
);

fn client_from_row(r: ClientRow) -> Result<Client, ApiError> {
    let (id, name, kind, status, reason, policy, ca_gen, fp, probe_at, probe_res, created, updated) =
        r;
    let stored: StoredReason = match reason.as_deref() {
        None => StoredReason::default(),
        Some(t) => serde_json::from_str(t).unwrap_or_else(|_| StoredReason {
            reason: Some(DirectReason::Configured { note: t.to_owned() }),
            ..StoredReason::default()
        }),
    };
    let status = match (status.as_str(), stored.authorized) {
        ("pending", true) => ClientStatus::AuthorizedUnverified,
        ("pending", false) => ClientStatus::Pending,
        ("active", _) => ClientStatus::Active,
        ("disabled", _) => ClientStatus::Disabled,
        ("direct", _) => ClientStatus::Direct,
        (other, _) => return Err(internal(format!("unknown client status {other:?}"))),
    };
    Ok(Client {
        id: id.parse().map_err(internal)?,
        display_name: name,
        kind: enum_parse::<ClientKind>(&kind)?,
        status,
        reason: stored.reason,
        policy_id: policy,
        ca_generation: ca_gen.and_then(|g| u32::try_from(g).ok()),
        ca_fp_sha256: fp,
        last_probe_at: probe_at.map(UtcTimestamp::from_millis),
        last_probe_result: probe_res
            .as_deref()
            .map(enum_parse::<ProbeResult>)
            .transpose()?,
        trust_failed: stored.trust_failed,
        created_at: UtcTimestamp::from_millis(created),
        updated_at: UtcTimestamp::from_millis(updated),
    })
}

fn binding_from_row(id: ClientId, r: BindingRow) -> Result<Option<ClientBinding>, ApiError> {
    let (mac, v4, duid, v6, vlan, net, verified, conflict) = r;
    let (Some(mac), Some(net)) = (mac, net) else {
        return Ok(None);
    };
    Ok(Some(ClientBinding {
        client_id: id,
        mac: mac.parse().map_err(internal)?,
        dhcp4_reservation: v4.map(|a| a.parse()).transpose().map_err(internal)?,
        duid,
        ipv6_static: v6.map(|a| a.parse()).transpose().map_err(internal)?,
        vlan_id: vlan.and_then(|v| u16::try_from(v).ok()),
        network_id: net,
        verified_at: verified.map(UtcTimestamp::from_millis),
        conflict: conflict.as_deref() == Some("1"),
    }))
}

const CLIENT_COLS: &str = "id, display_name, kind, status, reason, policy_id, ca_generation, \
     ca_fp_sha256, last_probe_at, last_probe_result, created_at, updated_at";

fn read_client(row: &rusqlite::Row<'_>) -> rusqlite::Result<ClientRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
    ))
}

fn read_binding(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<Option<BindingRow>> {
    conn.query_row(
        "SELECT mac, dhcp4_reservation, duid, ipv6_static, vlan_id, network_id, verified_at, \
         conflict FROM client_binding WHERE client_id = ?1",
        params![id],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
            ))
        },
    )
    .optional()
}

/// A client with its binding.
pub type Record = (Client, Option<ClientBinding>);

/// Every client, oldest first.
pub fn list(db: &Db) -> Result<Vec<Record>, ApiError> {
    let rows: Vec<(ClientRow, Option<BindingRow>)> = db.with(|d| {
        let conn = d.conn();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {CLIENT_COLS} FROM client ORDER BY created_at, id"
            ))
            .map_err(db_err)?;
        let clients = stmt
            .query_map([], read_client)
            .map_err(db_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(db_err)?;
        clients
            .into_iter()
            .map(|c| {
                let b = read_binding(conn, &c.0).map_err(db_err)?;
                Ok((c, b))
            })
            .collect::<Result<Vec<_>, ApiError>>()
    })?;
    rows.into_iter()
        .map(|(c, b)| {
            let client = client_from_row(c)?;
            let binding = match b {
                Some(b) => binding_from_row(client.id, b)?,
                None => None,
            };
            Ok((client, binding))
        })
        .collect()
}

/// One client.
pub fn get(db: &Db, id: ClientId) -> Result<Option<Record>, ApiError> {
    let key = id.to_string();
    let row: Option<(ClientRow, Option<BindingRow>)> = db.with(|d| {
        let conn = d.conn();
        let c = conn
            .query_row(
                &format!("SELECT {CLIENT_COLS} FROM client WHERE id = ?1"),
                params![key],
                read_client,
            )
            .optional()
            .map_err(db_err)?;
        match c {
            Some(c) => Ok(Some((c, read_binding(conn, &key).map_err(db_err)?))),
            None => Ok::<_, ApiError>(None),
        }
    })?;
    row.map(|(c, b)| {
        let client = client_from_row(c)?;
        let binding = match b {
            Some(b) => binding_from_row(client.id, b)?,
            None => None,
        };
        Ok((client, binding))
    })
    .transpose()
}

/// Inserts a client and its binding in one transaction.
pub fn insert(db: &Db, c: &Client, b: &ClientBinding) -> Result<(), ApiError> {
    insert_batch(db, [(c, b)])
}

/// Check identity ownership inside the same transaction as the inserts, so
/// concurrent authorizations and duplicates within a batch cannot race.
pub(super) fn insert_batch<'a>(
    db: &Db,
    records: impl IntoIterator<Item = (&'a Client, &'a ClientBinding)>,
) -> Result<(), ApiError> {
    db.with(|d| {
        let tx = d.conn_mut().transaction().map_err(db_err)?;
        for (c, b) in records {
            let owner: Option<String> = tx
                .query_row(
                    "SELECT client_id FROM client_binding
                     WHERE (network_id = ?1 AND mac = ?2 COLLATE NOCASE)
                        OR dhcp4_reservation = ?3 LIMIT 1",
                    params![
                        b.network_id,
                        b.mac.to_string(),
                        b.dhcp4_reservation.map(|a| a.to_string())
                    ],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if let Some(id) = owner {
                return Err(ApiError::new(
                    ApiErrorCode::Conflict,
                    format!(
                        "The MAC address on {} or IPv4 reservation is already bound to client {id}",
                        b.network_id
                    ),
                ));
            }
            let (status, reason) = status_columns(c)?;
            let kind = enum_text(&c.kind)?;
            let probe = c.last_probe_result.as_ref().map(enum_text).transpose()?;
            tx.execute(
                &format!(
                    "INSERT INTO client ({CLIENT_COLS}) VALUES \
                     (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"
                ),
                params![
                    c.id.to_string(),
                    c.display_name,
                    kind,
                    status,
                    reason,
                    c.policy_id,
                    c.ca_generation.map(i64::from),
                    c.ca_fp_sha256,
                    c.last_probe_at.map(UtcTimestamp::as_millis),
                    probe,
                    c.created_at.as_millis(),
                    c.updated_at.as_millis(),
                ],
            )
            .map_err(db_err)?;
            tx.execute(
                "INSERT INTO client_binding (client_id, mac, dhcp4_reservation, duid, ipv6_static, \
                 vlan_id, network_id, verified_at, conflict) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    c.id.to_string(),
                    b.mac.to_string(),
                    b.dhcp4_reservation.map(|a| a.to_string()),
                    b.duid,
                    b.ipv6_static.map(|a| a.to_string()),
                    b.vlan_id.map(i64::from),
                    b.network_id,
                    b.verified_at.map(UtcTimestamp::as_millis),
                    if b.conflict { "1" } else { "0" },
                ],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)
    })
}

/// Updates the client row (status, reason, probe facts).
pub fn update(db: &Db, c: &Client) -> Result<(), ApiError> {
    let (status, reason) = status_columns(c)?;
    let probe = c.last_probe_result.as_ref().map(enum_text).transpose()?;
    let n = db.with(|d| {
        d.conn()
            .execute(
                "UPDATE client SET display_name = ?2, status = ?3, reason = ?4, policy_id = ?5, \
                 ca_generation = ?6, ca_fp_sha256 = ?7, last_probe_at = ?8, \
                 last_probe_result = ?9, updated_at = ?10 WHERE id = ?1",
                params![
                    c.id.to_string(),
                    c.display_name,
                    status,
                    reason,
                    c.policy_id,
                    c.ca_generation.map(i64::from),
                    c.ca_fp_sha256,
                    c.last_probe_at.map(UtcTimestamp::as_millis),
                    probe,
                    c.updated_at.as_millis(),
                ],
            )
            .map_err(db_err)
    })?;
    if n == 0 {
        return Err(ApiError::new(
            vop_contracts::errors::ApiErrorCode::NotFound,
            format!("client {} not found", c.id),
        ));
    }
    Ok(())
}

/// Records binding verification and conflict flags.
pub fn update_binding_flags(
    db: &Db,
    id: ClientId,
    verified_at: Option<UtcTimestamp>,
    conflict: bool,
) -> Result<(), ApiError> {
    db.with(|d| {
        d.conn()
            .execute(
                "UPDATE client_binding SET verified_at = ?2, conflict = ?3 WHERE client_id = ?1",
                params![
                    id.to_string(),
                    verified_at.map(UtcTimestamp::as_millis),
                    if conflict { "1" } else { "0" },
                ],
            )
            .map(|_| ())
            .map_err(db_err)
    })
}

/// Deletes a client (its binding and addresses cascade).
pub fn delete(db: &Db, id: ClientId) -> Result<(), ApiError> {
    db.with(|d| {
        d.conn()
            .execute("DELETE FROM client WHERE id = ?1", params![id.to_string()])
            .map(|_| ())
            .map_err(db_err)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(status: ClientStatus) -> Client {
        Client {
            id: ClientId::new(),
            display_name: "laptop".into(),
            kind: ClientKind::Device,
            status,
            reason: None,
            policy_id: None,
            ca_generation: None,
            ca_fp_sha256: None,
            last_probe_at: None,
            last_probe_result: None,
            trust_failed: false,
            created_at: UtcTimestamp(1),
            updated_at: UtcTimestamp(1),
        }
    }

    fn binding(c: &Client) -> ClientBinding {
        ClientBinding {
            client_id: c.id,
            mac: "02:00:00:00:00:01".parse().expect("mac"),
            dhcp4_reservation: "192.168.1.10".parse().ok(),
            duid: Some("0001".into()),
            ipv6_static: "fd00::10".parse().ok(),
            vlan_id: Some(20),
            network_id: "LAN".into(),
            verified_at: None,
            conflict: false,
        }
    }

    #[test]
    fn every_status_round_trips() {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("c.db"), dir.path()).expect("db");
        for (suffix, s) in (10_u8..).zip([
            ClientStatus::Pending,
            ClientStatus::AuthorizedUnverified,
            ClientStatus::Active,
            ClientStatus::Disabled,
            ClientStatus::Direct,
        ]) {
            let mut c = client(s);
            let mut b = binding(&c);
            b.mac.0[5] = suffix;
            b.dhcp4_reservation = Some(std::net::Ipv4Addr::new(192, 168, 1, suffix));
            insert(&db, &c, &b).expect("insert");
            let (got, gb) = get(&db, c.id).expect("get").expect("some");
            assert_eq!(got, c);
            assert_eq!(gb.as_ref(), Some(&b));
            c.reason = Some(DirectReason::Configured { note: "x".into() });
            c.trust_failed = true;
            c.last_probe_result = Some(ProbeResult::CodeMismatch);
            c.last_probe_at = Some(UtcTimestamp(5));
            c.ca_generation = Some(2);
            c.ca_fp_sha256 = Some("ab".repeat(32));
            c.updated_at = UtcTimestamp(9);
            update(&db, &c).expect("update");
            assert_eq!(get(&db, c.id).expect("get").expect("some").0, c);
        }
        assert_eq!(list(&db).expect("list").len(), 5);
        let first = list(&db).expect("list")[0].0.id;
        update_binding_flags(&db, first, Some(UtcTimestamp(7)), true).expect("flags");
        let b = get(&db, first).expect("g").expect("s").1.expect("b");
        assert!(b.conflict && b.verified_at == Some(UtcTimestamp(7)));
        delete(&db, first).expect("delete");
        assert!(get(&db, first).expect("get").is_none());
        let missing = client(ClientStatus::Pending);
        assert_eq!(
            update(&db, &missing).expect_err("missing").code,
            ApiErrorCode::NotFound
        );
    }

    #[test]
    fn conflicting_bindings_roll_back_the_whole_batch() {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("c.db"), dir.path()).expect("db");
        let a = client(ClientStatus::AuthorizedUnverified);
        let b = client(ClientStatus::AuthorizedUnverified);
        let first = binding(&a);
        let mut second = binding(&b);
        second.mac.0[5] = 2;
        let result = insert_batch(&db, [(&a, &first), (&b, &second)]);
        assert_eq!(
            result.expect_err("duplicate IP").code,
            ApiErrorCode::Conflict
        );
        assert!(list(&db).expect("list").is_empty());

        insert(&db, &a, &first).expect("insert");
        second.dhcp4_reservation = None;
        second.mac = first.mac;
        let result = insert(&db, &b, &second);
        assert_eq!(
            result.expect_err("duplicate MAC").code,
            ApiErrorCode::Conflict
        );
        second.network_id = "IoT".into();
        insert(&db, &b, &second).expect("different network");
    }

    #[test]
    fn legacy_reason_text_and_bad_rows() {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("c.db"), dir.path()).expect("db");
        let c = client(ClientStatus::Direct);
        insert(&db, &c, &binding(&c)).expect("insert");
        db.with(|d| {
            d.conn()
                .execute(
                    "UPDATE client SET reason = 'plain text' WHERE id = ?1",
                    params![c.id.to_string()],
                )
                .expect("raw");
            d.conn()
                .execute(
                    "UPDATE client_binding SET mac = NULL WHERE client_id = ?1",
                    params![c.id.to_string()],
                )
                .expect("raw");
        });
        let (got, b) = get(&db, c.id).expect("get").expect("some");
        assert_eq!(
            got.reason,
            Some(DirectReason::Configured {
                note: "plain text".into()
            })
        );
        assert!(b.is_none());
        db.with(|d| {
            d.conn()
                .execute(
                    "UPDATE client SET reason = NULL, last_probe_result = 'bogus' WHERE id = ?1",
                    params![c.id.to_string()],
                )
                .expect("raw");
        });
        assert!(get(&db, c.id).is_err());
        assert!(list(&db).is_err());
        assert!(enum_text(&1u8).is_err());
    }
}
