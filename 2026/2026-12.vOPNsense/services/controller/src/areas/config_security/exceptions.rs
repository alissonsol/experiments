//! Requirements: SEC-004, FLT-001, DAT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4210a0ea-e45f-44f4-a7ec-43fe05517357
//!
//! Policy exceptions (SEC-004, design 14.2): every exception has an
//! author, a creation time, an optional expiry and a mandatory reason, and
//! records the outcome of applying it. They are stored in the `exception`
//! table. Its `scope` column holds the scope kind (`domain`, `ip`,
//! `network`, `client`); the scope target (name, address, CIDR or client
//! id) and the control value share the `value` column as
//! `<target> <value>` (the target never contains a space).
//!
//! IDS-rule exceptions are checked against the grammar of
//! `vop-filtering` (and against the rule inventory when one exists)
//! before they are stored, so a malformed or unknown SID is refused with
//! `422` instead of being rejected later at render time.
//!
//! Only IDS-rule exceptions have a producer today. Exceptions for the
//! firewall, antivirus, HTTPS inspection and allow/block controls are
//! refused with `422` instead of being stored and silently not enforced
//! (no silent bypass); stored ones from earlier versions get the outcome
//! "not enforced" at the next delivery.

use crate::db::Db;
use crate::error::internal;
use rusqlite::{OptionalExtension, params};
use vop_contracts::api::CreateExceptionRequest;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::UtcTimestamp;
use vop_domain::ids::{ClientId, ExceptionId};
use vop_domain::policy::{ControlKind, Exception, ExceptionScope};
use vop_domain::validation::{IssueSeverity, ValidationIssue};
use vop_filtering::inventory::Inventory;

fn scope_kind(s: &ExceptionScope) -> &'static str {
    match s {
        ExceptionScope::Domain { .. } => "domain",
        ExceptionScope::Ip { .. } => "ip",
        ExceptionScope::Network { .. } => "network",
        ExceptionScope::Client { .. } => "client",
    }
}

fn scope_target(s: &ExceptionScope) -> String {
    match s {
        ExceptionScope::Domain { name } => name.clone(),
        ExceptionScope::Ip { addr } => addr.to_string(),
        ExceptionScope::Network { cidr } => cidr.to_string(),
        ExceptionScope::Client { client_id } => client_id.to_string(),
    }
}

fn parse_scope(kind: &str, target: &str) -> Option<ExceptionScope> {
    Some(match kind {
        "domain" => ExceptionScope::Domain {
            name: target.to_owned(),
        },
        "ip" => ExceptionScope::Ip {
            addr: target.parse().ok()?,
        },
        "network" => ExceptionScope::Network {
            cidr: target.parse().ok()?,
        },
        "client" => ExceptionScope::Client {
            client_id: target.parse::<ClientId>().ok()?,
        },
        _ => return None,
    })
}

/// Column text of a control.
pub fn control_text(c: ControlKind) -> &'static str {
    match c {
        ControlKind::Fw => "fw",
        ControlKind::IdsRule => "ids_rule",
        ControlKind::Av => "av",
        ControlKind::HttpsInspection => "https_inspection",
        ControlKind::Allow => "allow",
        ControlKind::Block => "block",
    }
}

fn parse_control(s: &str) -> Option<ControlKind> {
    Some(match s {
        "fw" => ControlKind::Fw,
        "ids_rule" => ControlKind::IdsRule,
        "av" => ControlKind::Av,
        "https_inspection" => ControlKind::HttpsInspection,
        "allow" => ControlKind::Allow,
        "block" => ControlKind::Block,
        _ => return None,
    })
}

fn invalid(path: &str, message: impl Into<String>) -> ApiError {
    ApiError::validation(vec![ValidationIssue {
        path: path.to_owned(),
        severity: IssueSeverity::Error,
        message: message.into(),
        req: "SEC-004".to_owned(),
    }])
}

type Row = (
    String,
    String,
    String,
    String,
    String,
    i64,
    Option<i64>,
    String,
    Option<String>,
);

fn from_row(r: Row) -> Option<Exception> {
    let (id, scope, control, value, author, created, expires, reason, outcome) = r;
    let (target, value) = value.split_once(' ')?;
    Some(Exception {
        id: id.parse().ok()?,
        scope: parse_scope(&scope, target)?,
        control: parse_control(&control)?,
        value: value.to_owned(),
        author,
        created_at: UtcTimestamp::from_millis(created),
        expires_at: expires.map(UtcTimestamp::from_millis),
        reason,
        outcome,
    })
}

const SELECT: &str = "SELECT id, scope, control, value, author, created_at, expires_at, reason, outcome FROM exception";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
    ))
}

/// Every stored exception, oldest first. Rows that cannot be decoded are
/// skipped (and logged).
pub fn list(db: &Db) -> Result<Vec<Exception>, ApiError> {
    let rows = db
        .with(|d| -> rusqlite::Result<Vec<Row>> {
            let mut st = d
                .conn()
                .prepare(&format!("{SELECT} ORDER BY created_at, id"))?;
            st.query_map([], row)?.collect()
        })
        .map_err(internal)?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            let id = r.0.clone();
            let e = from_row(r);
            if e.is_none() {
                tracing::warn!(exception = %id, "undecodable exception row skipped");
            }
            e
        })
        .collect())
}

/// One exception.
pub fn get(db: &Db, id: ExceptionId) -> Result<Option<Exception>, ApiError> {
    let r = db
        .with(|d| {
            d.conn()
                .query_row(
                    &format!("{SELECT} WHERE id = ?1"),
                    params![id.to_string()],
                    row,
                )
                .optional()
        })
        .map_err(internal)?;
    Ok(r.and_then(from_row))
}

/// Checks a request: reason and value present, a target without spaces,
/// a future expiry and, for IDS rules, the exception grammar and the SID
/// in the current inventory.
pub fn validate(
    req: &CreateExceptionRequest,
    now: UtcTimestamp,
    inv: Option<&Inventory>,
) -> Result<(), ApiError> {
    req.validate().map_err(|m| {
        invalid(
            if m.contains("reason") {
                "reason"
            } else {
                "value"
            },
            m,
        )
    })?;
    if let ExceptionScope::Domain { name } = &req.scope
        && (name.trim().is_empty() || name.contains(char::is_whitespace))
    {
        return Err(invalid(
            "scope.name",
            "a domain scope needs a domain name without spaces",
        ));
    }
    if req.control != ControlKind::IdsRule {
        return Err(invalid(
            "control",
            format!(
                "exceptions for the {} control are not enforced by this version; only ids_rule exceptions are accepted",
                control_text(req.control)
            ),
        ));
    }
    if req.expires_at.is_some_and(|e| e <= now) {
        return Err(invalid("expires_at", "the expiry must be in the future"));
    }
    let v = vop_filtering::exceptions::parse_value(req.value.trim())
        .map_err(|e| invalid("value", e.to_string()))?;
    if let Some(inv) = inv
        && inv.keys_for_sid(v.sid).is_empty()
    {
        return Err(invalid(
            "value",
            format!("sid {} is not in the rule inventory", v.sid),
        ));
    }
    Ok(())
}

/// Stores a new exception authored by `author`.
pub fn create(
    db: &Db,
    author: &str,
    req: &CreateExceptionRequest,
    now: UtcTimestamp,
) -> Result<Exception, ApiError> {
    let e = Exception {
        id: ExceptionId::new(),
        scope: req.scope.clone(),
        control: req.control,
        value: req.value.trim().to_owned(),
        author: author.to_owned(),
        created_at: now,
        expires_at: req.expires_at,
        reason: req.reason.trim().to_owned(),
        outcome: None,
    };
    insert(db, &e)?;
    Ok(e)
}

/// Inserts an exception as given.
pub fn insert(db: &Db, e: &Exception) -> Result<(), ApiError> {
    let value = format!("{} {}", scope_target(&e.scope), e.value);
    db.with(|d| {
        d.conn().execute(
            "INSERT INTO exception (id, scope, control, value, author, created_at, expires_at, reason, outcome)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                e.id.to_string(),
                scope_kind(&e.scope),
                control_text(e.control),
                value,
                e.author,
                e.created_at.0,
                e.expires_at.map(|t| t.0),
                e.reason,
                e.outcome,
            ],
        )
    })
    .map_err(internal)?;
    Ok(())
}

/// Deletes an exception; `NotFound` if it does not exist.
pub fn delete(db: &Db, id: ExceptionId) -> Result<(), ApiError> {
    let n = db
        .with(|d| {
            d.conn().execute(
                "DELETE FROM exception WHERE id = ?1",
                params![id.to_string()],
            )
        })
        .map_err(internal)?;
    if n == 0 {
        return Err(ApiError::new(
            ApiErrorCode::NotFound,
            format!("exception {id} not found"),
        ));
    }
    Ok(())
}

/// Records the outcome of applying an exception (SEC-004).
pub fn set_outcome(db: &Db, id: &str, outcome: &str) -> Result<(), ApiError> {
    db.with(|d| {
        d.conn().execute(
            "UPDATE exception SET outcome = ?1 WHERE id = ?2",
            params![outcome, id],
        )
    })
    .map(|_| ())
    .map_err(internal)
}

/// Number of exceptions in force at `now`.
pub fn active_count(list: &[Exception], now: UtcTimestamp) -> u32 {
    u32::try_from(list.iter().filter(|e| e.is_active(now)).count()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn db() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("t.db"), dir.path()).expect("db");
        (dir, db)
    }

    fn req(scope: ExceptionScope, control: ControlKind, value: &str) -> CreateExceptionRequest {
        CreateExceptionRequest {
            scope,
            control,
            value: value.into(),
            expires_at: None,
            reason: "false positive on the printer".into(),
        }
    }

    #[test]
    fn round_trips_every_scope_and_control() {
        let (_d, db) = db();
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        let addr: IpAddr = "192.168.1.20".parse().expect("ip");
        let scopes = [
            ExceptionScope::Domain {
                name: "example.org".into(),
            },
            ExceptionScope::Ip { addr },
            ExceptionScope::Network {
                cidr: "10.0.0.0/8".parse().expect("net"),
            },
            ExceptionScope::Client {
                client_id: ClientId::new(),
            },
        ];
        let controls = [
            ControlKind::Fw,
            ControlKind::IdsRule,
            ControlKind::Av,
            ControlKind::HttpsInspection,
            ControlKind::Allow,
            ControlKind::Block,
        ];
        let mut made = Vec::new();
        for (i, s) in scopes.iter().enumerate() {
            let c = controls[i % controls.len()];
            made.push(
                create(
                    &db,
                    "operator",
                    &req(s.clone(), c, "sid:1 extra words"),
                    now,
                )
                .expect("create"),
            );
        }
        for c in controls {
            assert_eq!(parse_control(control_text(c)), Some(c));
        }
        let all = list(&db).expect("list");
        assert_eq!(all.len(), 4);
        assert_eq!(all[1].value, "sid:1 extra words");
        assert_eq!(get(&db, made[2].id).expect("get"), Some(made[2].clone()));
        set_outcome(&db, &made[0].id.to_string(), "applied").expect("outcome");
        assert_eq!(
            get(&db, made[0].id)
                .expect("get")
                .and_then(|e| e.outcome)
                .as_deref(),
            Some("applied")
        );
        delete(&db, made[0].id).expect("delete");
        assert_eq!(
            delete(&db, made[0].id).expect_err("gone").code,
            ApiErrorCode::NotFound
        );
        assert_eq!(active_count(&list(&db).expect("list"), now), 3);
        // An undecodable row is skipped.
        db.with(|d| {
            d.conn().execute(
                "INSERT INTO exception (id, scope, control, value, author, created_at, reason) VALUES ('x','ip','fw','nospace','a',1,'r')",
                [],
            )
        })
        .expect("raw");
        assert_eq!(list(&db).expect("list").len(), 3);
        assert!(parse_scope("ip", "not-an-ip").is_none());
        assert!(parse_scope("bogus", "x").is_none());
        assert!(parse_control("bogus").is_none());
    }

    #[test]
    fn validation() {
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        let net = ExceptionScope::Network {
            cidr: "0.0.0.0/0".parse().expect("net"),
        };
        let ok = req(net.clone(), ControlKind::IdsRule, "disable:sid:2100498");
        validate(&ok, now, None).expect("ok");
        let mut r = ok.clone();
        r.reason = " ".into();
        assert_eq!(
            validate(&r, now, None).expect_err("reason").code,
            ApiErrorCode::ValidationFailed
        );
        let mut r = ok.clone();
        r.value = String::new();
        assert!(validate(&r, now, None).is_err());
        let mut r = ok.clone();
        r.expires_at = Some(now);
        assert!(validate(&r, now, None).is_err());
        let r = req(
            ExceptionScope::Domain { name: "a b".into() },
            ControlKind::Av,
            "x",
        );
        assert!(validate(&r, now, None).is_err());
        let r = req(net.clone(), ControlKind::IdsRule, "sid:notanumber");
        assert!(validate(&r, now, None).is_err());
        let inv = Inventory::build(Vec::new(), now);
        assert!(validate(&ok, now, Some(&inv)).is_err());
        for c in [
            ControlKind::Fw,
            ControlKind::Av,
            ControlKind::HttpsInspection,
            ControlKind::Allow,
            ControlKind::Block,
        ] {
            let e = validate(&req(net.clone(), c, "x"), now, None).expect_err("not enforced");
            assert_eq!(e.code, ApiErrorCode::ValidationFailed);
            assert!(
                e.issues
                    .iter()
                    .any(|i| i.path == "control" && i.message.contains(control_text(c))),
                "{e:?}"
            );
        }
    }
}
