//! Requirements: PRE-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cfd857-bde5-4abe-82b0-3565e0bd15e6
//! CVSS v3.0/v3.1 base score calculation from a vector string
//! (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → 9.8), following the
//! FIRST specification including the v3.1 `Roundup` definition. Used to
//! apply the "applicable CVSS base score ≥ 9.0 is critical" rule to sources
//! that publish vectors rather than scores (OSV).

use crate::error::{MaintenanceError, MaintenanceResult};

/// Critical threshold of PRE-004.
pub const CRITICAL_THRESHOLD: f32 = 9.0;

fn roundup(x: f64) -> f64 {
    let int_input = (x * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        int_input as f64 / 100_000.0
    } else {
        ((int_input / 10_000) + 1) as f64 / 10.0
    }
}

fn metric(vector: &str, key: &str) -> MaintenanceResult<char> {
    vector
        .split('/')
        .filter_map(|p| p.split_once(':'))
        .find(|(k, _)| *k == key)
        .and_then(|(_, v)| {
            let mut c = v.chars();
            match (c.next(), c.next()) {
                (Some(ch), None) => Some(ch),
                _ => None,
            }
        })
        .ok_or_else(|| MaintenanceError::parse("CVSS vector", format!("missing or invalid {key}")))
}

fn pick(c: char, key: &str, table: &[(char, f64)]) -> MaintenanceResult<f64> {
    table
        .iter()
        .find(|(k, _)| *k == c)
        .map(|(_, v)| *v)
        .ok_or_else(|| {
            MaintenanceError::parse("CVSS vector", format!("invalid value {c} for {key}"))
        })
}

/// Computes the CVSS v3.x base score of `vector`.
pub fn base_score_v3(vector: &str) -> MaintenanceResult<f32> {
    let vector = vector.trim();
    if !(vector.starts_with("CVSS:3.1/") || vector.starts_with("CVSS:3.0/")) {
        return Err(MaintenanceError::parse(
            "CVSS vector",
            "not a CVSS v3 vector",
        ));
    }
    let scope_changed = match metric(vector, "S")? {
        'U' => false,
        'C' => true,
        c => {
            return Err(MaintenanceError::parse(
                "CVSS vector",
                format!("invalid value {c} for S"),
            ));
        }
    };
    let av = pick(
        metric(vector, "AV")?,
        "AV",
        &[('N', 0.85), ('A', 0.62), ('L', 0.55), ('P', 0.2)],
    )?;
    let ac = pick(metric(vector, "AC")?, "AC", &[('L', 0.77), ('H', 0.44)])?;
    let pr_table: [(char, f64); 3] = if scope_changed {
        [('N', 0.85), ('L', 0.68), ('H', 0.5)]
    } else {
        [('N', 0.85), ('L', 0.62), ('H', 0.27)]
    };
    let pr = pick(metric(vector, "PR")?, "PR", &pr_table)?;
    let ui = pick(metric(vector, "UI")?, "UI", &[('N', 0.85), ('R', 0.62)])?;
    let cia = [('H', 0.56), ('L', 0.22), ('N', 0.0)];
    let c = pick(metric(vector, "C")?, "C", &cia)?;
    let i = pick(metric(vector, "I")?, "I", &cia)?;
    let a = pick(metric(vector, "A")?, "A", &cia)?;
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let exploitability = 8.22 * av * ac * pr * ui;
    let score = if impact <= 0.0 {
        0.0
    } else if scope_changed {
        roundup((1.08 * (impact + exploitability)).min(10.0))
    } else {
        roundup((impact + exploitability).min(10.0))
    };
    Ok(score as f32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_scores() {
        let cases = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
            ("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
            ("CVSS:3.1/AV:A/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:L", 4.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ];
        for (v, want) in cases {
            let got = base_score_v3(v).unwrap();
            assert!((got - want).abs() < 0.001, "{v}: got {got}, want {want}");
        }
    }

    #[test]
    fn rejects_bad_vectors() {
        for v in [
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",
            "CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:NN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ] {
            assert!(base_score_v3(v).is_err(), "{v}");
        }
    }
}
