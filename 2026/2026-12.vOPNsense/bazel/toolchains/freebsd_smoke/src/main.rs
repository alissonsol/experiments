//! Requirements: DEV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a1066c-91eb-4ffb-ad16-0c6b6ad3820a
//! FreeBSD cross-compilation smoke binary: links tokio, rusqlite (bundled SQLite,
//! C code compiled by cc-rs for FreeBSD) and ring (C/asm) so that a successful
//! build proves the whole guest toolchain path (rustc + clang + lld + sysroot).

use std::error::Error;

fn sha256_prefix(data: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    digest.as_ref()[..4].iter().map(|b| format!("{b:02x}")).collect()
}

fn sqlite_version() -> Result<String, rusqlite::Error> {
    let conn = rusqlite::Connection::open_in_memory()?;
    conn.query_row("select sqlite_version()", [], |row| row.get(0))
}

fn main() -> Result<(), Box<dyn Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let prefix = runtime.block_on(async { sha256_prefix(b"vopnsense") });
    println!("sqlite {} sha256 {prefix}", sqlite_version()?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_prefix_is_stable() {
        assert_eq!(sha256_prefix(b"abc"), "ba7816bf");
    }

    #[test]
    fn bundled_sqlite_answers() {
        assert!(sqlite_version().is_ok_and(|v| v.starts_with('3')));
    }
}
