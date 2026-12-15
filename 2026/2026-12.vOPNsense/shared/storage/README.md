<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42b747e4-2d89-40fc-a11e-6f6f6b4ed81d -->
# shared/storage (`vop-storage`)

Persistent storage for vOPNsense (design Sections 4.1 and 5).

**Requirements:** DAT-001–004 (plus CFG-001, VM-005/FAIL-006, CERT-005 helpers).

| Module | Responsibility |
|---|---|
| `runtime_root` | `RuntimeRoot::open(path, uuid)` / `initialize_new(path)`: absolute-path and location rules, local persistent filesystem check (ext4/xfs/btrfs via statfs magic; tmpfs/NFS/CIFS rejected), `.vopnsense-root` marker (never auto-recreated), layout constants, `RootPolicy::from_env()` (forbids `$HOME/git`) for the convenience constructors, re-initialization of directories left by an interrupted `initialize_new`, `health_check()` → `Ok`/`Missing`/`MarkerMismatch`/`ReadOnly`/`PermissionDenied`/`NoSpace`/`IoError` |
| `fsprobe`, `sys/` | `FsProbe` trait, `FakeFsProbe`; `sys::LinuxFsProbe` (statfs/statvfs) |
| `atomic` | temp file in same dir → fsync → rename → fsync dir; JSON/TOML helpers; stale temp sweep |
| `db` | SQLite (WAL, busy timeout, foreign keys, `synchronous=FULL`), embedded `migrations/NNNN_*.sql` applied in one exclusive transaction after an online-backup copy taken under the write lock (temp file, fsync, rename, mode 0640); typed helpers in `db::records` |
| `secrets` | `MasterKey` from `$CREDENTIALS_DIRECTORY/vopnsense-master`, HKDF-SHA256 subkeys, ChaCha20-Poly1305 sealed containers, `SecretStore` (`secrets.enc`, CBOR map), Argon2id passphrase-protected exports (floor m >= 19 MiB, t >= 2; import headers capped at 1 GiB / 8 lanes) |
| `bootstrap` | `/etc/vopnsense/install.toml` model and the project `.data/bootstrap.toml` mirror (injectable paths; the mirror validates the runtime root with `validate_root_path`) |

All timestamps in the database are INTEGER Unix milliseconds (UTC). This crate has no dependency on `vop-domain` or `vop-contracts`.

Tests are hermetic (temporary directories only). Coverage excludes `src/sys/`.
