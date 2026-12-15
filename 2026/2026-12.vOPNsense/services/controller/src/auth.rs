//! Requirements: GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cedfe3-e7ee-4f0e-991e-02ba9b5d6095
//!
//! Administrative access control (design 7.1, 7.2, D08):
//!
//! * Unix socket: the peer's `SO_PEERCRED` uid must currently belong to
//!   the admin group (`vopnsense-admin`), looked up live for every
//!   connection. In setup mode the controller's own uid is also allowed.
//! * Loopback HTTPS: a one-time login token (256-bit, hex, 60 s, single
//!   use, only hashes kept) minted over the Unix socket is exchanged for a
//!   session cookie. Redemption is bound to the uid the token was issued
//!   to: the uid owning the loopback TCP peer socket (kernel socket table)
//!   must match, so a token observed by another local user is useless. The
//!   result is a session cookie (`vop_session`, HttpOnly, Secure, SameSite=Strict,
//!   12 h idle / 7 d absolute, bound to the uid; group membership
//!   re-checked every 60 s). Mutations need the double-submit CSRF token
//!   (`X-Vop-CSRF` equal to the session's token). `Host` must be the exact
//!   loopback origin and `Origin`, when present, must match it.
//!
//! The middleware in [`crate::api`] calls [`AuthService::authenticate`];
//! everything here is pure logic over the [`Accounts`] trait and the
//! clock, so it is fully unit-tested.

use crate::clock::Clock;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use vop_contracts::api::{
    LOGIN_TOKEN_TTL_MS, SESSION_ABSOLUTE_MS, SESSION_COOKIE, SESSION_IDLE_MS, SESSION_RECHECK_MS,
    SessionInfo,
};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::UtcTimestamp;
use vop_domain::ids::Actor;

/// Name of the readable CSRF cookie (double submit).
pub const CSRF_COOKIE: &str = "vop_csrf";
/// Default loopback HTTPS port.
pub const DEFAULT_HTTPS_PORT: u16 = 47443;

/// Account database and loopback peer identification (live lookups;
/// [`crate::sys::accounts`] in production).
pub trait Accounts: Send + Sync + std::fmt::Debug {
    /// uid owning the loopback TCP client socket of the connection
    /// `peer` -> `local` (`local` is the controller's listening side), or
    /// `None` when it cannot be determined.
    fn tcp_peer_uid(&self, local: SocketAddr, peer: SocketAddr) -> Option<u32>;
    /// User name of `uid`.
    fn user_name(&self, uid: u32) -> Option<String>;
    /// True when `uid` is currently a member of `group`.
    fn in_group(&self, uid: u32, group: &str) -> bool;
    /// Numeric id of `group`.
    fn group_gid(&self, group: &str) -> Option<u32>;
}

/// In-memory account database for tests.
///
/// Loopback peers are identified like production (the kernel socket table,
/// read only) unless [`FakeAccounts::pin_tcp_peer_uid`] fixes the answer.
#[derive(Debug, Default)]
pub struct FakeAccounts {
    users: Mutex<HashMap<u32, (String, Vec<String>)>>,
    tcp_peer: Mutex<Option<Option<u32>>>,
}

impl FakeAccounts {
    /// Empty database.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a user with its groups.
    pub fn add_user(&self, uid: u32, name: &str, groups: &[&str]) {
        self.users.lock().insert(
            uid,
            (
                name.to_owned(),
                groups.iter().map(|g| (*g).to_owned()).collect(),
            ),
        );
    }

    /// Fixes the answer of [`Accounts::tcp_peer_uid`] for every connection
    /// (for requests built in memory, whose addresses are not real sockets).
    pub fn pin_tcp_peer_uid(&self, uid: Option<u32>) {
        *self.tcp_peer.lock() = Some(uid);
    }

    /// Replaces the groups of `uid`.
    pub fn set_groups(&self, uid: u32, groups: &[&str]) {
        if let Some(u) = self.users.lock().get_mut(&uid) {
            u.1 = groups.iter().map(|g| (*g).to_owned()).collect();
        }
    }
}

impl Accounts for FakeAccounts {
    fn tcp_peer_uid(&self, local: SocketAddr, peer: SocketAddr) -> Option<u32> {
        match *self.tcp_peer.lock() {
            Some(pinned) => pinned,
            None => crate::sys::accounts::proc_tcp_peer_uid(local, peer),
        }
    }
    fn user_name(&self, uid: u32) -> Option<String> {
        self.users.lock().get(&uid).map(|u| u.0.clone())
    }
    fn in_group(&self, uid: u32, group: &str) -> bool {
        self.users
            .lock()
            .get(&uid)
            .is_some_and(|u| u.1.iter().any(|g| g == group))
    }
    fn group_gid(&self, group: &str) -> Option<u32> {
        let found = self
            .users
            .lock()
            .values()
            .any(|u| u.1.iter().any(|g| g == group));
        found.then_some(4242)
    }
}

/// Parses one `/proc/net/tcp{,6}` address (`0100007F:B953`): the address
/// words are in host byte order, the port is plain hex.
fn parse_proc_addr(field: &str) -> Option<SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let (addr, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |hex: &str| u32::from_str_radix(hex, 16).ok().map(u32::to_ne_bytes);
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(addr)?)),
        32 => {
            let mut b = [0u8; 16];
            for (i, chunk) in b.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                *chunk = word(addr.get(i * 8..i * 8 + 8)?)?;
            }
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

fn same_endpoint(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port() && a.ip().to_canonical() == b.ip().to_canonical()
}

/// Finds the uid owning the established client socket `peer` -> `local`
/// in the text of `/proc/net/tcp` / `/proc/net/tcp6` tables.
pub fn tcp_owner_uid(tables: &[&str], local: SocketAddr, peer: SocketAddr) -> Option<u32> {
    const ESTABLISHED: &str = "01";
    tables
        .iter()
        .flat_map(|t| t.lines().skip(1))
        .find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (l, r, st, uid) = (f.get(1)?, f.get(2)?, f.get(3)?, f.get(7)?);
            (*st == ESTABLISHED
                && same_endpoint(parse_proc_addr(l)?, peer)
                && same_endpoint(parse_proc_addr(r)?, local))
            .then(|| uid.parse().ok())
            .flatten()
        })
}

/// How a connection reached the controller (inserted per connection by
/// [`crate::server`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnInfo {
    /// Unix socket with the peer's credentials.
    Uds {
        /// Peer uid.
        uid: u32,
        /// Peer gid.
        gid: u32,
        /// Peer pid, if known.
        pid: Option<i32>,
    },
    /// Loopback HTTPS.
    Tcp {
        /// Local (listening) address.
        local: SocketAddr,
        /// Peer address.
        peer: SocketAddr,
    },
}

/// Access-control settings.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Admin group name.
    pub admin_group: String,
    /// Setup mode: the controller's own uid is also an administrator.
    pub setup_mode: bool,
    /// The controller's own uid.
    pub own_uid: u32,
    /// Loopback HTTPS port (for the `Host` / `Origin` check).
    pub https_port: u16,
}

/// How a request was authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    /// Unix socket peer credentials.
    Socket,
    /// Browser session.
    Session,
}

/// An authenticated request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// The operator.
    pub actor: Actor,
    /// How.
    pub via: Via,
}

#[derive(Debug, Clone)]
struct LoginToken {
    uid: u32,
    expires_at: UtcTimestamp,
}

#[derive(Debug, Clone)]
struct Session {
    uid: u32,
    user: String,
    csrf: String,
    created_at: UtcTimestamp,
    last_seen: UtcTimestamp,
    last_check: UtcTimestamp,
    /// Cancelled when the session ends (logout, expiry, lost membership),
    /// which ends its open event streams.
    revoked: CancellationToken,
}

/// A freshly minted login token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedLoginToken {
    /// The token (hex); shown once.
    pub token: String,
    /// Expiry.
    pub expires_at: UtcTimestamp,
}

/// A session created by login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSession {
    /// Session cookie value (secret).
    pub cookie_value: String,
    /// Session description (CSRF token included).
    pub info: SessionInfo,
}

fn random_hex() -> String {
    use rand::Rng;
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Constant-time string comparison.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn unauthenticated() -> ApiError {
    ApiError::new(ApiErrorCode::Unauthenticated, "authentication required")
}

/// Reads a cookie from a `Cookie` header value.
pub fn cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.split(';').find_map(|part| {
        let (k, v) = part.trim().split_once('=')?;
        (k == name).then_some(v)
    })
}

/// `Set-Cookie` values for a new session (session + readable CSRF).
pub fn session_cookies(s: &NewSession) -> [String; 2] {
    let max_age = SESSION_ABSOLUTE_MS / 1000;
    [
        format!(
            "{SESSION_COOKIE}={}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={max_age}",
            s.cookie_value
        ),
        format!(
            "{CSRF_COOKIE}={}; Path=/; Secure; SameSite=Strict; Max-Age={max_age}",
            s.info.csrf_token
        ),
    ]
}

/// `Set-Cookie` values that clear both cookies.
pub fn clear_cookies() -> [String; 2] {
    [
        format!("{SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"),
        format!("{CSRF_COOKIE}=; Path=/; Secure; SameSite=Strict; Max-Age=0"),
    ]
}

/// The access-control service.
#[derive(Debug)]
pub struct AuthService {
    cfg: AuthConfig,
    accounts: Arc<dyn Accounts>,
    clock: Arc<dyn Clock>,
    admin_cert_fp: Mutex<String>,
    tokens: Mutex<HashMap<[u8; 32], LoginToken>>,
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    stream_check: Mutex<std::time::Duration>,
}

impl AuthService {
    /// Creates the service.
    pub fn new(
        cfg: AuthConfig,
        accounts: Arc<dyn Accounts>,
        clock: Arc<dyn Clock>,
        admin_cert_fp: String,
    ) -> Self {
        AuthService {
            cfg,
            accounts,
            clock,
            admin_cert_fp: Mutex::new(admin_cert_fp),
            tokens: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            stream_check: Mutex::new(std::time::Duration::from_millis(
                SESSION_RECHECK_MS.unsigned_abs(),
            )),
        }
    }

    /// How often open event streams re-validate their session (default:
    /// the membership re-check interval, 60 s).
    pub fn stream_check_interval(&self) -> std::time::Duration {
        *self.stream_check.lock()
    }

    /// Changes [`AuthService::stream_check_interval`] (tests, tuning).
    pub fn set_stream_check_interval(&self, every: std::time::Duration) {
        *self.stream_check.lock() = every;
    }

    /// Settings.
    pub fn config(&self) -> &AuthConfig {
        &self.cfg
    }

    /// Fingerprint of the admin server certificate (grouped hex).
    pub fn admin_cert_fp(&self) -> String {
        self.admin_cert_fp.lock().clone()
    }

    /// Replaces the fingerprint after a server certificate reissue.
    pub fn set_admin_cert_fp(&self, fp: String) {
        *self.admin_cert_fp.lock() = fp;
    }

    fn is_admin(&self, uid: u32) -> bool {
        (self.cfg.setup_mode && uid == self.cfg.own_uid)
            || self.accounts.in_group(uid, &self.cfg.admin_group)
    }

    fn actor(&self, uid: u32) -> Actor {
        Actor {
            uid,
            user: self
                .accounts
                .user_name(uid)
                .unwrap_or_else(|| format!("uid{uid}")),
        }
    }

    /// Authorizes a Unix-socket peer (live group lookup).
    pub fn authorize_peer(&self, uid: u32) -> Result<Actor, ApiError> {
        if self.is_admin(uid) {
            Ok(self.actor(uid))
        } else {
            Err(ApiError::new(
                ApiErrorCode::Forbidden,
                format!("not a member of {}", self.cfg.admin_group),
            ))
        }
    }

    /// Mints a one-time login token for `actor` (socket peers only).
    pub fn issue_login_token(&self, actor: &Actor) -> IssuedLoginToken {
        let now = self.clock.now();
        let token = random_hex();
        let expires_at = now.plus_millis(LOGIN_TOKEN_TTL_MS);
        let mut tokens = self.tokens.lock();
        tokens.retain(|_, t| t.expires_at > now);
        tokens.insert(
            digest(&token),
            LoginToken {
                uid: actor.uid,
                expires_at,
            },
        );
        IssuedLoginToken { token, expires_at }
    }

    fn info(&self, s: &Session) -> SessionInfo {
        SessionInfo {
            user: s.user.clone(),
            uid: s.uid,
            csrf_token: s.csrf.clone(),
            expires_at: s.created_at.plus_millis(SESSION_ABSOLUTE_MS),
            admin_cert_fp_sha256: self.admin_cert_fp(),
        }
    }

    /// Exchanges a login token for a session (single use, 60 s, the
    /// account must still be an administrator). `conn` is the loopback
    /// connection (`local`, `peer`): the uid owning the peer socket must be
    /// the uid the token was issued to (design 20.1). A token presented by
    /// another uid is refused and stays redeemable by its owner.
    pub fn login(
        &self,
        token: &str,
        (local, peer): (SocketAddr, SocketAddr),
    ) -> Result<NewSession, ApiError> {
        let now = self.clock.now();
        let peer_uid = self.accounts.tcp_peer_uid(local, peer);
        let key = digest(token);
        let t = {
            let mut tokens = self.tokens.lock();
            let owner = tokens.get(&key).ok_or_else(unauthenticated)?.uid;
            if peer_uid != Some(owner) {
                tracing::warn!(
                    %peer,
                    peer_uid = ?peer_uid,
                    "login token presented by a connection of another user; refused"
                );
                return Err(unauthenticated());
            }
            tokens.remove(&key).ok_or_else(unauthenticated)?
        };
        if t.expires_at <= now || !self.is_admin(t.uid) {
            return Err(unauthenticated());
        }
        let actor = self.actor(t.uid);
        let session = Session {
            uid: actor.uid,
            user: actor.user,
            csrf: random_hex(),
            created_at: now,
            last_seen: now,
            last_check: now,
            revoked: CancellationToken::new(),
        };
        let cookie_value = random_hex();
        let info = self.info(&session);
        let mut sessions = self.sessions.lock();
        Self::prune(&mut sessions, now);
        sessions.insert(digest(&cookie_value), session);
        Ok(NewSession { cookie_value, info })
    }

    fn alive(s: &Session, now: UtcTimestamp) -> bool {
        now.millis_since(s.created_at) < SESSION_ABSOLUTE_MS
            && now.millis_since(s.last_seen) < SESSION_IDLE_MS
    }

    fn prune(sessions: &mut HashMap<[u8; 32], Session>, now: UtcTimestamp) {
        sessions.retain(|_, s| {
            let keep = Self::alive(s, now);
            if !keep {
                s.revoked.cancel();
            }
            keep
        });
    }

    fn end(sessions: &mut HashMap<[u8; 32], Session>, key: &[u8; 32]) {
        if let Some(s) = sessions.remove(key) {
            s.revoked.cancel();
        }
    }

    /// Checks expiry, idle timeout and (every 60 s) group membership of
    /// the session under `key`; ends it on failure. `touch` records
    /// activity (requests do, background stream checks do not).
    fn check(
        &self,
        sessions: &mut HashMap<[u8; 32], Session>,
        key: &[u8; 32],
        touch: bool,
    ) -> Option<Session> {
        let now = self.clock.now();
        let s = sessions.get_mut(key)?;
        if !Self::alive(s, now) {
            Self::end(sessions, key);
            return None;
        }
        if now.millis_since(s.last_check) >= SESSION_RECHECK_MS {
            if !self.is_admin(s.uid) {
                Self::end(sessions, key);
                return None;
            }
            s.last_check = now;
        }
        if touch {
            s.last_seen = now;
        }
        Some(s.clone())
    }

    /// Validates a session cookie: expiry, idle timeout and (every 60 s)
    /// group membership. Returns the actor and the session's CSRF token.
    pub fn session(&self, cookie: &str) -> Result<(Actor, SessionInfo), ApiError> {
        let key = digest(cookie);
        let s = self
            .check(&mut self.sessions.lock(), &key, true)
            .ok_or_else(unauthenticated)?;
        Ok((
            Actor {
                uid: s.uid,
                user: s.user.clone(),
            },
            self.info(&s),
        ))
    }

    /// Re-validates a session without recording activity (used by open
    /// event streams); false once it has ended.
    pub fn revalidate(&self, cookie: &str) -> bool {
        self.check(&mut self.sessions.lock(), &digest(cookie), false)
            .is_some()
    }

    /// A token cancelled when the session ends (`None` if it is unknown).
    pub fn session_revoked(&self, cookie: &str) -> Option<CancellationToken> {
        self.sessions
            .lock()
            .get(&digest(cookie))
            .map(|s| s.revoked.clone())
    }

    /// Ends a session (unknown cookies are ignored).
    pub fn logout(&self, cookie: &str) {
        Self::end(&mut self.sessions.lock(), &digest(cookie));
    }

    /// The exact `Host` values accepted on loopback HTTPS.
    pub fn allowed_hosts(&self) -> [String; 2] {
        let p = self.cfg.https_port;
        [format!("127.0.0.1:{p}"), format!("[::1]:{p}")]
    }

    /// Checks `Host` and `Origin` of a loopback HTTPS request.
    pub fn check_origin(&self, host: Option<&str>, origin: Option<&str>) -> Result<(), ApiError> {
        let allowed = self.allowed_hosts();
        let Some(host) = host.filter(|h| allowed.iter().any(|a| a == h)) else {
            return Err(ApiError::new(
                ApiErrorCode::InvalidHost,
                "unexpected Host header",
            ));
        };
        if let Some(o) = origin
            && o != format!("https://{host}")
        {
            return Err(ApiError::new(
                ApiErrorCode::Forbidden,
                "cross-origin request refused",
            ));
        }
        Ok(())
    }

    /// Checks the double-submit CSRF token of a mutation.
    pub fn check_csrf(&self, session: &SessionInfo, header: Option<&str>) -> Result<(), ApiError> {
        match header {
            Some(h) if ct_eq(h, &session.csrf_token) => Ok(()),
            _ => Err(ApiError::new(
                ApiErrorCode::CsrfFailed,
                "missing or wrong CSRF token",
            )),
        }
    }

    /// Number of live sessions (diagnostics, tests).
    pub fn session_count(&self) -> usize {
        self.sessions.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    const CONN: (SocketAddr, SocketAddr) = (
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 47443),
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 50000),
    );

    fn svc(setup: bool) -> (AuthService, Arc<FakeAccounts>, Arc<ManualClock>) {
        let accounts = Arc::new(FakeAccounts::new());
        accounts.pin_tcp_peer_uid(Some(1000));
        accounts.add_user(1000, "alice", &["vopnsense-admin"]);
        accounts.add_user(1001, "bob", &["users"]);
        let clock = Arc::new(ManualClock::new(UtcTimestamp::from_millis(
            1_765_000_000_000,
        )));
        let s = AuthService::new(
            AuthConfig {
                admin_group: "vopnsense-admin".into(),
                setup_mode: setup,
                own_uid: 1001,
                https_port: 47443,
            },
            accounts.clone(),
            clock.clone(),
            "AA:BB".into(),
        );
        (s, accounts, clock)
    }

    #[test]
    fn peers_are_authorized_by_live_group_membership() {
        let (s, accounts, _) = svc(false);
        assert_eq!(s.authorize_peer(1000).expect("alice").user, "alice");
        assert_eq!(
            s.authorize_peer(1001).expect_err("bob").code,
            ApiErrorCode::Forbidden
        );
        assert_eq!(
            s.authorize_peer(5).expect_err("unknown").code,
            ApiErrorCode::Forbidden
        );
        accounts.set_groups(1000, &[]);
        assert!(
            s.authorize_peer(1000).is_err(),
            "removal takes effect at once"
        );
        accounts.set_groups(1001, &["vopnsense-admin"]);
        assert!(s.authorize_peer(1001).is_ok());
        let (setup, _, _) = svc(true);
        assert_eq!(
            setup.authorize_peer(1001).expect("own uid in setup").user,
            "bob"
        );
        assert_eq!(accounts.group_gid("vopnsense-admin"), Some(4242));
        assert_eq!(accounts.group_gid("nope"), None);
        assert_eq!(s.config().https_port, 47443);
    }

    #[test]
    fn login_tokens_are_single_use_and_expire() {
        let (s, _, clock) = svc(false);
        let alice = s.authorize_peer(1000).expect("alice");
        let t = s.issue_login_token(&alice);
        assert_eq!(t.token.len(), 64);
        let session = s.login(&t.token, CONN).expect("login");
        assert_eq!(session.info.user, "alice");
        assert_eq!(session.info.admin_cert_fp_sha256, "AA:BB");
        assert_eq!(
            s.login(&t.token, CONN).expect_err("reuse").code,
            ApiErrorCode::Unauthenticated
        );
        let t2 = s.issue_login_token(&alice);
        clock.advance_ms(LOGIN_TOKEN_TTL_MS);
        assert!(s.login(&t2.token, CONN).is_err(), "expired");
        assert!(s.login("deadbeef", CONN).is_err());
    }

    #[test]
    fn login_requires_current_membership() {
        let (s, accounts, _) = svc(false);
        let alice = s.authorize_peer(1000).expect("alice");
        let t = s.issue_login_token(&alice);
        accounts.set_groups(1000, &[]);
        assert!(s.login(&t.token, CONN).is_err());
    }

    #[test]
    fn sessions_expire_idle_absolute_and_on_group_removal() {
        let (s, accounts, clock) = svc(false);
        let alice = s.authorize_peer(1000).expect("alice");
        let login = |s: &AuthService| {
            s.login(&s.issue_login_token(&alice).token, CONN)
                .expect("login")
        };
        // Idle timeout.
        let a = login(&s);
        clock.advance_ms(SESSION_IDLE_MS - 1);
        assert!(s.session(&a.cookie_value).is_ok());
        clock.advance_ms(SESSION_IDLE_MS);
        assert!(s.session(&a.cookie_value).is_err());
        // Absolute lifetime despite activity.
        let b = login(&s);
        for _ in 0..15 {
            clock.advance_ms(SESSION_IDLE_MS - 1);
            let _ = s.session(&b.cookie_value);
        }
        assert!(s.session(&b.cookie_value).is_err());
        // Group removal noticed at the next re-check.
        let c = login(&s);
        accounts.set_groups(1000, &[]);
        assert!(
            s.session(&c.cookie_value).is_ok(),
            "within the re-check interval"
        );
        clock.advance_ms(SESSION_RECHECK_MS);
        assert!(s.session(&c.cookie_value).is_err());
        accounts.set_groups(1000, &["vopnsense-admin"]);
        let d = login(&s);
        clock.advance_ms(SESSION_RECHECK_MS);
        let (actor, info) = s.session(&d.cookie_value).expect("still admin");
        assert_eq!(actor.uid, 1000);
        assert_eq!(info.csrf_token, d.info.csrf_token);
        s.logout(&d.cookie_value);
        assert!(s.session(&d.cookie_value).is_err());
        s.logout("unknown");
        assert!(s.session("unknown").is_err());
        assert_eq!(s.session_count(), 0);
    }

    #[test]
    fn revocation_tokens_follow_the_session_lifetime() {
        let (s, accounts, clock) = svc(false);
        let alice = s.authorize_peer(1000).expect("alice");
        let login = |s: &AuthService| {
            s.login(&s.issue_login_token(&alice).token, CONN)
                .expect("login")
        };
        assert!(s.session_revoked("unknown").is_none());
        assert!(!s.revalidate("unknown"));
        // Logout cancels.
        let a = login(&s);
        let ra = s.session_revoked(&a.cookie_value).expect("token");
        assert!(s.revalidate(&a.cookie_value));
        s.logout(&a.cookie_value);
        assert!(ra.is_cancelled());
        // Revalidation does not count as activity: the idle limit applies.
        let b = login(&s);
        let rb = s.session_revoked(&b.cookie_value).expect("token");
        clock.advance_ms(SESSION_IDLE_MS - 1);
        assert!(s.revalidate(&b.cookie_value));
        clock.advance_ms(1);
        assert!(!s.revalidate(&b.cookie_value));
        assert!(rb.is_cancelled());
        // Lost membership ends the session at the next check.
        let c = login(&s);
        let rc = s.session_revoked(&c.cookie_value).expect("token");
        accounts.set_groups(1000, &[]);
        clock.advance_ms(SESSION_RECHECK_MS);
        assert!(!s.revalidate(&c.cookie_value));
        assert!(rc.is_cancelled());
        // Pruning at login cancels expired sessions too.
        accounts.set_groups(1000, &["vopnsense-admin"]);
        let d = login(&s);
        let rd = s.session_revoked(&d.cookie_value).expect("token");
        clock.advance_ms(SESSION_IDLE_MS);
        let _e = login(&s);
        assert!(rd.is_cancelled());
    }

    #[test]
    fn host_origin_and_csrf_checks() {
        let (s, _, _) = svc(false);
        assert!(s.check_origin(Some("127.0.0.1:47443"), None).is_ok());
        assert!(
            s.check_origin(Some("[::1]:47443"), Some("https://[::1]:47443"))
                .is_ok()
        );
        assert_eq!(
            s.check_origin(Some("localhost:47443"), None)
                .expect_err("host")
                .code,
            ApiErrorCode::InvalidHost
        );
        assert_eq!(
            s.check_origin(None, None).expect_err("none").code,
            ApiErrorCode::InvalidHost
        );
        assert_eq!(
            s.check_origin(Some("127.0.0.1:47443"), Some("https://evil.example"))
                .expect_err("origin")
                .code,
            ApiErrorCode::Forbidden
        );
        let alice = s.authorize_peer(1000).expect("alice");
        let n = s
            .login(&s.issue_login_token(&alice).token, CONN)
            .expect("login");
        assert!(s.check_csrf(&n.info, Some(&n.info.csrf_token)).is_ok());
        assert_eq!(
            s.check_csrf(&n.info, Some("x")).expect_err("csrf").code,
            ApiErrorCode::CsrfFailed
        );
        assert!(s.check_csrf(&n.info, None).is_err());
        s.set_admin_cert_fp("CC".into());
        assert_eq!(s.admin_cert_fp(), "CC");
    }

    #[test]
    fn cookie_helpers() {
        assert_eq!(
            cookie_value("a=1; vop_session=abc; b=2", "vop_session"),
            Some("abc")
        );
        assert_eq!(cookie_value("a=1", "vop_session"), None);
        assert_eq!(cookie_value("garbage", "vop_session"), None);
        let n = NewSession {
            cookie_value: "s".into(),
            info: SessionInfo {
                user: "a".into(),
                uid: 1,
                csrf_token: "c".into(),
                expires_at: UtcTimestamp::from_millis(0),
                admin_cert_fp_sha256: String::new(),
            },
        };
        let [sc, cc] = session_cookies(&n);
        assert!(sc.contains("HttpOnly") && sc.contains("Secure") && sc.contains("SameSite=Strict"));
        assert!(cc.starts_with("vop_csrf=c") && !cc.contains("HttpOnly"));
        assert!(clear_cookies()[0].contains("Max-Age=0"));
        assert!(ct_eq("abc", "abc") && !ct_eq("abc", "abd") && !ct_eq("a", "ab"));
    }

    #[test]
    fn a_token_presented_by_another_uid_is_refused_and_stays_valid() {
        let (s, accounts, _) = svc(false);
        let alice = s.authorize_peer(1000).expect("alice");
        let t = s.issue_login_token(&alice);
        // bob (or an unidentifiable peer) read the token from somewhere.
        accounts.pin_tcp_peer_uid(Some(1001));
        assert_eq!(
            s.login(&t.token, CONN).expect_err("other uid").code,
            ApiErrorCode::Unauthenticated
        );
        accounts.pin_tcp_peer_uid(None);
        assert!(s.login(&t.token, CONN).is_err(), "unknown peer");
        assert_eq!(s.session_count(), 0);
        // The owner can still redeem it.
        accounts.pin_tcp_peer_uid(Some(1000));
        assert_eq!(s.login(&t.token, CONN).expect("owner").info.uid, 1000);
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn proc_net_tcp_tables_identify_the_peer_owner() {
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: 0100007F:B953 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1 1 0 0\n\
           1: 0100007F:B953 0100007F:C350 01 00000000:00000000 00:00000000 00000000   999        0 2 1 0 0\n\
           2: 0100007F:C350 0100007F:B953 06 00000000:00000000 00:00000000 00000000     0        0 3 1 0 0\n\
           3: 0100007F:C350 0100007F:B953 01 00000000:00000000 00:00000000 00000000  1000        0 4 1 0 0\n";
        let (local, peer) = CONN;
        assert_eq!(tcp_owner_uid(&[v4], local, peer), Some(1000));
        // The server side of the connection is never taken for the client.
        assert_eq!(tcp_owner_uid(&[v4], peer, local), Some(999));
        let other: SocketAddr = "127.0.0.1:50001".parse().expect("addr");
        assert_eq!(tcp_owner_uid(&[v4], local, other), None);
        let v6 = "header\n\
           0: 00000000000000000000000001000000:C350 00000000000000000000000001000000:B953 01 0:0 0:0 0 1234 0 5\n\
           1: 0000000000000000FFFF00000100007F:C351 0000000000000000FFFF00000100007F:B953 01 0:0 0:0 0 4321 0 6\n\
           2: garbage\n\
           3: 0000:XYZ 00:00 01 0:0 0:0 0 1 0 7\n";
        let l6: SocketAddr = "[::1]:47443".parse().expect("addr");
        let p6: SocketAddr = "[::1]:50000".parse().expect("addr");
        assert_eq!(tcp_owner_uid(&[v4, v6], l6, p6), Some(1234));
        // IPv4-mapped entries match plain IPv4 addresses.
        let mapped: SocketAddr = "127.0.0.1:50001".parse().expect("addr");
        assert_eq!(tcp_owner_uid(&[v6], local, mapped), Some(4321));
    }

    #[test]
    fn unpinned_fake_accounts_identify_real_loopback_peers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let client =
            std::net::TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (_server, peer) = listener.accept().expect("accept");
        assert_eq!(peer, client.local_addr().expect("addr"));
        let a = FakeAccounts::new();
        assert_eq!(
            a.tcp_peer_uid(listener.local_addr().expect("addr"), peer),
            Some(nix::unistd::getuid().as_raw())
        );
    }
}
