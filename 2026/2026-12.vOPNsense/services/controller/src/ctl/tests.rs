//! Requirements: GUI-002, APP-004, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4255789b-ee48-46d0-8719-f2a321d1315b
//! `vopnsensectl` tests: argument parsing and round trips over a Unix
//! socket against the in-process controller (fake ports) and against a
//! scripted stub for the area endpoints.

use super::*;
use crate::app::AppContext;
use crate::server::{bind_path, serve_unix};
use axum::Router;
use axum::routing::{get, post};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct FakeSys {
    spawned: Mutex<Vec<(PathBuf, Vec<String>)>>,
    ran: Mutex<Vec<(String, Vec<String>)>>,
    run_status: Mutex<Option<std::io::Result<(i32, String)>>>,
    /// Per-program results, checked before `run_status`.
    run_outputs: Mutex<std::collections::HashMap<String, (i32, String)>>,
    lines: Mutex<VecDeque<String>>,
    spawn_hook: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl CtlSys for FakeSys {
    fn spawn_detached(&self, program: &Path, args: &[String]) -> std::io::Result<()> {
        self.spawned
            .lock()
            .push((program.to_path_buf(), args.to_vec()));
        if let Some(h) = self.spawn_hook.lock().as_ref() {
            h();
        }
        Ok(())
    }
    fn run(&self, program: &str, args: &[String]) -> std::io::Result<(i32, String)> {
        self.ran.lock().push((program.to_owned(), args.to_vec()));
        if let Some(v) = self.run_outputs.lock().get(program) {
            return Ok(v.clone());
        }
        match self.run_status.lock().as_ref() {
            Some(Ok(v)) => Ok(v.clone()),
            Some(Err(e)) => Err(std::io::Error::new(e.kind(), e.to_string())),
            None => Ok((0, String::new())),
        }
    }
    fn read_line(&self, _prompt: &str) -> std::io::Result<String> {
        self.lines
            .lock()
            .pop_front()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no input"))
    }
    fn local_host_check(&self) -> Result<Value, String> {
        Ok(json!({
            "local": true,
            "advisories": [
                {"id": "firewall.ufw", "level": "warning", "req": "PRE-001",
                 "subject": "ufw.service", "message": "ufw drops input",
                 "remedy": "allow vop-mgmt", "ack_required": false},
                {"id": "service.networkd", "level": "note", "req": "PRE-002",
                 "subject": null, "message": "networkd inactive", "remedy": null,
                 "ack_required": false}
            ],
            "notes": []
        }))
    }
}

fn parse(args: &[&str]) -> Cli {
    Cli::try_parse_from(std::iter::once("vopnsensectl").chain(args.iter().copied())).expect("parse")
}

fn env_for(sock: &Path, dir: &Path) -> CtlEnv {
    CtlEnv {
        api_sock: Some(sock.display().to_string()),
        installed_socket: dir.join("not-installed.sock"),
        install_toml: dir.join("not-installed.toml"),
        release_dir: None,
        home: Some(dir.join("home")),
        runtime_dir: Some(dir.to_path_buf()),
        graphical: false,
        timeout: Duration::from_secs(5),
        poll: Duration::from_millis(20),
        start_wait: Duration::from_millis(300),
    }
}

async fn exec(cli: Cli, env: &CtlEnv, sys: &FakeSys) -> (i32, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = {
        let mut io = Io {
            out: &mut out,
            err: &mut err,
        };
        run(cli, env, sys, &mut io).await
    };
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

struct Served {
    _dir: tempfile::TempDir,
    sock: PathBuf,
    env: CtlEnv,
    stop: CancellationToken,
    app: Option<crate::app::FakeApp>,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn serve_router(
    router: Router,
    app: Option<crate::app::FakeApp>,
    dir: tempfile::TempDir,
) -> Served {
    let sock = dir.path().join("api.sock");
    let listener = bind_path(&sock, None).expect("bind");
    let stop = CancellationToken::new();
    tokio::spawn(serve_unix(listener, router, stop.clone()));
    let env = env_for(&sock, dir.path());
    Served {
        _dir: dir,
        sock,
        env,
        stop,
        app,
    }
}

fn controller() -> Served {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(&dir.path().join("state")).expect("fake");
    let router = crate::api::router(app.ctx.clone());
    serve_router(router, Some(app), dir)
}

fn completed_operation(id: &str, message: &str) -> Value {
    json!({
        "id": id, "kind": "test", "domain": "independent", "steps": [],
        "state": "succeeded", "progress_pct": 100, "message": message,
        "cancellable": false, "requested_at": 1
    })
}

/// Stub for area endpoints that are `501` in the core build.
fn stub(dir: &Path) -> Router {
    let op = "11111111-1111-4111-8111-111111111111";
    let backup = dir.join("backup.tar");
    std::fs::write(&backup, b"backup").expect("write");
    let bundle = dir.join("diag.tar");
    std::fs::write(&bundle, b"diag").expect("write");
    let backup_path = backup.display().to_string();
    let bundle_path = bundle.display().to_string();
    let accepted = move || async move {
        (
            axum::http::StatusCode::ACCEPTED,
            axum::Json(json!({"operation_id": op})),
        )
    };
    let bundle_msg = bundle_path.clone();
    Router::new()
        .route(
            "/api/v1/backups",
            post(accepted).get(move || {
                let p = backup_path.clone();
                async move { axum::Json(json!({"backups": [{"id": "b1", "path": p}]})) }
            }),
        )
        .route("/api/v1/backups/{id}/restore", post(accepted))
        .route(
            "/api/v1/backups/{id}/download",
            get(|| async { b"backup".to_vec() }),
        )
        .route(
            "/api/v1/diagnostics/{id}/download",
            get(|| async { b"diag".to_vec() }),
        )
        .route("/api/v1/updates/check", post(accepted))
        .route(
            "/api/v1/updates",
            get(|| async { axum::Json(json!({"available": []})) }),
        )
        .route("/api/v1/diagnostics", post(accepted))
        .route("/api/v1/host/prerequisites/install", post(accepted))
        .route("/api/v1/network/deactivate-restore", post(accepted))
        .route(
            "/api/v1/operations/{id}",
            get(move || {
                let m = bundle_msg.clone();
                async move { axum::Json(completed_operation(op, &m)) }
            }),
        )
        .route(
            "/api/v1/host/prerequisites",
            get(|| async { axum::Json(json!({"ok": true})) }),
        )
}

#[test]
fn argument_parsing() {
    assert_eq!(
        parse(&["status", "--json"]).command,
        Command::Status { json: true }
    );
    assert_eq!(
        parse(&["backup", "create", "--output", "/tmp/x", "--include-ca-key"]).command,
        Command::Backup(BackupCmd::Create {
            output: Some("/tmp/x".into()),
            include_ca_key: true
        })
    );
    assert_eq!(
        parse(&["open-gui", "--native"]).command,
        Command::OpenGui(OpenGuiArgs {
            native: true,
            browser: false
        })
    );
    assert!(Cli::try_parse_from(["vopnsensectl", "open-gui", "--native", "--browser"]).is_err());
    assert!(Cli::try_parse_from(["vopnsensectl", "bogus"]).is_err());
    assert_eq!(
        parse(&["updates", "check", "--wait"]).command,
        Command::Updates(UpdatesCmd::Check { wait: true })
    );
    assert_eq!(code_for_status(401), exit::NOPERM);
    assert_eq!(code_for_status(409), exit::TEMPFAIL);
    assert_eq!(code_for_status(422), exit::USAGE);
    assert_eq!(code_for_status(501), exit::UNAVAILABLE);
    assert_eq!(code_for_status(500), exit::FAILURE);
    assert_eq!(code_for_status(204), exit::OK);
}

#[tokio::test]
async fn status_login_url_and_lists_against_the_controller() {
    let s = controller();
    let sys = FakeSys::default();
    let (code, out, err) = exec(parse(&["status"]), &s.env, &sys).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("state: "), "{out}");
    assert!(out.contains("runtime_storage"), "{out}");
    let (code, out, _) = exec(parse(&["status", "--json"]), &s.env, &sys).await;
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).expect("json");
    assert!(v["capabilities"].is_array());
    let (code, out, _) = exec(parse(&["login-url"]), &s.env, &sys).await;
    assert_eq!(code, 0);
    assert!(out.trim().starts_with("https://127.0.0.1:47443/login#ott="));
    for args in [
        &["attention", "list"][..],
        &["attention", "ack-all"],
        &["approvals", "list"],
        &["operations", "list"],
    ] {
        let (code, _, err) = exec(parse(args), &s.env, &sys).await;
        assert_eq!(code, 0, "{args:?}: {err}");
    }
    let missing = uuid::Uuid::new_v4().to_string();
    let (code, _, err) = exec(parse(&["attention", "ack", &missing]), &s.env, &sys).await;
    assert_eq!(code, exit::FAILURE, "{err}");
    let (code, _, _) = exec(
        parse(&["approvals", "approve", &missing, "--confirm", "APPROVE"]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, exit::FAILURE);
    let (code, _, _) = exec(parse(&["approvals", "deny", &missing]), &s.env, &sys).await;
    assert_eq!(code, exit::FAILURE);
    // The maintenance area accepts the update check (202).
    let (code, _, err) = exec(parse(&["updates", "check"]), &s.env, &sys).await;
    assert_eq!(code, 0, "{err}");
    // host check prints the controller's report (lifecycle fakes, no
    // host access).
    let _lifecycle = crate::areas::lifecycle::fakes::install(&s.app.as_ref().expect("app").ctx)
        .await
        .expect("lifecycle fakes");
    let (code, out, _) = exec(parse(&["host", "check", "--json"]), &s.env, &sys).await;
    assert_eq!(code, 0);
    assert!(
        out.contains("qemu-system-x86") && !out.contains("\"local\":true"),
        "{out}"
    );
    // Not authorized.
    s.app
        .as_ref()
        .expect("app")
        .accounts
        .set_groups(nix::unistd::getuid().as_raw(), &[]);
    let (code, _, _) = exec(parse(&["status"]), &s.env, &sys).await;
    if nix::unistd::getuid().as_raw() != 1000 {
        assert_eq!(code, exit::NOPERM);
    }
}

#[tokio::test]
async fn operations_watch_follows_to_the_end() {
    let s = controller();
    let sys = FakeSys::default();
    let ctx = s.app.as_ref().expect("app").ctx.clone();
    let id = ctx
        .ops
        .submit(crate::ops::OpSpec::new(
            "test.op",
            vop_domain::operation::ResourceDomain::Independent,
        ))
        .expect("submit");
    ctx.ops.wait(id).await;
    let (code, out, err) = exec(
        parse(&["operations", "watch", &id.to_string()]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("succeeded"), "{out}");
    let (code, _, _) = exec(
        parse(&["operations", "watch", &uuid::Uuid::new_v4().to_string()]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, exit::FAILURE);
}

#[tokio::test]
async fn restore_retries_only_the_status_read_and_surfaces_the_helpers_warnings() {
    use axum::http::StatusCode;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let id = "11111111-1111-4111-8111-111111111111";
    let posts = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(AtomicUsize::new(0));
    let post_count = posts.clone();
    let read_count = reads.clone();
    let router = Router::new()
        .route("/api/v1/network/deactivate-restore", post(move || {
            post_count.fetch_add(1, Ordering::Relaxed);
            async move { (StatusCode::ACCEPTED, axum::Json(json!({"operation_id": id}))) }
        }))
        .route("/api/v1/operations/{id}", get(move || {
            let n = read_count.fetch_add(1, Ordering::Relaxed);
            async move {
                if n == 0 {
                    return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(Value::Null));
                }
                let mut op = completed_operation(id, "restored");
                op["kind"] = json!(crate::ops::RESTORE_NETWORK);
                op["steps"] = json!([{"name":"restore host network", "state":"done", "message":"Check the cable"}]);
                (StatusCode::OK, axum::Json(op))
            }
        }));
    let s = serve_router(router, None, tempfile::tempdir().unwrap());
    let sys = FakeSys::default();
    sys.lines.lock().push_back("DEACTIVATE".into());
    let (code, out, err) = exec(parse(&["network", "deactivate-restore"]), &s.env, &sys).await;
    assert_eq!(code, exit::OK, "{err}");
    assert!(err.contains("Retrying the status check"));
    assert!(out.contains("Check the cable"), "{out}");
    assert_eq!(posts.load(Ordering::Relaxed), 1);
    assert_eq!(reads.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn watch_bounds_transient_retries_and_does_not_retry_authorization_errors() {
    use axum::http::StatusCode;
    let id = "11111111-1111-4111-8111-111111111111";
    for (status, code, retries) in [
        (StatusCode::SERVICE_UNAVAILABLE, exit::TEMPFAIL, 2),
        (StatusCode::FORBIDDEN, exit::NOPERM, 0),
    ] {
        let router = Router::new().route(
            "/api/v1/operations/{id}",
            get(move || async move { status }),
        );
        let s = serve_router(router, None, tempfile::tempdir().unwrap());
        let (actual, _, err) = tokio::time::timeout(
            Duration::from_secs(3),
            exec(
                parse(&["operations", "watch", id]),
                &s.env,
                &FakeSys::default(),
            ),
        )
        .await
        .expect("bounded watch");
        assert_eq!(actual, code, "{err}");
        assert_eq!(err.matches("Retrying the status check").count(), retries);
        assert_eq!(err.contains(&format!("operations watch {id}")), retries > 0);
    }
}

#[tokio::test]
async fn watch_refuses_invalid_acceptance_and_mismatched_or_incomplete_status() {
    let id = "11111111-1111-4111-8111-111111111111";
    let router = Router::new()
        .route(
            "/api/v1/network/deactivate-restore",
            post(|| async { (axum::http::StatusCode::ACCEPTED, "{\"operation_id\":") }),
        )
        .route(
            "/api/v1/operations/{id}",
            get(move || async move { axum::Json(completed_operation(id, "restored")) }),
        );
    let s = serve_router(router, None, tempfile::tempdir().unwrap());
    let sys = FakeSys::default();
    sys.lines.lock().push_back("DEACTIVATE".into());
    let (code, _, err) = exec(parse(&["network", "deactivate-restore"]), &s.env, &sys).await;
    assert_eq!(code, exit::FAILURE);
    assert!(err.contains("operations list"));
    let watch_cmd = |id: &str| parse(&["operations", "watch", id]);
    assert_eq!(exec(watch_cmd("bad-id"), &s.env, &sys).await.0, exit::USAGE);
    let (code, out, err) = exec(watch_cmd(&OperationId::new().to_string()), &s.env, &sys).await;
    assert_eq!(code, exit::FAILURE);
    assert!(!out.contains("restored"));
    assert!(err.contains("Invalid status"));
    let router = Router::new().route("/api/v1/operations/{id}", get(|| async { "{\"state\":" }));
    let s = serve_router(router, None, tempfile::tempdir().unwrap());
    let (code, _, err) =
        tokio::time::timeout(Duration::from_secs(3), exec(watch_cmd(id), &s.env, &sys))
            .await
            .expect("invalid status must not hang");
    assert_eq!(code, exit::FAILURE);
    assert!(err.contains("Invalid status"));
}

#[tokio::test]
async fn trust_admin_cert_uses_certutil_with_fixed_argv() {
    let s = controller();
    let sys = FakeSys::default();
    let home = s.env.home.clone().expect("home");
    let profile = home.join(".mozilla/firefox/abc.default");
    std::fs::create_dir_all(&profile).expect("mkdir");
    std::fs::write(profile.join("cert9.db"), b"").expect("write");
    let (code, out, _) = exec(parse(&["trust-admin-cert", "--dry-run"]), &s.env, &sys).await;
    assert_eq!(code, 0);
    assert_eq!(out.matches("certutil -A").count(), 2, "{out}");
    assert!(sys.ran.lock().is_empty());
    let (code, out, err) = exec(parse(&["trust-admin-cert"]), &s.env, &sys).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("trusted in"));
    let ran = sys.ran.lock().clone();
    assert_eq!(ran.len(), 2);
    assert_eq!(ran[0].0, "certutil");
    assert!(ran[0].1.contains(&NSS_NICKNAME.to_owned()));
    assert!(home.join(".cache/vopnsense/admin-ca.crt").is_file());
    *sys.run_status.lock() = Some(Ok((1, "bad".into())));
    assert_eq!(
        exec(parse(&["trust-admin-cert"]), &s.env, &sys).await.0,
        exit::FAILURE
    );
    *sys.run_status.lock() = Some(Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "missing",
    )));
    assert_eq!(
        exec(parse(&["trust-admin-cert"]), &s.env, &sys).await.0,
        exit::UNAVAILABLE
    );
    let mut no_home = s.env.clone();
    no_home.home = None;
    assert_eq!(
        exec(parse(&["trust-admin-cert"]), &no_home, &sys).await.0,
        exit::CONFIG
    );
}

#[tokio::test]
async fn area_commands_against_a_stub() {
    let dir = tempfile::tempdir().expect("tmp");
    let router = stub(dir.path());
    let s = serve_router(router, None, dir);
    let sys = FakeSys::default();
    let out_dir = tempfile::tempdir().expect("tmp");
    let target = out_dir.path().join("copy.tar");
    let (code, out, err) = exec(
        parse(&[
            "backup",
            "create",
            "--output",
            target.to_str().expect("utf8"),
        ]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("written to"));
    assert_eq!(std::fs::read(&target).expect("copy"), b"backup");
    // --include-ca-key needs a passphrase.
    assert_eq!(
        exec(
            parse(&["backup", "create", "--include-ca-key"]),
            &s.env,
            &sys
        )
        .await
        .0,
        exit::USAGE
    );
    sys.lines.lock().push_back("secret".into());
    assert_eq!(
        exec(
            parse(&["backup", "create", "--include-ca-key"]),
            &s.env,
            &sys
        )
        .await
        .0,
        0
    );
    // Restore asks for the typed confirmation.
    assert_eq!(
        exec(parse(&["backup", "restore", "/x/b1.tar"]), &s.env, &sys)
            .await
            .0,
        exit::USAGE
    );
    sys.lines.lock().push_back("nope".into());
    assert_eq!(
        exec(parse(&["backup", "restore", "/x/b1.tar"]), &s.env, &sys)
            .await
            .0,
        exit::USAGE
    );
    sys.lines.lock().push_back("RESTORE".into());
    assert_eq!(
        exec(parse(&["backup", "restore", "/x/b1.tar"]), &s.env, &sys)
            .await
            .0,
        0
    );
    let (code, out, _) = exec(parse(&["updates", "check", "--wait"]), &s.env, &sys).await;
    assert_eq!(code, 0);
    assert!(out.contains("available"));
    assert_eq!(exec(parse(&["updates", "check"]), &s.env, &sys).await.0, 0);
    let diag = out_dir.path().join("diag.tar");
    let (code, _, err) = exec(
        parse(&["diagnostics", "--output", diag.to_str().expect("utf8")]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(&diag).expect("copy"), b"diag");
    assert_eq!(
        exec(parse(&["host", "install-prereqs"]), &s.env, &sys)
            .await
            .0,
        0
    );
    let (code, out, _) = exec(parse(&["host", "check"]), &s.env, &sys).await;
    assert_eq!(code, 0);
    assert!(out.contains("\"ok\": true"));
    sys.lines.lock().push_back("DEACTIVATE".into());
    assert_eq!(
        exec(parse(&["network", "deactivate-restore"]), &s.env, &sys)
            .await
            .0,
        0
    );
    assert!(s.sock.exists());
}

#[test]
fn stopped_installation_with_restricted_config_directory() {
    let pointer = vop_storage::bootstrap::InstallToml::default_path();
    let socket = client::installed_socket();
    let mut env = CtlEnv {
        install_toml: pointer.to_owned(),
        installed_socket: socket.to_owned(),
        ..CtlEnv::default()
    };
    let probe = |marker: &'static str| {
        move |path: &Path| {
            if path == pointer {
                Err(std::io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(path == Path::new(marker))
            }
        }
    };
    let release = "/opt/vopnsense/current";
    let unit = "/etc/systemd/system/vopnsensed.service";
    assert!(installed_with(&env, probe(release)));
    assert!(installed_with(&env, probe(unit)));
    assert!(!installed_with(&env, probe("")));
    // A missing pointer is a first setup even with a staged release.
    assert!(!installed_with(&env, |p| Ok(p == Path::new(release))));
    env.api_sock = Some(socket.display().to_string());
    assert!(installed_with(&env, probe(unit)));
    env.api_sock = Some("/tmp/custom.sock".into());
    assert!(!installed_with(&env, probe(unit)));
    env.api_sock = None;
    env.installed_socket = "/tmp/custom.sock".into();
    assert!(!installed_with(&env, probe(release)));
    env.installed_socket = socket.to_owned();
    env.install_toml = "/tmp/custom.toml".into();
    assert!(!installed_with(&env, |path| {
        if path == env.install_toml {
            Err(std::io::ErrorKind::PermissionDenied.into())
        } else {
            Ok(path == Path::new(unit))
        }
    }));
}

#[tokio::test]
async fn unreachable_controller_and_open_gui() {
    let dir = tempfile::tempdir().expect("tmp");
    let sock = dir.path().join("absent.sock");
    let sys = FakeSys::default();
    let mut env = env_for(&sock, dir.path());
    assert_eq!(
        exec(parse(&["status"]), &env, &sys).await.0,
        exit::UNAVAILABLE
    );
    // host check falls back to the local check without a controller.
    let (code, out, err) = exec(parse(&["host", "check", "--json"]), &env, &sys).await;
    assert_eq!(code, 0);
    assert!(out.contains("\"local\":true"), "{out}");
    assert!(
        !err.contains("warning:"),
        "JSON mode prints no extra lines: {err}"
    );
    // Text mode: one stderr line per warning advisory; notes stay in the
    // JSON only; the exit code is unchanged.
    let (code, out, err) = exec(parse(&["host", "check"]), &env, &sys).await;
    assert_eq!(code, 0);
    assert!(out.contains("\"local\": true"), "{out}");
    assert_eq!(
        err.lines()
            .filter(|l| l.starts_with("warning: "))
            .collect::<Vec<_>>(),
        vec!["warning: ufw.service: ufw drops input; allow vop-mgmt"],
        "{err}"
    );
    // Not installed, no release dir: configuration error.
    assert_eq!(exec(parse(&["open-gui"]), &env, &sys).await.0, exit::CONFIG);
    // Not installed: starts a setup controller (the fake spawn starts an
    // in-process controller on the requested socket).
    let release = dir.path().join("release");
    std::fs::create_dir_all(release.join("bin")).expect("mkdir");
    std::fs::write(release.join("bin/vopnsense-native"), b"").expect("native");
    env.release_dir = Some(release.clone());
    env.start_wait = Duration::from_secs(5);
    let app = AppContext::fake(&dir.path().join("state")).expect("fake");
    let router = crate::api::router(app.ctx.clone());
    let stop = CancellationToken::new();
    let starter = {
        let sock = sock.clone();
        let stop = stop.clone();
        let handle = tokio::runtime::Handle::current();
        move || {
            let listener = {
                let _g = handle.enter();
                bind_path(&sock, None).expect("bind")
            };
            handle.spawn(serve_unix(listener, router.clone(), stop.clone()));
        }
    };
    *sys.spawn_hook.lock() = Some(Box::new(starter));
    let (code, out, err) = exec(parse(&["open-gui", "--browser"]), &env, &sys).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("starting a setup-mode controller"));
    assert!(out.contains("login#ott="));
    let spawned = sys.spawned.lock().clone();
    assert_eq!(spawned[0].0, release.join("bin/vopnsensed"));
    assert!(spawned[0].1.contains(&"--setup".to_owned()));
    // Controller running, graphical session: native GUI and browser.
    *sys.spawn_hook.lock() = None;
    env.graphical = true;
    let (code, _, _) = exec(parse(&["open-gui"]), &env, &sys).await;
    assert_eq!(code, 0);
    assert!(
        sys.spawned
            .lock()
            .iter()
            .any(|(p, _)| p.ends_with("vopnsense-native"))
    );
    // The browser gets a 0600 launch page; the token never appears in an
    // argv (readable by every local user through /proc).
    let opened = sys
        .ran
        .lock()
        .iter()
        .find(|(p, _)| p == "xdg-open")
        .cloned()
        .expect("xdg-open ran");
    let page = dir.path().join(super::LAUNCH_PAGE);
    assert_eq!(opened.1, vec![page.display().to_string()]);
    assert!(
        sys.ran
            .lock()
            .iter()
            .all(|(_, a)| a.iter().all(|x| !x.contains("ott=")))
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(&page).expect("page");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let html = std::fs::read_to_string(&page).expect("read");
        assert!(html.contains("http-equiv=\"refresh\""), "{html}");
        assert!(html.contains("/login#ott="), "{html}");
    }
    // Without a private runtime directory nothing is opened.
    env.runtime_dir = None;
    let opens = |sys: &FakeSys| {
        sys.ran
            .lock()
            .iter()
            .filter(|(p, _)| p == "xdg-open")
            .count()
    };
    let opened_before = opens(&sys);
    let (code, out, err) = exec(parse(&["open-gui", "--browser"]), &env, &sys).await;
    assert_eq!(code, 0);
    assert!(out.contains("login#ott="));
    assert!(err.contains("XDG_RUNTIME_DIR"), "{err}");
    assert!(err.contains("open the URL above manually"));
    assert_eq!(opens(&sys), opened_before);
    // A snap-confined default browser cannot read $XDG_RUNTIME_DIR: the
    // page goes to a private 0700 ~/vOPNsense-login directory instead.
    std::fs::create_dir_all(dir.path().join("home")).expect("home");
    sys.run_outputs.lock().insert(
        "xdg-settings".to_owned(),
        (0, "firefox_firefox.desktop\n".to_owned()),
    );
    let (code, _, err) = exec(parse(&["open-gui", "--browser"]), &env, &sys).await;
    assert_eq!(code, 0, "{err}");
    let snap_dir = dir.path().join("home").join(super::SNAP_LAUNCH_DIR);
    let snap_page = snap_dir.join(super::LAUNCH_PAGE);
    let last = sys
        .ran
        .lock()
        .iter()
        .rev()
        .find(|(p, _)| p == "xdg-open")
        .cloned()
        .expect("xdg-open ran");
    assert_eq!(last.1, vec![snap_page.display().to_string()]);
    {
        use std::os::unix::fs::PermissionsExt;
        let d = std::fs::metadata(&snap_dir).expect("dir");
        assert_eq!(d.permissions().mode() & 0o777, 0o700);
        let f = std::fs::metadata(&snap_page).expect("page");
        assert_eq!(f.permissions().mode() & 0o777, 0o600);
    }
    // A launch directory others can read is refused, never used.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&snap_dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let opened_before = opens(&sys);
    let (code, _, err) = exec(parse(&["open-gui", "--browser"]), &env, &sys).await;
    assert_eq!(code, 0);
    assert!(err.contains("mode 0700"), "{err}");
    assert_eq!(opens(&sys), opened_before);
    sys.run_outputs.lock().clear();
    env.runtime_dir = Some(dir.path().to_path_buf());
    *sys.run_status.lock() = Some(Ok((3, String::new())));
    let (code, _, err) = exec(parse(&["open-gui", "--browser"]), &env, &sys).await;
    assert_eq!(code, 0);
    assert!(err.contains("open the URL above manually"));
    env.release_dir = None;
    let (_, _, err) = exec(parse(&["open-gui", "--native"]), &env, &sys).await;
    assert!(err.contains("not part of this build"));
    stop.cancel();
    // Installed but unresponsive: never starts a second controller.
    let mut installed = env_for(&dir.path().join("dead.sock"), dir.path());
    std::fs::write(dir.path().join("not-installed.toml"), b"").expect("touch");
    installed.release_dir = Some(release);
    let before = sys.spawned.lock().len();
    let (code, _, err) = exec(parse(&["open-gui"]), &installed, &sys).await;
    assert_eq!(code, exit::UNAVAILABLE);
    assert!(err.contains("unresponsive"));
    assert!(err.contains("sudo systemctl start vopnsensed"));
    assert_eq!(sys.spawned.lock().len(), before);
    drop(app);
}

#[test]
fn nss_database_discovery() {
    let dir = tempfile::tempdir().expect("tmp");
    let snap = dir.path().join("snap/firefox/common/.mozilla/firefox/p1");
    std::fs::create_dir_all(&snap).expect("mkdir");
    std::fs::write(snap.join("cert9.db"), b"").expect("write");
    std::fs::create_dir_all(dir.path().join(".mozilla/firefox/empty")).expect("mkdir");
    let dbs = nss_databases(dir.path());
    assert_eq!(dbs, vec![dir.path().join(".pki/nssdb"), snap]);
    let _ = Arc::new(());
}

/// The in-process controller with the scripted maintenance backend.
fn maintenance_controller() -> (Served, Arc<crate::areas::maintenance::backend::FakeBackend>) {
    let dir = tempfile::tempdir().expect("tmp");
    let state = dir.path().join("state");
    let app = AppContext::fake(&state).expect("fake");
    let b = crate::areas::maintenance::backend::FakeBackend::healthy(&state);
    let m = &app.ctx.areas.maintenance;
    m.set_backend(b.clone());
    m.set_kdf_params(vop_storage::secrets::KdfParams {
        m_cost_kib: vop_storage::secrets::KdfParams::MIN_PROTECT_M_COST_KIB,
        t_cost: vop_storage::secrets::KdfParams::MIN_PROTECT_T_COST,
        p_cost: 1,
    });
    let router = crate::api::router(app.ctx.clone());
    (serve_router(router, Some(app), dir), b)
}

const PASS: &str = "correct horse battery";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_restore_and_diagnostics_against_the_maintenance_area() {
    use std::os::unix::fs::PermissionsExt;
    let (s, b) = maintenance_controller();
    let app = s.app.as_ref().expect("app");
    let sys = FakeSys::default();
    let out_dir = tempfile::tempdir().expect("tmp");
    b.put_secret("pppoe", "from-the-backup").expect("secret");
    // An encrypted backup, downloaded through the API (mode 0600).
    let copy = out_dir.path().join("b.vopbak");
    sys.lines.lock().push_back(PASS.into());
    let (code, out, err) = exec(
        parse(&[
            "backup",
            "create",
            "--include-ca-key",
            "--output",
            copy.to_str().expect("utf8"),
        ]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, 0, "{out} {err}");
    let listed = crate::areas::maintenance::backups::list_backups(&app.ctx);
    let newest = &listed.backups[0];
    assert!(newest.encrypted);
    assert_eq!(
        std::fs::read(&copy).expect("copy"),
        std::fs::read(&newest.path).expect("backup")
    );
    assert_eq!(
        std::fs::metadata(&copy).expect("meta").permissions().mode() & 0o777,
        0o600
    );
    let file = format!("/elsewhere/{}.vopbak", newest.id);
    // Restore: passphrase (asked because the backup is encrypted), then RESTORE.
    b.put_secret("pppoe", "current").expect("secret");
    app.clock.advance_ms(2_000);
    sys.lines
        .lock()
        .extend([PASS.to_owned(), "RESTORE".to_owned()]);
    let (code, out, err) = exec(parse(&["backup", "restore", &file]), &s.env, &sys).await;
    assert_eq!(code, 0, "{out} {err}");
    assert_eq!(
        b.secret("pppoe").as_deref(),
        Some(b"from-the-backup".as_slice())
    );
    // A wrong passphrase is asked again once, then refused.
    app.clock.advance_ms(2_000);
    sys.lines.lock().extend([
        "wrong passphrase!".to_owned(),
        "RESTORE".to_owned(),
        "still wrong!!".to_owned(),
    ]);
    let (code, _, err) = exec(parse(&["backup", "restore", &file]), &s.env, &sys).await;
    assert_eq!(code, exit::USAGE, "{err}");
    assert!(err.contains("wrong passphrase"), "{err}");
    // Another CA is active now: the CA identity phrase is asked, then the
    // request waits for an approval.
    b.script.lock().ca = Some(crate::areas::maintenance::backend::InspectionCa {
        cert_pem: crate::areas::maintenance::testing::ca_pem(b"inspection CA two"),
        key_pem: None,
    });
    sys.lines.lock().extend([
        PASS.to_owned(),
        "RESTORE".to_owned(),
        "RESTORE AND CHANGE CA IDENTITY".to_owned(),
    ]);
    let (code, out, err) = exec(parse(&["backup", "restore", &file]), &s.env, &sys).await;
    assert_eq!(code, exit::APPROVAL_PENDING, "{out} {err}");
    let pending = app.ctx.approvals.pending();
    assert_eq!(pending.len(), 1);
    assert!(
        out.contains(&format!(
            "vopnsensectl approvals approve {} --confirm APPROVE",
            pending[0].id
        )),
        "{out}"
    );
    // A mismatched CA phrase changes nothing.
    sys.lines
        .lock()
        .extend([PASS.to_owned(), "RESTORE".to_owned(), "RESTORE".to_owned()]);
    let (code, _, _) = exec(parse(&["backup", "restore", &file]), &s.env, &sys).await;
    assert_eq!(code, exit::USAGE);
    // Unsupported CA install: 409, and --keep-ca restores the rest.
    b.script.lock().ca_install_unsupported = true;
    sys.lines.lock().extend([
        PASS.to_owned(),
        "RESTORE".to_owned(),
        "RESTORE AND CHANGE CA IDENTITY".to_owned(),
    ]);
    let (code, _, err) = exec(parse(&["backup", "restore", &file]), &s.env, &sys).await;
    assert_eq!(code, exit::TEMPFAIL, "{err}");
    assert!(err.contains("--keep-ca"), "{err}");
    app.clock.advance_ms(2_000);
    sys.lines
        .lock()
        .extend([PASS.to_owned(), "RESTORE".to_owned()]);
    let (code, out, err) = exec(
        parse(&["backup", "restore", "--keep-ca", &file]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, 0, "{out} {err}");
    // No passphrase at the prompt: nothing is sent.
    let (code, _, err) = exec(parse(&["backup", "restore", &file]), &s.env, &sys).await;
    assert_eq!(code, exit::USAGE, "{err}");
    // Unknown backups are reported by the controller.
    sys.lines.lock().push_back("RESTORE".into());
    let (code, _, err) = exec(
        parse(&["backup", "restore", "/x/vopnsense-backup-none.vopbak"]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, exit::FAILURE, "{err}");
    // Diagnostics bundle downloaded through the API.
    let diag = out_dir.path().join("diag.zip");
    let (code, out, err) = exec(
        parse(&["diagnostics", "--output", diag.to_str().expect("utf8")]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, 0, "{out} {err}");
    let job = app
        .ctx
        .areas
        .maintenance
        .jobs()
        .diagnostics
        .values()
        .next()
        .cloned()
        .expect("job");
    assert_eq!(
        std::fs::read(&diag).expect("copy"),
        std::fs::read(&job.path).expect("bundle")
    );
    // An unwritable output is a failure.
    let (code, _, err) = exec(
        parse(&["diagnostics", "--output", "/nonexistent-dir/x.zip"]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, exit::FAILURE, "{err}");
}

#[test]
fn uuid_and_issue_helpers() {
    assert_eq!(
        first_uuid("approval 0b3c5e9a-1d2f-4a6b-8c7d-9e0f1a2b3c4d must be granted"),
        Some("0b3c5e9a-1d2f-4a6b-8c7d-9e0f1a2b3c4d".to_owned())
    );
    assert!(first_uuid("no id here deadbeef").is_none());
    let r = Reply {
        status: 422,
        json: json!({"issues": [{"path": "passphrase", "message": "wrong passphrase"}]}),
        raw: bytes::Bytes::new(),
    };
    assert_eq!(issue_at(&r, "passphrase"), Some("wrong passphrase"));
    assert!(issue_at(&r, "confirmation").is_none());
}

#[test]
fn launch_page_escapes_the_url() {
    let html = super::launch_page_html("https://127.0.0.1:1/login#ott=a\"<b>&'");
    assert!(html.contains("ott=a&quot;&lt;b&gt;&amp;&#39;"), "{html}");
    assert!(!html.contains("<b>"));
}

#[test]
fn snap_desktop_ids_are_recognised() {
    for id in [
        "firefox_firefox.desktop",
        "chromium_chromium.desktop",
        "brave_brave.desktop",
    ] {
        assert!(super::is_snap_desktop_id(id), "{id}");
    }
    for id in [
        "firefox.desktop",
        "google-chrome.desktop",
        "org.mozilla.firefox.desktop",
        "_firefox.desktop",
        "firefox_.desktop",
        "firefox_firefox",
        "fire fox_firefox.desktop",
        "",
    ] {
        assert!(!super::is_snap_desktop_id(id), "{id}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_restore_imports_an_external_file_first() {
    let (s, _b) = maintenance_controller();
    let app = s.app.as_ref().expect("app");
    let sys = FakeSys::default();
    let outside = tempfile::tempdir().expect("tmp");
    let (path, _) = crate::areas::maintenance::backups::create_now(
        &app.ctx,
        vop_maintenance::backup::BackupKind::Manual,
        Some("kept off the host".into()),
        None,
        Vec::new(),
    )
    .await
    .expect("backup");
    let name = path.file_name().expect("name").to_owned();
    let copy = outside.path().join(&name);
    std::fs::copy(&path, &copy).expect("copy");
    std::fs::remove_file(&path).expect("rm");
    let file = copy.to_str().expect("utf8").to_owned();
    // A damaged file under a valid name is refused before any prompt.
    let bad_dir = tempfile::tempdir().expect("tmp");
    let bad = bad_dir.path().join("20200101T000000Z-manual.vopbak");
    std::fs::write(&bad, b"not a zip").expect("bad");
    let (code, _, err) = exec(
        parse(&["backup", "restore", bad.to_str().expect("utf8")]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, exit::USAGE, "{err}");
    assert!(err.contains("not a vOPNsense backup"), "{err}");
    // The external copy is uploaded, then restored by id.
    app.clock.advance_ms(2_000);
    sys.lines.lock().push_back("RESTORE".into());
    let (code, out, err) = exec(parse(&["backup", "restore", &file]), &s.env, &sys).await;
    assert_eq!(code, 0, "{out} {err}");
    assert!(err.contains("imported"), "{err}");
    assert_eq!(
        std::fs::read(&path).expect("imported"),
        std::fs::read(&copy).expect("copy")
    );
    // Known now: the same file is sent again and found identical.
    app.clock.advance_ms(2_000);
    sys.lines.lock().push_back("RESTORE".into());
    let (code, out, err) = exec(parse(&["backup", "restore", &file]), &s.env, &sys).await;
    assert_eq!(code, 0, "{out} {err}");
    assert!(!err.contains("imported"), "{err}");
    assert!(
        err.contains("is identical to the controller's backup"),
        "{err}"
    );
    // Another file under the name of a stored backup is refused, not
    // silently replaced by the stored copy: no prompt, nothing restored.
    let other_dir = tempfile::tempdir().expect("tmp");
    let other = other_dir.path().join(&name);
    let mut bytes = std::fs::read(&copy).expect("copy");
    bytes.extend_from_slice(b"edited");
    std::fs::write(&other, &bytes).expect("other");
    let ops_before = app.ctx.ops.list(1000).expect("ops").len();
    let (code, _, err) = exec(
        parse(&["backup", "restore", other.to_str().expect("utf8")]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, exit::FAILURE, "{err}");
    assert!(
        err.contains("already holds a different backup") && err.contains("nothing was restored"),
        "{err}"
    );
    assert_eq!(
        app.ctx.ops.list(1000).expect("ops").len(),
        ops_before,
        "no restore was started"
    );
    // A file the operator cannot read: the controller's copy is restored
    // when it holds one, else nothing is done.
    if !nix::unistd::geteuid().is_root() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        app.clock.advance_ms(2_000);
        sys.lines.lock().push_back("RESTORE".into());
        let (code, out, err) = exec(
            parse(&["backup", "restore", other.to_str().expect("utf8")]),
            &s.env,
            &sys,
        )
        .await;
        assert_eq!(code, 0, "{out} {err}");
        assert!(
            err.contains("restoring the controller's stored backup"),
            "{err}"
        );
        let unknown = other_dir.path().join("20200101T000000Z-manual.vopbak");
        std::fs::write(&unknown, b"x").expect("unknown");
        std::fs::set_permissions(&unknown, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        let (code, _, err) = exec(
            parse(&["backup", "restore", unknown.to_str().expect("utf8")]),
            &s.env,
            &sys,
        )
        .await;
        assert_eq!(code, exit::FAILURE, "{err}");
        assert!(err.contains("cannot read"), "{err}");
    }
}

#[test]
fn upload_timeout_scales_with_the_size() {
    let base = Duration::from_secs(5);
    assert_eq!(upload_timeout(base, 0), Duration::from_secs(60));
    assert_eq!(upload_timeout(base, 1), Duration::from_secs(61));
    assert_eq!(upload_timeout(base, 4 << 30), Duration::from_secs(60 + 205));
    assert_eq!(
        upload_timeout(Duration::from_secs(900), 1 << 20),
        Duration::from_secs(900)
    );
}

/// A controller that answers the listing at once but takes longer than the
/// per-request timeout to accept an upload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_import_is_not_cut_off_by_the_request_timeout() {
    use axum::routing::put;
    let dir = tempfile::tempdir().expect("tmp");
    let op = "11111111-1111-4111-8111-111111111111";
    let received = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = received.clone();
    let router = Router::new()
        .route(
            "/api/v1/backups",
            get(|| async { axum::Json(json!({"backups": []})) }),
        )
        .route(
            "/api/v1/backups/{id}",
            put(move |body: axum::body::Bytes| {
                let sink = sink.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(700)).await;
                    sink.lock().extend_from_slice(&body);
                    axum::Json(json!({"id": "x"}))
                }
            }),
        )
        .route(
            "/api/v1/backups/{id}/restore",
            post(move || async move {
                (
                    axum::http::StatusCode::ACCEPTED,
                    axum::Json(json!({"operation_id": op})),
                )
            }),
        )
        .route(
            "/api/v1/operations/{id}",
            get(move || async move { axum::Json(completed_operation(op, "restored")) }),
        );
    let mut s = serve_router(router, None, dir);
    s.env.timeout = Duration::from_millis(250);
    let file_dir = tempfile::tempdir().expect("tmp");
    let file = file_dir.path().join("20261214T101500Z-manual.vopbak");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(&file, &data).expect("file");
    let sys = FakeSys::default();
    sys.lines.lock().push_back("RESTORE".into());
    let (code, out, err) = exec(
        parse(&["backup", "restore", file.to_str().expect("utf8")]),
        &s.env,
        &sys,
    )
    .await;
    assert_eq!(code, 0, "{out} {err}");
    assert!(err.contains("imported"), "{err}");
    assert!(!err.contains("did not answer in time"), "{err}");
    assert_eq!(*received.lock(), data, "the file is streamed whole");
}
