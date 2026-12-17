<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42ce4e29-052b-4ef5-b4ac-f2d66fcd71fb -->
# vopnsensed: the vOPNsense controller

Requirements: APP-001..006, GUI-001, GUI-002, DAT-001..004, CFG-001

`vopnsensed` is the single controlling process of the appliance (design 1.3,
4). It runs as the unprivileged `vopnsense` user. It holds the state, runs
long operations, enforces approvals and serves the administrative API to the
native GUI, the browser GUI and `vopnsensectl`. Privileged work goes through
`vopnsense-privileged`, over a `SOCK_SEQPACKET` socket, with approval tokens.

This crate builds two binaries:

* `vopnsensed` (`src/main.rs`, logic in `src/daemon.rs`)
* `vopnsensectl` (`src/bin/vopnsensectl.rs`, logic in `src/ctl/`)

## Modes

| Mode | Started by | State | API |
|------|------------|-------|-----|
| normal | systemd: `--runtime-root-from /etc/vopnsense/install.toml` | `<runtime root>/state/vopnsense.db`, admin CA in `<root>/ca/admin/` | `/run/vopnsense/api.sock` (0660, group `vopnsense-admin`) and `https://127.0.0.1:47443` / `[::1]:47443` |
| setup | `run.sh` → `vopnsensectl open-gui` → `vopnsensed --setup` | ephemeral, in `$XDG_RUNTIME_DIR/vopnsense-setup` | abstract `@vopnsense-controller` and loopback HTTPS; setup subset only (other endpoints answer 503) |

Only one instance runs at a time (APP-004). Before touching any state,
every controller (setup mode included) binds the abstract socket
`@vopnsense-controller`; abstract names are host-global in the network
namespace, so this holds across users, project paths and state directories.
The controller serves its API on that socket too (in setup mode it is the API
socket). Normal mode also holds an exclusive `flock` on
`/run/vopnsense/controller.lock` (systemd `RuntimeDirectory=vopnsense`) and
on `<root>/state/controller.lock`. Setup mode holds `controller.lock` in its
private state directory. That directory is created with mode 0700, and an
existing one must be a real directory owned by the user with no group or
other access; otherwise the controller exits 78. A second instance exits
with code 75. The hidden options `--instance-socket @name` and `--lock-dir`
exist only so tests can use private names. Exit codes: 0 clean stop,
69 unavailable, 70 internal, 75 another instance, 78 configuration.
The daemon sends `READY=1`, `WATCHDOG=1` (when `WatchdogSec=` is set) and
`STOPPING=1`. SIGTERM stops accepting connections, drains open ones (10 s) and
removes the socket.

The approval key is read from the systemd credential `vopnsense-approval`
(`$CREDENTIALS_DIRECTORY`), or from `--approval-key`. If it is missing in
normal mode, the controller still starts but raises the critical alarm
`approval_key_missing`, and the helper refuses every privileged operation.

## Architecture (`src/`)

| Module | Role |
|--------|------|
| `app.rs` | `AppContext` (shared as `AppState = Arc<AppContext>`): settings, clock, `db`, event `bus`, `state`, `attention`, `ops`, `approvals`, `config_txn`, `auth`, admin TLS, runtime root, `ports`, `areas`, `setup` progress, `shutdown` token. `AppContext::build` wires the core. `AppContext::fake(dir)` / `fake_with(dir, mode)` build a fully in-memory app for tests. |
| `state.rs` | Inputs to `vop_domain::state::derive_state`, capabilities and alarms. Publishes `State`/`Capability`/`Alarm` events. Critical alarms become attention items. |
| `events.rs` | Event bus with sequence numbers and history (`GET /events`) and SSE streams with `resync` on lag. |
| `ops.rs` | Operation engine: per-domain serialization (VM, network, guest config, updates, CA), idempotent steps (`satisfied`), verify, reverse-order undo (complete or partial rollback), cancellation, persistence, restart recovery. A succeeded operation keeps its last progress report as its message. Attention items for operator operations longer than 5 s. |
| `approvals.rs` | Approval requests and decisions. Tokens are bound to the exact operation/plan hash, valid for 5 minutes and single-use. Operator actions are recorded as approvals (`authorize_action`). Pending requests left by a previous run are expired at start (their continuations are gone). Lapsed requests are marked expired by pruning; in the `approval` table, an undecided row past `expires_at` counts as expired. |
| `attention.rs` | Attention items, acknowledgement and per-user preferences (`attention-prefs.json` next to the DB). |
| `config_txn.rs` | Configuration transactions include drafts with optimistic concurrency, validation, plan with hash, approval (typed `APPLY` when disruptive), apply through the `ApplyPipeline` and import/export. A changed applied base returns a 409 with a three-way diff. Approve/apply answer 409 while a revision is being applied or another `guest-config` operation runs. The first step of every apply (`check-base`) rechecks the base once the operation holds the domain lock. |
| `auth.rs` | Peer-credential checks (live group lookup), one-time login tokens (redeemed only from a loopback connection whose client socket belongs to the uid the token was issued to: `Accounts::tcp_peer_uid`, `/proc/net/tcp{,6}` in production; a token presented by another uid is refused and stays valid for its owner), sessions (12 h idle / 7 d absolute, membership re-checked every 60 s), CSRF double submit, Host/Origin checks. Each session has a revocation token. A browser event stream ends at once on logout, and within one re-check interval after expiry or loss of membership. |
| `api/` | Axum router under `/api/v1`, plus middleware (security headers, loopback guard, authentication, setup gate, audit), core handlers, config handlers, web UI (SPA fallback). |
| `server.rs` | Unix socket and loopback HTTPS transports. Non-loopback binds are refused. Each connection carries a `ConnInfo` (peer uid or addresses). |
| `privileged_client.rs` | `PrivilegedPort` trait, framing over `SOCK_SEQPACKET` (≤ 32 KiB packets), `run_approved`, `FakePrivileged` (enforces helper admission). |
| `guest.rs` | `GuestLink` (mTLS to `vop-guestd`: typed `GuestClient` plus `call_json` for untyped endpoints) and `OpnApiLink` slots. |
| `admin_tls.rs` | Local admin CA and server certificate: load or create, reissue near expiry (`renew_if_due`). |
| `ticks.rs` | State tick, runtime-root health check every 10 s on the blocking pool with a 5 s limit (`RuntimeStorage` capability plus critical alarm; a hung device counts as failed and never stalls the watchdog), approval pruning, daily admin certificate renewal while running, watchdog. |
| `instance.rs` | Single instance: the abstract instance socket (`InstanceGuard`) and the `flock` (`InstanceLock`). |
| `daemon.rs` | Command line, mode selection, production ports, serving, shutdown. Setup-to-service handover (design 4.3): a normal-mode controller waits up to `--handover-wait-secs` (30 s) for the instance socket and the HTTPS port; a setup-mode controller stops by itself when the install pointer (`/etc/vopnsense/install.toml`) appears, or after its own polkit installer run succeeded. |
| `ctl/` | `vopnsensectl` commands: HTTP over the Unix socket. `VOPNSENSE_API_SOCK` (a path or `@name`) overrides the default socket. |
| `sys/` | OS adapters (excluded from unit coverage): account lookups, the SEQPACKET socket, sd_notify, `vopnsensectl` process/terminal effects. |
| `areas/` | The four functional areas (see below). |

## The area contract

Each area is a directory under `src/areas/` with its own state and routes. An
area changes only its own files. Every `mod.rs` provides:

* **`pub struct <Area>`**: the area's state, created with `Default` in
  `areas::Areas`. Reach it as `ctx.areas.lifecycle`,
  `ctx.areas.config_security`, `ctx.areas.proxy_ca_cache` or
  `ctx.areas.maintenance`. Keep mutable state behind its own locks.
* **`pub fn routes() -> Router<AppState>`**: the area's design-20.2
  endpoints. Paths come from `vop_contracts::api::paths` and are relative to
  `/api/v1`. The core router merges them behind authentication, CSRF, the
  setup gate and auditing. Handlers get the context with `State(ctx):
  State<AppState>` and the authenticated operator with
  `api::extract::Operator`. Use `api::extract::{Json, Path, Query}` so that
  bad input gets the contract error body. Return
  `error::ApiResult<T>`. A long-running endpoint answers with
  `api::accepted(operation_id)` (202). Each endpoint is a 501 stub
  (`areas::not_implemented`) until the area implements it.
* **`pub async fn start(ctx: AppState)`**: background work, spawned once in
  normal mode after the core is up. Stop when `ctx.shutdown` is cancelled.
* **Hooks used by the core**: `config_security::apply_pipeline(&ctx)`
  returns the `config_txn::ApplyPipeline` that turns a configuration plan
  into steps. It is installed with `ctx.config_txn.set_pipeline`. A hook
  that keeps the context must hold `Weak<AppContext>` (`Arc::downgrade`),
  not an `Arc`.

Area responsibilities:

| Area | Owns |
|------|------|
| `lifecycle` | setup runtime root and activation, the rogue DHCP gate (`rogue_dhcp::check`, NET-004: activation step "rogue DHCP check" before the host network changes, and the config pipeline's first step `rogue-dhcp-check` through `ApplyPorts::rogue_dhcp_check` whenever a network's DHCP goes from off to on; the helper's read-only `DhcpProbe` on the LAN NIC, a foreign offer raises the critical `rogue-dhcp-server` alarm and refuses, an incomplete probe refuses, a clean one clears the alarm), the startup sequence (moves the state out of `Starting`), host inventory and prerequisites, VM, network, failure handling and recovery wiring, `ctx.setup` progress, filling `ctx.ports.guest` / `ctx.ports.opn_api` after enrollment |
| `config_security` | apply pipeline, filtering, IDS, exceptions, guest stream ingestion, security events, protected export (`POST /config/export`) |
| `proxy_ca_cache` | clients, enrollment and probes, proxy, inspection CA (package, download page, rotation), cache, quarantine, AV limits |
| `maintenance` | updates, versions, OPNsense image retention (`GET /images`, IMG-002: the stored verified images classified by the last retention run recorded in `images/retention.json` as latest verified, previous known-good or in use, the released files and every limitation), advisories, backups and restore (including the import of an external `.vopbak` with `PUT /backups/{id}`: streamed into a hidden partial file of at most 4 GiB, manifest read from that file (never the whole upload in memory), linked under its original name without replacing anything; identical content (compared in chunks) is accepted again, different content is 409; the answer is built from the manifest just read; `vopnsensectl backup restore <file>` streams every readable local file it is given with a size-scaled timeout (at least 60 s plus 1 s per 20 MiB), so the file named is the one restored: a different file under a stored backup's name stops with the 409 and restores nothing, and an unreadable file falls back to the controller's stored copy only when the controller lists that id), diagnostics (the bundle's logs hold the journal of the vOPNsense units and, as `host-journal.txt` with its own 1000-line budget, that of `systemd-oomd.service`), telemetry export (a metrics export can be limited to named metrics, `TelemetryExportRequest.metrics`; more than 64 names is refused with 400 before an operation starts, a dataset the telemetry store does not hold with 501) |

### Adding an operation

```rust
use crate::ops::{FnStep, OpSpec, StepError};
let step = FnStep::new("Start the VM", Arc::new(move |cx| Box::pin(async move {
    cx.report("starting");
    // ... side effect through ctx.ports ...
    Ok::<(), StepError>(())
})))
.with_check(/* already satisfied? */)
.with_verify(/* post-condition */)
.with_undo(/* reverse action */);
let id = ctx.ops.submit(
    OpSpec::new("vm.start", ResourceDomain::Vm).step(step).by(Some(op.actor), op.origin),
)?;
Ok(api::accepted(id))
```

Steps that are already satisfied are skipped. If a step fails or the
operation is cancelled, the completed steps are undone in reverse order. The
result is `RolledBack` + `Complete`, or `Failed` + `Partial` when some step
cannot be undone. Operations of the same `ResourceDomain` run one at a time.
A step that panics counts as a failed step: rollback and the terminal state
happen as usual. The panic text is logged, and operators see a generic
message. A panicking finish hook is logged as well.

### Privileged operations

Call `privileged_client::run_approved(port, &ctx.approvals, &actor, kind,
op, summary)`. It records the operator action as an approval, mints a token
bound to the exact `PrivOp` and sends it. The helper checks the token again.
When an operation needs a separate approval, use `ctx.approvals.request(req,
Some(continuation))`; the continuation runs with a fresh token once the
operator approves.

### Typed confirmations

Disruptive actions are confirmed with the fixed phrases in `src/confirm.rs`,
which equal `vop_contracts::confirm` (generated for the GUIs into
`ui/shared/src/generated/constants.ts`): `APPLY` for a disruptive
configuration plan (also sent as `confirmation` on `PUT /ids/mode` when the
mode switch's plan is disruptive; a refused switch leaves no draft),
`APPROVE` for a disruptive approval request, and so on.
For approval requests, `vop_domain::approval::Approval::decide` expects the
impact text itself. The controller accepts either the impact text (checked
exactly as the domain checks it) or the phrase `APPROVE`. The phrase stands
for the impact text that the GUI shows next to the input field. This is a
recorded deviation from design 7.3 step 3, which has the operator type the
impact summary.

## Non-contract endpoints

`vopnsensectl` and the GUI use these endpoints, which are not in
`vop_contracts::api::ENDPOINTS` (the one-time protected export download
`GET /config/exports/{id}` and the backup import `PUT /backups/{id}` are
contract endpoints):

* `POST /api/v1/session/login-token` (Unix socket only): the one-time
  browser URL `https://127.0.0.1:47443/login#ott=…`. `vopnsensectl open-gui`
  never passes it on a command line: it writes a 0600 launch page
  (`$XDG_RUNTIME_DIR/vopnsense-login.html`, meta refresh) and opens that.
* `GET /api/v1/session/admin-ca`: the admin CA certificate (PEM), used by
  `vopnsensectl trust-admin-cert`.
* `GET /api/v1/config/drafts/{id}` reads a draft without changing it.
  After a successful patch, the old draft's `replaced_by` identifies its
  successor. An explicit discard leaves no successor. An activation that
  fails before consuming its approval retires that approval and links a
  fresh editable draft if the base is unchanged and no newer draft is
  open. The controller serializes edits and rechecks the draft and its
  applied base before saving a plan computed asynchronously.
* `GET /api/v1/diagnostics/{id}` and `GET /api/v1/diagnostics/{id}/download`:
  a diagnostics result and its bundle.
* `GET /api/v1/backups/{id}/download`: a backup file.

## Tests

```sh
export CARGO_TARGET_DIR=$HOME/.cache/vopnsense-dev/targets/controller
cargo test -p vopnsensed --locked
cargo clippy -p vopnsensed --locked --all-targets
cargo llvm-cov -p vopnsensed --locked --summary-only \
  --ignore-filename-regex '(/sys/|/main\.rs$|/bin/|shared/|services/(certificates|host|virtualization|network|opnsense|recovery|filtering|proxy|malware|cache|telemetry|maintenance|privileged)/|/\.cargo/registry/|/rustc/)'
```

All tests are hermetic: temporary directories, fake ports, and only servers
the tests start themselves on `127.0.0.1` and Unix sockets.
`tests/process_e2e.rs` runs the real binaries in setup mode inside a
temporary directory.

## Enrolled set and recovery table ownership (design 13.2, 15.3)

Every recomputation of the classification
(`proxy_ca_cache::clients::refresh_tables`) forwards the enrolled set
(`vop_recovery::EnrolledSet`, exactly the `vop_enrolled4/6` content the
proxy area would push) to recovery with `Lifecycle::enrolled_changed`
*before* it checks table ownership, so an inspection outage blocks
(fail-closed: `vop_inspect_down4/6`, states killed) or routes (fail-open:
`vop_failopen`) the current enrolled clients, addresses learned during the
outage included, and restores exactly them on exit. The set is forwarded
(and the proxy area pushes its own tables) only once it is *known*: the
classifier holds guest observations of this process (a lease read or NDP
entries; `EnrollState::grounded`), or no client is eligible for the
tables. A classification without observations is empty and would replace
the previous run's membership with nothing.

The lifecycle area keeps the last set in memory and in `lifecycle.json`
(`store::Persisted::enrolled`, written when it changes). Every new
recovery runtime (`lifecycle::recovery::start`) gets the current set
before its first health input: the one forwarded in this process, else the
one the previous controller run persisted (what the guest's persisted
`vop_enrolled4/6` hold), else a classification of the guest's leases read
at once (`clients::enrolled_now`, bounded by 5 s). So a controller that
starts into an already-failed guest (VM running, or booted by the startup
sequence with every recovery table rewritten before the links are raised)
blocks or routes the enrolled clients at once and never empties the
guest's enrolled tables; only a first start without a persisted set and
with an unreachable guest starts recovery without a set (logged). The
proxy area also classifies once when it starts instead of after its first
15 s tick. `start` holds `Lifecycle`'s forward lock from reading the set
until the runtime handle is installed, and `enrolled_changed` stores and
sends under the same lock, so a set forwarded meanwhile reaches the new
runtime.

Ownership: recovery's guest port takes `Lifecycle::enrolled_tables_writer`
and marks the tables owned (`claim_enrolled_tables`) before each table
write; the proxy area holds the same guard for its whole refresh (the
link-layer withdrawal before the tables, the ownership check
`clients::recovery_owns_tables`, the address push and the link-layer
policy after them), so its pushes either land before recovery's write or
see the claim and are held back, and a full link-layer policy never
reaches the guest after recovery's fail-open withdrawal. The status
watcher updates the flag from the latest published status under a lock
shared with the claim (`vop-recovery` publishes a status before
dispatching its writes).

## Link-layer classification (design 15.3)

`areas::proxy_ca_cache::link_layer` keeps the guest's `vop_ether` anchor in
step with enrollment (`PUT /v1/pf/link-layer`, PRX-003/PRX-007). Every table
refresh (`clients::refresh_tables`: enroll, de-enroll, disable, CA stop and
resume, and the 15 s background tick) recomputes the policy: MACs leaving
the enrolled set are withdrawn *before* the address tables change
(`LinkLayerPolicy::restricted_to`), the full policy is pushed *after* them.
A withdrawal that does not reach the guest (transport error, 500) is
retried once; the table push then waits for it (`link_layer::hold_tables`,
at most `WITHDRAWAL_HOLD_LIMIT` = 4 refreshes in a row), so a client being
withdrawn keeps its addresses in the tables while its MAC may still be
tagged. While recovery owns the tables (`link_layer::Desired`): under
fail-open nothing is tagged (an inspection outage empties
`vop_enrolled4/6`), under fail-closed only withdrawals are pushed.
Recovery's guest port calls `link_layer::before_recovery_tables` before
each write of `vop_enrolled4/6`, so the fail-open withdrawal is on the
guest before the tables are emptied; the full policy returns with the
first refresh after recovery releases the tables. A failed or ineffective
push stays dirty and raises the `link-layer-classification` warning (its
text says when clients being withdrawn may be refused). Every second tick
`link_layer::verify` reads `GET` from the guest: a guest holding another
policy (`policy_sha256` differs from the digest of the last push, or the
rule counts differ: reinstalled, restored from a snapshot) or reporting it
not effective is pushed again and alarmed; the alarm clears on the next
effective push or verification.

## clamd verdicts (design 11.5, 17.1, 19; AV-001, AV-004)

`config_security::ingest::clamd` turns the `clamd` stream source (clamd's
own log, `LogTime yes`, written through guestd's composed `clamd.conf`) into
antivirus security events (`Component::Antivirus`, category `malware`).
Only `<ctime> -> <target>: <signature> FOUND` lines are verdicts (with or
without `ExtendedDetectionInfo`'s `(<hash>:<size>)`); every other line
(start-up, `SelfCheck`, `OK`, `ERROR`/`WARNING`, clamd's rotation notices,
partial or binary lines) is ignored without a parse error.
`Heuristics.Limits.Exceeded.*` becomes `limit_exceeded_known` (as vop-icapd
maps it), any other signature `malware_detected`. The `ctime` is read as
UTC (the guest's time zone is `Etc/UTC`); a line without it uses the
ingest time. The target decides the rest:

| Target | Client | Handling |
|--------|--------|----------|
| `instream(local)` | vop-icapd (`INSTREAM` over the Unix socket: limits probe, reinspection) | skipped, counted in `clamd_icapd_skipped` (vop-icapd reports through `icapd`); a manual `clamdscan --stream` over the Unix socket is skipped too |
| `/…/CI_TMP_*` | c-icap `clamd_mod` (`zSCAN` over loopback TCP) | action `blocked`, severity high (limits: medium), published and stored |
| `/…/CI_TMP_*` with an EICAR signature | guestd's c-icap self-check (once per c-icap pid) **or** a client's EICAR test download | severity `info`, action `blocked`, description says it cannot be told apart; published and stored like the others, also counted in `clamd_possible_selfchecks` |
| other paths, `fd[N]`, `instream(<ip>@<port>)` | on-demand scans by local clients | action `alerted`, published and stored |

Events carry no client, address, URL, transaction or path (clamd's log
does not attribute c-icap scans); the ID is `clamd:<inode>:<offset>:<outcome
kind>`. Every consumer counts the same records: a possible self-check is
on the bus (live event view, `av_detections` of the live metrics) and in
telemetry (FLT-002 statistics: one malware detection and one block), so
each c-icap start adds one `info` EICAR detection everywhere (expected
noise, design 0.3 and operations 4.8), and a client's EICAR test through
c-icap (AT-15) is visible live and recorded (AV-003). Filter on severity
`info` or the description to tell them from real detections.

Not yet run live: the parser follows clamd 1.5's log format and is tested
with hand-written clamd 1.5 lines only. Known gap (shared with vop-icapd's own
limit events): the live metrics count every `malware`-category event in
`av_detections`, limit hits (`limit_exceeded_known`) included, while the
FLT-002 statistics count those as `incomplete_scans`, so a clamd
`Heuristics.Limits.Exceeded` verdict raises the one but not
`malware_detections`.

## Lifecycle notes (stage-5 fixes)

* Setup mode has no privileged helper: `POST /setup/runtime-root` records a
  root the operator cannot create as pending (the installer creates it),
  `POST /host/prerequisites/install` answers with what to do instead, and
  `POST /setup/activate` checks only the OS gate before running
  `pkexec vopnsense-install --runtime-root <p> --handover`. A missing
  polkit agent is reported as such (with the terminal command), not as a
  denial. Setup-mode drafts are not carried over (the operation message
  says so).
* The installed controller keeps the runtime root of `install.toml`:
  `POST /setup/runtime-root` with another path answers `invalid_state`
  with the reinstall remedy (`scripts/host/install-service.sh
  --runtime-root <path>`; data is not moved). The tmpfiles ACL conf, the
  `ReadWritePaths` drop-ins, the helper and the next start all name the
  installed root, and the sandboxed controller cannot rewrite them. The
  installed root always exists while the controller runs: `daemon.rs`
  opens it at start (`RuntimeRoot::open` with the UUID of `install.toml`),
  and a missing or replaced root stops the start with
  `DaemonError::Unavailable` (exit 69). The remedy is restoring the
  directory with its marker, or the same reinstall, which creates an empty
  root and records its UUID.
* Host advisories (PRE-002; design 0.3 "Host advisories"):
  `evaluate_prerequisites` adds `HostPort::advisories(roles)`
  (`HostDiscovery::host_check`) to the prerequisite report's `advisories`
  and `notes`; they never enter `blocking`. The roles come from
  `support::host_check_config`: the applied configuration while
  activated, otherwise the newest open draft (the one the wizard
  activates), so after deactivate-and-restore, which keeps the applied
  revision, `GET /host/prerequisites` evaluates the draft's roles. The
  activation's "check prerequisites" step passes the draft it activates
  (`evaluate_prerequisites_for`). The activation step "check
  prerequisites" records the warnings (one `warnings: a | b` line) with
  `StepCx::note_step`, which sets the running step's `message` (kept after
  the step ends, unlike `StepCx::report`, which later reports and the
  final message replace). Tested by `host_advisories_do_not_block_activation`
  and `ops::tests::step_note_outlives_later_reports`.
  `vopnsensectl host check` without a controller runs
  `HostDiscovery::local_check` on its own runtime; in text mode it prints
  each warning as a `warning:` line on stderr after the JSON, with the exit
  code unchanged.
* Host administration path (HW-01; design 0.3 "Host administration
  path"): `areas::lifecycle::admin_path::ensure_admin_path` runs
  `HostPort::advisories` with the roles of the configuration being
  applied, records the `access.*` warnings on the step and, when one is
  `ack_required`, requests one approval (typed `APPROVE`) through
  `exclusivity::request`/`decided`; a denial, an expiry or no operator
  fails the step. Activation runs it as the step "host administration
  path" right after "check prerequisites"; the config pipeline runs it as
  `host-admin-path` (`ApplyPorts::acknowledge_host_access`, a no-op in
  `NoPorts`) when an applied configuration exists and `roles_changed`
  (stable identity of WAN or LAN). The activation step records the roles
  it checked (`admin_path::record_checked`), and the pipeline leaves the
  step out while that activation runs and applies the same roles
  (`admin_path::checked_by_running_activation`): a re-activation after
  deactivate-and-restore applies with the kept revision as the previous
  configuration, and by then its topology step has already moved the
  NICs. Tested by
  `host_administration_path_is_acknowledged_before_the_host_changes`,
  `denied_administration_path_aborts_with_nothing_changed`,
  `reactivation_with_new_roles_checks_the_administration_path_once`,
  `changed_interface_roles_check_the_administration_path_first` and the
  module's own tests.
* Draft validation host warnings (HW-05): `POST
  /config/drafts/{id}/validate` appends
  `areas::lifecycle::host::draft_host_warnings`, the warning-severity
  issues of `vop_network::validate::validate_network` for the draft. The
  NICs come from the cached inventory, else from `HostPort::nics`
  (`HostDiscovery::managed_nics`: no ethtool, `networkctl`/`nmcli` only
  while their service runs). `HostPort::nics` returns a `NicList`: the
  NICs plus the errors `managed_nics` reported (as `component: message`).
  When there are errors, one more warning on `interfaces` says the NIC
  facts are incomplete and which warnings may be missing. Not stored
  with the draft; `valid` is unchanged. Tested by
  `draft_warnings_say_when_the_nic_facts_are_incomplete`,
  `draft_validation_adds_host_warnings_without_changing_validity` (no
  inventory is collected) and
  `draft_validation_uses_the_cached_inventory_and_leaves_errors_out`.
* Bootstrap firewall hint (HW-03): a failed bootstrap, or a `vop-guestd`
  that does not answer after it, gets the first input-path firewall
  warning of the cached prerequisites report appended
  (`vop_host::firewall::drops_guest_connections`; the ids are
  `vop_contracts::api::GUEST_INPUT_FIREWALL_IDS`, which the UI gets from
  the generated `constants.ts`). Tested by
  `a_failed_bootstrap_names_the_host_firewall` and
  `a_silent_guest_agent_after_the_bootstrap_names_the_host_firewall`.
* Guest snapshots: a snapshot whose VM directory the controller user
  cannot write fails before the domain is touched, naming the remedy (run
  `scripts/host/install-service.sh` again, which restores
  `vopnsense:vopnsense` 0750 on `<root>/vm`).
* FAIL-001: with fail-open selected the `fallback` capability is mandatory;
  it is verified only after the helper's `FallbackValidate` dry run of the
  stored profile, and every render/store/validation failure marks it failed.
* IMG-001: provisioning downloads only the newest release of a qualified
  series (`vop_opnsense::images::discover_qualified` with
  `provision::is_qualified`); newer unqualified releases are reported.
* REQ-005: a guest reporting an OPNsense series without a compatibility
  entry is refused at render time (`pipeline::release_caps`, critical alarm
  `unsupported-guest-release`); the default series is assumed only while
  the guest version is unknown.
* Qualification matching (UPD-001, UPD-003; design 0.3 "Guest OPNsense
  version"): the guest reports the full OPNsense core version as
  `opnsense-version -v` prints it (`26.7.11p1`), the firmware status the
  core package spelling (`26.7.11_1`); qualification records may be keyed
  by a series (`26.7`) or a patch level in either spelling. The running
  record (`maintenance::sources::running_record`), the guest bundle
  compatibility (`sources::bundle_compatibility`) and the major-upgrade
  result check (`sources::major_upgrade_reached`) compare with
  `vop_opnsense::compat::opnsense_version_matches`, never with string
  equality: both spellings of a patch level match, a series record covers
  the series' release versions (not pre-releases or development builds).
  The most specific record decides (`most_specific_opnsense`): a
  patch-level record for the installed guest bundle overrides the series
  records, so `[26.7 qualified, 26.7.12_1 incompatible]` gives an installed
  `26.7.12_1` no running record (never shown qualified); with the bundle
  unknown every bundle's records count. vop-maintenance's
  `inventory_entry`/`matrix_compatible` apply the same rule themselves.
  `sources::resolve_for_firmware(matrix, running, installed, firmware_status)`
  still resolves series records for the installed and offered versions
  (a series record is never copied onto a patch level with its own
  record), drops a running record the matrix refuses for the version the
  firmware now reports, and derives the running record from the firmware's
  installed version and the inventory's bundle when the backend has none
  (the first check after an install). The advisory evidence pairs come
  from `sources::running_evidence` on both sides (recorded by
  `SystemBackend::advisories`, read by `versions::gate`), naming the
  installed patch level in package spelling.
* Guest firmware snapshots (UPD-004, design 22 and 0.3 "Updates (22)"):
  `maintenance::updates::guest_snapshot` coordinates the snapshot with the
  VM lifecycle. The commit is vop-maintenance's online `blockcommit
  --active --pivot`; a domain the update left shut off is started first
  through `vm::bring_up` (boot guard, links down, recovery in boot mode).
  The `SnapshotSlot` holds a `SlotState` (`Empty`, `Taken` or
  `Committing`): once `blockcommit` was issued without success the undo
  refuses to revert ("not reverted"), the overlay and saved XML are kept
  and the critical alarm `vm-snapshot-intervention` is raised with the
  manual steps (no automatic clear). A cleanup failure after the pivot is a warning. The
  revert stops recovery, calls `Lifecycle::expect_stop` when the domain
  runs, executes the rollback and always restarts the VM through
  `vm::bring_up`; on an appliance that is not activated the result is
  "reverted, but the VM could not be started".
* Activation and standalone configuration applies that change host topology
  record the helper's verified backup ID in `lifecycle.json` before changing
  the bridges. A failed capture or record write blocks the change. The list
  retains the first entry and up to 49 newer ones, in creation order.
  The activation's host-topology step restores that attempt's capture
  itself when it fails (the helper may already have written files). On
  success it records the helper's result message on the step
  (`note_step`: the bridge netfilter keys turned off and the HW-05
  warnings about NetworkManager still managing a role NIC or an address
  left on it); the configuration apply's `host-topology` step does the
  same (`ApplyPorts::apply_host_topology` returns the message).
* The activation's boot guard step also loads the route guard `inet
  vopnsense_failclosed` (`recovery::route_guard_on`, approval-exempt,
  persisted by the helper; HW-04). Its undo removes only the boot guard;
  the route guard (table and persisted file) is removed by the
  host-topology step's undo after `RestoreHostNetwork` succeeded, as in
  deactivate-and-restore, so a failed restore leaves the host closed.
  When the route guard cannot be loaded the step removes the boot guard
  it loaded before failing. The route guard stays loaded
  after activation, and recovery's configuration carries it
  (`RecoveryConfig.route_guard`, `Step::RouteGuard`).
* `vm::bring_up` (controller start, VM start, the end of a guest
  snapshot operation) calls `recovery::ensure_route_guard` after its boot
  guard step: it asks the helper for `HostForwardingStatus`
  (`recovery::forwarding_status`) and loads the route guard when neither
  `route_guard_loaded` nor `fallback_loaded` is set. Best effort: a
  failure is logged and the bring-up goes on. This covers installs
  activated before the guard existed and a `nft flush ruleset` from a stop
  or restart of `nftables.service`; the host check's remedy after such a
  flush is to restart `vopnsensed.service`. An adopted (running) VM still
  never gets the boot guard. Tested by
  `route_guard_is_loaded_only_when_missing_outside_fail_open` and
  `lifecycle_startup::startup_keeps_links_down_until_healthy` (status
  query after the boot guard, no route guard load when it is reported
  loaded).
* While vOPNsense is activated, `host::evaluate_prerequisites_for` asks the
  helper for `HostForwardingStatus` and adds
  `vop_host::forwarding::route_guard_advisories` (the warning
  `forwarding.route_guard` when the route guard is missing outside
  fail-open), or a note that the state is unknown when the helper does
  not answer. Tested by
  `route_guard_state_comes_from_the_helper_while_activated`.
* `POST /network/deactivate-restore` requires `DEACTIVATE` and uses the
  requested ID from `GET /network/host-captures`, defaulting to the first
  entry. Recovery is exclusive with VM, network, guest configuration and
  update operations. Startup shares the network lock. After
  `ValidateHostCapture` succeeds, the controller waits for queued
  recovery actions to finish before checking and stopping the VM.
  `vop_network::capture::restore_ops` needs no live NIC discovery, so
  recovery works after a failed first activation. The controller skips
  `FallbackDeactivate` until a revision has been applied. After restoring
  the host network it persists deactivation before disabling autostart.

