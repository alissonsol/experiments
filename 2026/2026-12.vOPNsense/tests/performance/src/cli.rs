//! Requirements: TEST-P01, TEST-P02, TEST-P03, TEST-P04, TEST-P05, PERF-002, PERF-003, QUAL-003,
//! QUAL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f9c7b0-2e09-409e-bcc6-722859913e46
//!
//! Command-line interface of `vop-loadgen`:
//!
//! * `iperf-command` prints the TEST-P01 iperf3 command line;
//! * `iperf-trial` runs (or reads) one iperf3 TCP trial and writes evidence;
//! * `iperf-udp` runs (or reads) one UDP loss report (no threshold);
//! * `http-trial` runs one TEST-P02..P04 trial and writes evidence;
//! * `prepopulate` downloads, verifies and checks residency of the TEST-P04
//!   hit objects;
//! * `matrix` evaluates all recorded trials of a run.
//!
//! Every executed trial gets its own write-once attempt record; a client
//! setup that does not match the recorded cell (scheme, proxy, trust) makes
//! the trial `blocked`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};

use crate::driver::{self, DriverConfig, ObjectPlan};
use crate::evidence::{self, EvidenceWriter, TrialEvidence};
use crate::goodput::{self, OBJECT_SIZE, REQUIRED_FLOWS, Verdict};
use crate::iperf::{self, CommandRunner};
use crate::matrix::{AccessType, CellId, Direction, Family, Profile, SecurityMode};
use crate::origin_log::{self, Expectation};

/// Evidence directory (relative to the run) of prepopulation records.
pub const PREPOPULATION_DIR: &str = "TEST-P04/prepopulation";
/// Schema of prepopulation records.
pub const PREPOPULATION_SCHEMA: &str = "vop-loadgen/prepopulation/v1";

/// Performance tooling for vOPNsense qualification (spec Section 18).
#[derive(Debug, Parser)]
#[command(name = "vop-loadgen", version)]
pub struct Cli {
    /// Command.
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print the TEST-P01 iperf3 command.
    IperfCommand(IperfTarget),
    /// Run (or read) one TEST-P01 TCP trial and record evidence.
    IperfTrial(IperfTrialArgs),
    /// Run (or read) one UDP loss report (PERF-003) and record evidence.
    IperfUdp(IperfUdpArgs),
    /// Run one TEST-P02..P04 HTTP(S) trial and record evidence.
    HttpTrial(HttpTrialArgs),
    /// Download and verify the TEST-P04 objects, then prove they are resident.
    Prepopulate(PrepopulateArgs),
    /// Evaluate the trial matrix of a run.
    Matrix(MatrixArgs),
}

/// iperf3 target.
#[derive(Debug, Clone, Args)]
pub struct IperfTarget {
    /// iperf3 server (WAN-side peer).
    #[arg(long)]
    pub server: String,
    /// iperf3 server port.
    #[arg(long)]
    pub port: Option<u16>,
    /// IP family (`ipv4`, `ipv6`).
    #[arg(long)]
    pub family: Family,
    /// Direction (`upstream`, `downstream`, `bidirectional`; `udp-upstream`
    /// and `udp-downstream` print the UDP report command).
    #[arg(long)]
    pub direction: Direction,
    /// iperf3 executable.
    #[arg(long, default_value = "iperf3")]
    pub iperf3: String,
}

/// Evidence location and trial identity.
#[derive(Debug, Clone, Args)]
pub struct TrialIdentity {
    /// Security mode declared for the trial (`ids`, `ips`).
    #[arg(long)]
    pub mode: SecurityMode,
    /// Trial number (1..=3).
    #[arg(long)]
    pub trial: u32,
    /// Evidence root directory (e.g. `<runtime-root>/evidence`).
    #[arg(long)]
    pub evidence_root: PathBuf,
    /// Run id (directory name under the evidence root).
    #[arg(long)]
    pub run_id: String,
    /// Free-form JSON file describing the recorded security configuration.
    #[arg(long)]
    pub configuration: Option<PathBuf>,
}

/// Arguments of `iperf-trial`.
#[derive(Debug, Clone, Args)]
pub struct IperfTrialArgs {
    /// Target.
    #[command(flatten)]
    pub target: IperfTarget,
    /// Identity.
    #[command(flatten)]
    pub id: TrialIdentity,
    /// Evaluate an existing `iperf3 -J` output instead of running iperf3.
    #[arg(long)]
    pub from_json: Option<PathBuf>,
}

/// Arguments of `iperf-udp`.
#[derive(Debug, Clone, Args)]
pub struct IperfUdpArgs {
    /// Target (`--direction upstream|downstream`).
    #[command(flatten)]
    pub target: IperfTarget,
    /// Offered UDP load (`iperf3 -b`).
    #[arg(long, default_value = iperf::DEFAULT_UDP_BITRATE)]
    pub bitrate: String,
    /// Identity.
    #[command(flatten)]
    pub id: TrialIdentity,
    /// Evaluate an existing `iperf3 -u -J` output instead of running iperf3.
    #[arg(long)]
    pub from_json: Option<PathBuf>,
}

/// Client options shared by HTTP commands.
#[derive(Debug, Clone, Args)]
pub struct HttpClientArgs {
    /// Origin base URL as seen by the client (through the appliance).
    #[arg(long)]
    pub base: String,
    /// Origin base URL for `/hash` (a direct, non-intercepted path);
    /// defaults to `--base` (fetched without the proxy).
    #[arg(long)]
    pub hash_base: Option<String>,
    /// Explicit proxy URL (explicit access type only).
    #[arg(long)]
    pub proxy: Option<String>,
    /// PEM bundle of CAs the download client trusts (the inspection CA).
    #[arg(long)]
    pub ca: Option<PathBuf>,
    /// PEM bundle of the origin's own test CA, trusted only by the direct
    /// `/hash` client; it must not be in `--ca` for inspected HTTPS.
    #[arg(long)]
    pub origin_ca: Option<PathBuf>,
    /// The origin's server certificate (PEM); responses presenting it were
    /// not intercepted and never count for inspected HTTPS.
    #[arg(long)]
    pub origin_cert: Option<PathBuf>,
    /// Concurrent flows.
    #[arg(long, default_value_t = REQUIRED_FLOWS)]
    pub flows: usize,
    /// Object size in bytes.
    #[arg(long, default_value_t = OBJECT_SIZE)]
    pub size: u64,
}

/// Origin administrative access.
#[derive(Debug, Clone, Args)]
pub struct OriginAdminArgs {
    /// Origin admin base URL (direct) for `/admin/stats` and `/admin/log`.
    #[arg(long)]
    pub origin_admin: Option<String>,
    /// Origin admin token.
    #[arg(long, env = "VOP_ORIGIN_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
}

/// Arguments of `http-trial`.
#[derive(Debug, Clone, Args)]
pub struct HttpTrialArgs {
    /// Profile (`p02`, `p03`, `p04`).
    #[arg(long, value_parser = Profile::parse_loose)]
    pub profile: Profile,
    /// IP family.
    #[arg(long)]
    pub family: Family,
    /// Proxy access type (`transparent`, `explicit`).
    #[arg(long)]
    pub access: AccessType,
    /// Identity.
    #[command(flatten)]
    pub id: TrialIdentity,
    /// Client options.
    #[command(flatten)]
    pub client: HttpClientArgs,
    /// Origin admin access.
    #[command(flatten)]
    pub admin: OriginAdminArgs,
    /// Appliance source address as seen by the origin (repeatable); origin
    /// deliveries from it (or carrying `Via`) back cache misses.
    #[arg(long = "appliance-source")]
    pub appliance_sources: Vec<IpAddr>,
    /// Warm-up seconds.
    #[arg(long, default_value_t = goodput::WARMUP_SECONDS as f64)]
    pub warmup_secs: f64,
    /// Measured window seconds.
    #[arg(long, default_value_t = goodput::MEASURED_SECONDS as f64)]
    pub measured_secs: f64,
    /// Seconds allowed for in-flight responses after the window.
    #[arg(long, default_value_t = 120.0)]
    pub grace_secs: f64,
    /// Seed prefix of the prepopulated hit objects (TEST-P04).
    #[arg(long, default_value = "p04-hit")]
    pub hit_prefix: String,
    /// Number of prepopulated hit objects (TEST-P04).
    #[arg(long, default_value_t = 64)]
    pub hit_objects: usize,
    /// Appliance inspection evidence (schema `vop-loadgen/inspection/v1`)
    /// for this run, cell and trial; required for a pass.
    #[arg(long)]
    pub inspection_evidence: Option<PathBuf>,
    /// Seconds to wait after the trial for the inspection evidence to appear.
    #[arg(long, default_value_t = 0.0)]
    pub inspection_wait_secs: f64,
}

/// Arguments of `prepopulate`.
#[derive(Debug, Clone, Args)]
pub struct PrepopulateArgs {
    /// Client options.
    #[command(flatten)]
    pub client: HttpClientArgs,
    /// Origin admin access (required to prove residency).
    #[command(flatten)]
    pub admin: OriginAdminArgs,
    /// Seed prefix.
    #[arg(long, default_value = "p04-hit")]
    pub hit_prefix: String,
    /// Number of objects.
    #[arg(long, default_value_t = 64)]
    pub hit_objects: usize,
    /// Overall timeout in seconds (per pass).
    #[arg(long, default_value_t = 1800.0)]
    pub timeout_secs: f64,
    /// Evidence root directory (with `--run-id`) for the prepopulation record.
    #[arg(long, requires = "run_id")]
    pub evidence_root: Option<PathBuf>,
    /// Run id of the TEST-P04 trials that rely on this prepopulation.
    #[arg(long, requires = "evidence_root")]
    pub run_id: Option<String>,
}

/// Arguments of `matrix`.
#[derive(Debug, Clone, Args)]
pub struct MatrixArgs {
    /// Evidence root directory.
    #[arg(long)]
    pub evidence_root: PathBuf,
    /// Run id.
    #[arg(long)]
    pub run_id: String,
    /// Profiles to evaluate (default: all).
    #[arg(long = "profile", value_parser = Profile::parse_loose)]
    pub profiles: Vec<Profile>,
}

/// Process exit code for a verdict.
pub fn exit_code(v: Verdict) -> u8 {
    match v {
        Verdict::Pass => 0,
        Verdict::Fail => 3,
        Verdict::Blocked => 4,
    }
}

fn secs(name: &str, v: f64) -> anyhow::Result<Duration> {
    if !v.is_finite() || v < 0.0 {
        bail!("{name} must be a non-negative number of seconds");
    }
    Ok(Duration::from_secs_f64(v))
}

fn read_text(path: &PathBuf) -> anyhow::Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

fn read_opt(path: &Option<PathBuf>) -> anyhow::Result<Option<String>> {
    path.as_ref().map(read_text).transpose()
}

fn fingerprints(path: &PathBuf) -> anyhow::Result<BTreeSet<String>> {
    Ok(driver::pem_fingerprints(&read_text(path)?)
        .with_context(|| format!("parsing {}", path.display()))?
        .into_iter()
        .collect())
}

fn configuration(
    id: &TrialIdentity,
    extra: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let declared = match &id.configuration {
        Some(p) => serde_json::from_str(&read_text(p)?)
            .with_context(|| format!("parsing {}", p.display()))?,
        None => serde_json::Value::Null,
    };
    Ok(serde_json::json!({ "declared_security_configuration": declared, "tool": extra }))
}

fn versions(extra: &[(&str, Option<String>)]) -> BTreeMap<String, String> {
    let mut v = BTreeMap::from([(
        "vop-loadgen".to_owned(),
        env!("CARGO_PKG_VERSION").to_owned(),
    )]);
    for (k, val) in extra {
        if let Some(val) = val {
            v.insert((*k).to_owned(), val.clone());
        }
    }
    v
}

fn print_summary(
    out: &mut impl Write,
    ev: &TrialEvidence,
    path: &std::path::Path,
) -> anyhow::Result<()> {
    let s = serde_json::json!({
        "cell": ev.cell.label(),
        "trial": ev.trial,
        "attempt": ev.attempt,
        "goodput_bits_per_second": ev.goodput_bits_per_second,
        "verdict": ev.judgement.verdict,
        "reasons": ev.judgement.reasons,
        "evidence": path.display().to_string(),
    });
    writeln!(out, "{s}")?;
    Ok(())
}

fn check_trial_number(n: u32) -> anyhow::Result<()> {
    if n == 0 {
        bail!("trial numbers start at 1");
    }
    Ok(())
}

fn requirements(profile: Profile) -> Vec<String> {
    profile
        .requirements()
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// One iperf3 run to record.
struct IperfRun<'a> {
    cell: CellId,
    argv: Vec<String>,
    id: &'a TrialIdentity,
    from_json: Option<&'a PathBuf>,
    udp: bool,
    procedure: &'static str,
    expected: String,
}

fn record_iperf(
    run: IperfRun<'_>,
    out: &mut impl Write,
    runner: &dyn CommandRunner,
) -> anyhow::Result<Verdict> {
    check_trial_number(run.id.trial)?;
    let writer = EvidenceWriter::new(&run.id.evidence_root, &run.id.run_id)?;
    let configuration = configuration(
        run.id,
        serde_json::json!({ "argv": run.argv, "from_json": run.from_json }),
    )?;
    let started_at = evidence::now_rfc3339();
    let want = if run.udp { "UDP" } else { "TCP" };
    let (attempt, raw_text, summary) = match run.from_json {
        Some(p) => {
            let text = read_text(p)?;
            let summary = iperf::parse(&text)?;
            if summary.error.is_none() && summary.protocol != want {
                bail!(
                    "{} holds a {} result; {} records {want} runs",
                    p.display(),
                    summary.protocol,
                    if run.udp { "iperf-udp" } else { "iperf-trial" }
                );
            }
            (
                writer.begin_attempt(&run.cell, run.id.trial)?,
                text,
                summary,
            )
        }
        None => {
            let output = runner
                .run(&run.argv)
                .with_context(|| format!("running {}", run.argv.join(" ")))?;
            // iperf3 ran: the attempt is on record from here on.
            let attempt = writer.begin_attempt(&run.cell, run.id.trial)?;
            match iperf::parse(&output.stdout) {
                Ok(summary) => (attempt, output.stdout, summary),
                Err(e) => {
                    attempt.write_raw(&serde_json::json!({
                        "status": output.status,
                        "stdout": output.stdout,
                        "stderr": output.stderr,
                    }))?;
                    return Err(e).context("iperf3 output (kept as raw evidence)");
                }
            }
        }
    };
    let trial = if run.udp {
        iperf::evaluate_udp(summary, run.cell.direction)
    } else {
        iperf::evaluate(summary, run.cell.direction)
    };
    let raw_value: serde_json::Value = serde_json::from_str(&raw_text)?;
    let raw = attempt.write_raw(&raw_value)?;
    let ev = TrialEvidence {
        schema: evidence::SCHEMA.into(),
        run_id: run.id.run_id.clone(),
        test_id: Profile::P01.as_str().into(),
        requirements: requirements(Profile::P01),
        cell: run.cell,
        trial: run.id.trial,
        attempt: attempt.number(),
        started_at,
        finished_at: evidence::now_rfc3339(),
        configuration,
        versions: versions(&[("iperf3", trial.summary.version.clone())]),
        procedure: run.procedure.into(),
        expected: run.expected,
        observed: serde_json::to_value(&trial)?,
        raw: Some(raw),
        judgement: trial.judgement.clone(),
        goodput_bits_per_second: trial.goodput_bits_per_second,
        counted_bytes: trial.counted_bytes,
    };
    let path = attempt.write_trial(&ev)?;
    print_summary(out, &ev, &path)?;
    Ok(ev.judgement.verdict)
}

fn run_iperf(
    args: IperfTrialArgs,
    out: &mut impl Write,
    runner: &dyn CommandRunner,
) -> anyhow::Result<Verdict> {
    let t = &args.target;
    if matches!(
        t.direction,
        Direction::UdpUpstream | Direction::UdpDownstream
    ) {
        bail!("UDP loss reports are recorded with iperf-udp");
    }
    let cell = CellId {
        profile: Profile::P01,
        direction: t.direction,
        family: t.family,
        mode: args.id.mode,
        access: AccessType::Routed,
    };
    let expected = if cell.is_required() {
        format!(
            "at least {} bit/s in this trial",
            goodput::TARGET_BITS_PER_SECOND
        )
    } else {
        "simultaneous bidirectional throughput reported; no threshold".to_owned()
    };
    record_iperf(
        IperfRun {
            cell,
            argv: iperf::command(&t.iperf3, &t.server, t.port, t.family, t.direction),
            id: &args.id,
            from_json: args.from_json.as_ref(),
            udp: false,
            procedure: "Eight parallel TCP flows across the appliance without proxy interception \
                        (iperf3 -P 8), 30 s omitted warm-up then a 300 s measured interval; \
                        receiver payload bytes x 8 / 300 s.",
            expected,
        },
        out,
        runner,
    )
}

fn run_udp(
    args: IperfUdpArgs,
    out: &mut impl Write,
    runner: &dyn CommandRunner,
) -> anyhow::Result<Verdict> {
    let t = &args.target;
    let direction = match t.direction {
        Direction::Upstream | Direction::UdpUpstream => Direction::UdpUpstream,
        Direction::Downstream | Direction::UdpDownstream => Direction::UdpDownstream,
        Direction::Bidirectional => bail!("UDP loss reports are upstream or downstream"),
    };
    let cell = CellId {
        profile: Profile::P01,
        direction,
        family: t.family,
        mode: args.id.mode,
        access: AccessType::Routed,
    };
    record_iperf(
        IperfRun {
            cell,
            argv: iperf::udp_command(
                &t.iperf3,
                &t.server,
                t.port,
                t.family,
                direction,
                &args.bitrate,
            ),
            id: &args.id,
            from_json: args.from_json.as_ref(),
            udp: true,
            procedure: "UDP stream across the appliance at the offered load (iperf3 -u -b), 30 s \
                        omitted warm-up then 300 s; lost/total datagrams and jitter recorded.",
            expected: "UDP loss, jitter and throughput reported; no threshold (PERF-003)".into(),
        },
        out,
        runner,
    )
}

fn driver_config(c: &HttpClientArgs, objects: ObjectPlan) -> anyhow::Result<DriverConfig> {
    Ok(DriverConfig {
        base_url: c.base.clone(),
        hash_base_url: c.hash_base.clone(),
        flows: c.flows,
        object_size: c.size,
        warmup: Duration::ZERO,
        measured: Duration::from_secs(1),
        completion_grace: Duration::ZERO,
        objects,
        proxy: c.proxy.clone(),
        ca_pem: read_opt(&c.ca)?,
        hash_ca_pem: read_opt(&c.origin_ca)?,
        connect_timeout: Duration::from_secs(10),
    })
}

fn hit_seeds(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|k| format!("{prefix}-{k}")).collect()
}

fn workload_issues(c: &HttpClientArgs) -> Vec<String> {
    let mut issues = Vec::new();
    if c.flows != REQUIRED_FLOWS {
        issues.push(format!("{} flows used; {REQUIRED_FLOWS} required", c.flows));
    }
    if c.size != OBJECT_SIZE {
        issues.push(format!(
            "object size {} bytes; {OBJECT_SIZE} required",
            c.size
        ));
    }
    issues
}

fn is_inspected(profile: Profile) -> bool {
    matches!(profile, Profile::P03 | Profile::P04)
}

/// Reasons why the client setup does not exercise the cell it would be
/// recorded under (TEST-P03 "no encrypted tunnel ... may be counted",
/// PERF-002 "do not use a bypass").
fn cell_issues(
    profile: Profile,
    access: AccessType,
    c: &HttpClientArgs,
) -> anyhow::Result<Vec<String>> {
    let mut issues = Vec::new();
    let inspected = is_inspected(profile);
    let scheme = if inspected { "https://" } else { "http://" };
    if !c.base.starts_with(scheme) {
        issues.push(format!(
            "{profile} needs a {scheme} origin URL; --base is {}",
            c.base
        ));
    }
    match (access, &c.proxy) {
        (AccessType::Explicit, None) => issues
            .push("explicit access type needs --proxy (the appliance's proxy listener)".to_owned()),
        (AccessType::Transparent, Some(p)) => issues.push(format!(
            "transparent access type must not use an explicit proxy ({p})"
        )),
        _ => {}
    }
    if inspected {
        if c.ca.is_none() {
            issues.push(
                "--ca (the inspection CA trusted by managed clients) is required for inspected HTTPS"
                    .to_owned(),
            );
        }
        match (&c.ca, &c.origin_ca) {
            (_, None) => issues.push(
                "--origin-ca is required to show the download client does not trust the origin's own CA"
                    .to_owned(),
            ),
            (Some(ca), Some(origin_ca)) => {
                if !fingerprints(ca)?.is_disjoint(&fingerprints(origin_ca)?) {
                    issues.push(
                        "the download trust bundle (--ca) contains the origin's own CA, so tunnelled \
                         or bypassed HTTPS would verify"
                            .to_owned(),
                    );
                }
            }
            (None, Some(_)) => {}
        }
        let hash_https = c
            .hash_base
            .as_deref()
            .unwrap_or(&c.base)
            .starts_with("https://");
        if c.origin_cert.is_none() && !hash_https {
            issues.push(
                "no reference for the origin's own certificate (--origin-cert or an https:// --hash-base)"
                    .to_owned(),
            );
        }
    }
    Ok(issues)
}

fn merge_exclusions(into: &mut BTreeMap<u64, String>, from: BTreeMap<u64, String>) {
    for (id, reason) in from {
        match into.get_mut(&id) {
            Some(existing) => {
                existing.push_str("; ");
                existing.push_str(&reason);
            }
            None => {
                into.insert(id, reason);
            }
        }
    }
}

/// Whether the run holds a passing prepopulation record for these objects.
fn prepopulation_issue(
    writer: &EvidenceWriter,
    prefix: &str,
    objects: usize,
    size: u64,
) -> anyhow::Result<Option<String>> {
    let pass = serde_json::to_value(Verdict::Pass)?;
    let found = writer
        .read_json_files(PREPOPULATION_DIR)?
        .into_iter()
        .any(|(_, v)| {
            v["schema"] == PREPOPULATION_SCHEMA
                && v["verdict"] == pass
                && v["hit_prefix"] == prefix
                && v["hit_objects"] == objects
                && v["size"] == size
        });
    Ok((!found).then(|| {
        format!(
            "no passing prepopulation record (download, verification and residency) in this run \
             for {objects} x {size}-byte objects with prefix {prefix:?}"
        )
    }))
}

async fn run_http(args: HttpTrialArgs, out: &mut impl Write) -> anyhow::Result<Verdict> {
    check_trial_number(args.id.trial)?;
    let cell = CellId {
        profile: args.profile,
        direction: Direction::Downstream,
        family: args.family,
        mode: args.id.mode,
        access: args.access,
    };
    cell.validate().map_err(anyhow::Error::msg)?;
    let writer = EvidenceWriter::new(&args.id.evidence_root, &args.id.run_id)?;
    let (objects, expectation) = match args.profile {
        Profile::P04 => (
            ObjectPlan::Fixed {
                seeds: hit_seeds(&args.hit_prefix, args.hit_objects),
            },
            Expectation::Hit,
        ),
        _ => (
            ObjectPlan::Unique {
                // A fresh nonce keeps a repeated trial from requesting
                // objects an earlier attempt may have cached.
                prefix: format!(
                    "{}-{}-{}-{}-{}-t{}-{}",
                    args.id.run_id,
                    args.profile.as_str().to_ascii_lowercase(),
                    args.family,
                    args.id.mode,
                    args.access,
                    args.id.trial,
                    &uuid::Uuid::new_v4().simple().to_string()[..12]
                ),
            },
            Expectation::Miss,
        ),
    };
    let mut cfg = driver_config(&args.client, objects)?;
    cfg.warmup = secs("--warmup-secs", args.warmup_secs)?;
    cfg.measured = secs("--measured-secs", args.measured_secs)?;
    cfg.completion_grace = secs("--grace-secs", args.grace_secs)?;
    let inspection_wait = secs("--inspection-wait-secs", args.inspection_wait_secs)?;
    cfg.validate()?;
    let configuration_doc = configuration(&args.id, serde_json::Value::Null)?;
    let mut issues = workload_issues(&args.client);
    issues.extend(cell_issues(args.profile, args.access, &args.client)?);
    let mut origin_leaves: BTreeSet<String> = match &args.client.origin_cert {
        Some(p) => fingerprints(p)?,
        None => BTreeSet::new(),
    };

    let admin_client = reqwest::Client::builder().no_proxy().build()?;
    let token = args.admin.admin_token.as_deref().filter(|t| !t.is_empty());
    let since = match &args.admin.origin_admin {
        Some(a) => Some(
            origin_log::fetch_stats(&admin_client, a, token)
                .await
                .map_err(anyhow::Error::msg)?
                .last_id,
        ),
        None => None,
    };

    // The trial executes from here on; its attempt stays on record.
    let attempt = writer.begin_attempt(&cell, args.id.trial)?;
    let run = driver::run_trial(&cfg).await?;

    let mut exclusions = BTreeMap::new();
    let check = match (&args.admin.origin_admin, since) {
        (Some(a), Some(since)) => {
            let log = origin_log::fetch_log(&admin_client, a, since, token)
                .await
                .map_err(anyhow::Error::msg)?;
            let c =
                origin_log::cross_check(&run.records, &log, expectation, &args.appliance_sources);
            merge_exclusions(&mut exclusions, c.exclusions.clone());
            Some(c)
        }
        _ => {
            issues.push("no origin request evidence (--origin-admin not given)".into());
            None
        }
    };
    let inspection = match &args.inspection_evidence {
        Some(p) => match crate::inspection::load(p, inspection_wait).await {
            Ok((doc, sha256)) => {
                if let Err(problems) = crate::inspection::validate(
                    &doc,
                    &args.id.run_id,
                    &cell,
                    args.id.trial,
                    &run.started_at,
                    &run.finished_at,
                ) {
                    issues.extend(
                        problems
                            .into_iter()
                            .map(|p| format!("inspection evidence: {p}")),
                    );
                }
                let ex = crate::inspection::object_exclusions(&doc, &run.records);
                merge_exclusions(&mut exclusions, ex.clone());
                Some(crate::inspection::InspectionCheck {
                    path: p.display().to_string(),
                    sha256,
                    objects_reported: doc.objects.len(),
                    exclusions: ex,
                })
            }
            Err(e) => {
                issues.push(format!("inspection evidence unusable: {e}"));
                None
            }
        },
        None => {
            issues.push(
                "no appliance evidence of completed antivirus/IDS/IPS inspection supplied (--inspection-evidence)"
                    .into(),
            );
            None
        }
    };
    if is_inspected(args.profile) {
        origin_leaves.extend(run.origin_leaf_sha256.iter().cloned());
        merge_exclusions(
            &mut exclusions,
            driver::interception_exclusions(&run.records, &origin_leaves),
        );
    }
    if args.profile == Profile::P04
        && let Some(issue) = prepopulation_issue(
            &writer,
            &args.hit_prefix,
            args.hit_objects,
            args.client.size,
        )?
    {
        issues.push(issue);
    }
    let result = goodput::compute_goodput(&run.records, run.window, &exclusions);
    let judgement = goodput::judge_trial(&result, &issues);
    let raw = attempt.write_raw(&run)?;
    let mut tool_cfg = serde_json::to_value(&cfg)?;
    if let Some(obj) = tool_cfg.as_object_mut() {
        obj.remove("ca_pem");
        obj.remove("hash_ca_pem");
        for (k, v) in [
            ("ca", &args.client.ca),
            ("origin_ca", &args.client.origin_ca),
            ("origin_cert", &args.client.origin_cert),
        ] {
            obj.insert(k.into(), serde_json::json!(v));
        }
        obj.insert(
            "origin_admin".into(),
            serde_json::json!(args.admin.origin_admin),
        );
        obj.insert(
            "appliance_sources".into(),
            serde_json::json!(args.appliance_sources),
        );
    }
    let mut configuration_doc = configuration_doc;
    configuration_doc["tool"] = tool_cfg;
    let ev = TrialEvidence {
        schema: evidence::SCHEMA.into(),
        run_id: args.id.run_id.clone(),
        test_id: args.profile.as_str().into(),
        requirements: requirements(args.profile),
        cell,
        trial: args.id.trial,
        attempt: attempt.number(),
        started_at: run.started_at.clone(),
        finished_at: run.finished_at.clone(),
        configuration: configuration_doc,
        versions: versions(&[]),
        procedure: format!(
            "{} concurrent flows download {}-byte objects ({}) through the appliance; every body is \
             SHA-256 verified against the origin; bytes of verified completed responses inside the \
             measured window count; origin log cross-checked ({expectation:?}); inspected HTTPS \
             responses must present a certificate other than the origin's own; objects without \
             completed appliance scans are excluded.",
            cfg.flows,
            cfg.object_size,
            if expectation == Expectation::Hit {
                "prepopulated hits"
            } else {
                "unique misses"
            },
        ),
        expected: format!(
            "at least {} bit/s in this trial",
            goodput::TARGET_BITS_PER_SECOND
        ),
        observed: serde_json::json!({
            "goodput": result,
            "origin_check": check,
            "inspection": inspection,
            "origin_leaf_sha256": origin_leaves,
            "hash_requests": run.hash_requests,
            "responses": run.records.len(),
        }),
        raw: Some(raw),
        judgement,
        goodput_bits_per_second: result.goodput_bits_per_second,
        counted_bytes: result.counted_bytes,
    };
    let path = attempt.write_trial(&ev)?;
    print_summary(out, &ev, &path)?;
    Ok(ev.judgement.verdict)
}

async fn run_prepopulate(args: PrepopulateArgs, out: &mut impl Write) -> anyhow::Result<Verdict> {
    let writer = match (&args.evidence_root, &args.run_id) {
        (Some(root), Some(run_id)) => Some(EvidenceWriter::new(root, run_id)?),
        _ => None,
    };
    let started_at = evidence::now_rfc3339();
    let seeds = hit_seeds(&args.hit_prefix, args.hit_objects);
    let cfg = driver_config(
        &args.client,
        ObjectPlan::Fixed {
            seeds: seeds.clone(),
        },
    )?;
    let timeout = secs("--timeout-secs", args.timeout_secs)?;
    let records = driver::prepopulate(&cfg, &seeds, timeout).await?;
    let failed: Vec<serde_json::Value> = records
        .iter()
        .filter(|r| !r.is_verified())
        .map(|r| serde_json::json!({ "object": r.object, "outcome": r.outcome }))
        .collect();
    let mut reasons = Vec::new();
    let mut residency = None;
    if !failed.is_empty() {
        reasons.push(format!(
            "{} object(s) failed download verification",
            failed.len()
        ));
    } else if let Some(admin) = &args.admin.origin_admin {
        // Residency: fetch every object again; the origin must serve no body.
        let client = reqwest::Client::builder().no_proxy().build()?;
        let token = args.admin.admin_token.as_deref().filter(|t| !t.is_empty());
        let since = origin_log::fetch_stats(&client, admin, token)
            .await
            .map_err(anyhow::Error::msg)?
            .last_id;
        let refetch = driver::prepopulate(&cfg, &seeds, timeout).await?;
        let log = origin_log::fetch_log(&client, admin, since, token)
            .await
            .map_err(anyhow::Error::msg)?;
        let check = origin_log::cross_check(&refetch, &log, Expectation::Hit, &[]);
        let unverified = refetch.iter().filter(|r| !r.is_verified()).count();
        if unverified > 0 {
            reasons.push(format!("{unverified} re-fetched object(s) did not verify"));
        }
        if !check.exclusions.is_empty() {
            reasons.push(format!(
                "{} object(s) were served by the origin again: not resident in the cache",
                check.exclusions.len()
            ));
        }
        residency = Some(serde_json::json!({
            "check": check,
            "refetch": refetch.iter().map(|r| serde_json::json!({
                "object": r.object, "outcome": r.outcome, "cache_headers": r.cache_headers,
            })).collect::<Vec<_>>(),
        }));
    } else {
        reasons.push(
            "residency not verified: --origin-admin not given (TEST-P04 requires it before the trial)"
                .to_owned(),
        );
    }
    let verdict = if !failed.is_empty() {
        Verdict::Fail
    } else if !reasons.is_empty() {
        Verdict::Blocked
    } else {
        Verdict::Pass
    };
    let mut record = serde_json::json!({
        "schema": PREPOPULATION_SCHEMA,
        "run_id": args.run_id,
        "hit_prefix": args.hit_prefix,
        "hit_objects": args.hit_objects,
        "size": args.client.size,
        "started_at": started_at,
        "finished_at": evidence::now_rfc3339(),
        "verdict": verdict,
        "reasons": reasons,
        "objects": records.len(),
        "verified": records.len() - failed.len(),
        "failed": failed,
        "downloads": records.iter().map(|r| serde_json::json!({
            "object": r.object, "outcome": r.outcome, "sha256": r.received_sha256,
        })).collect::<Vec<_>>(),
        "residency": residency,
    });
    if let Some(w) = &writer {
        let path = w.write_unique_json(PREPOPULATION_DIR, "prepopulation", &record)?;
        record["evidence"] = serde_json::json!(path.display().to_string());
    }
    if let Some(obj) = record.as_object_mut() {
        obj.remove("downloads");
        obj.remove("residency");
    }
    writeln!(out, "{record}")?;
    Ok(verdict)
}

fn run_matrix(args: MatrixArgs, out: &mut impl Write) -> anyhow::Result<Verdict> {
    let writer = EvidenceWriter::new(&args.evidence_root, &args.run_id)?;
    let profiles = if args.profiles.is_empty() {
        Profile::ALL.to_vec()
    } else {
        args.profiles
    };
    let trials = writer.read_trials()?;
    let report = crate::matrix::evaluate(&trials, &profiles);
    writer.write_json("matrix.json", &report)?;
    writer.write_manifest()?;
    let cells: Vec<serde_json::Value> = report
        .cells
        .iter()
        .chain(report.report_only.iter())
        .map(|c| serde_json::json!({ "cell": c.label, "verdict": c.judgement.verdict, "attempts": c.trials.len() }))
        .collect();
    writeln!(
        out,
        "{}",
        serde_json::json!({ "overall": report.overall, "cells": cells })
    )?;
    Ok(report.overall)
}

/// Runs a parsed command and returns the verdict for the exit code.
pub async fn run(
    cli: Cli,
    out: &mut impl Write,
    runner: &dyn CommandRunner,
) -> anyhow::Result<Verdict> {
    match cli.command {
        Command::IperfCommand(t) => {
            let argv = match t.direction {
                Direction::UdpUpstream | Direction::UdpDownstream => iperf::udp_command(
                    &t.iperf3,
                    &t.server,
                    t.port,
                    t.family,
                    t.direction,
                    iperf::DEFAULT_UDP_BITRATE,
                ),
                _ => iperf::command(&t.iperf3, &t.server, t.port, t.family, t.direction),
            };
            writeln!(out, "{}", argv.join(" "))?;
            Ok(Verdict::Pass)
        }
        Command::IperfTrial(a) => run_iperf(a, out, runner),
        Command::IperfUdp(a) => run_udp(a, out, runner),
        Command::HttpTrial(a) => run_http(a, out).await,
        Command::Prepopulate(a) => run_prepopulate(a, out).await,
        Command::Matrix(a) => run_matrix(a, out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iperf::CommandOutput;
    use crate::test_origin::TestOrigin;

    struct FakeRunner(Option<String>);

    impl CommandRunner for FakeRunner {
        fn run(&self, argv: &[String]) -> std::io::Result<CommandOutput> {
            assert_eq!(argv[0], "iperf3");
            match &self.0 {
                Some(s) => Ok(CommandOutput {
                    status: Some(0),
                    stdout: s.clone(),
                    stderr: String::new(),
                }),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no iperf3",
                )),
            }
        }
    }

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("vop-loadgen").chain(args.iter().copied())).unwrap()
    }

    async fn go(args: &[&str], runner: &dyn CommandRunner) -> (anyhow::Result<Verdict>, String) {
        let mut out = Vec::new();
        let r = run(parse(args), &mut out, runner).await;
        (r, String::from_utf8(out).unwrap())
    }

    fn iperf_args<'a>(
        cmd: &'a str,
        direction: &'a str,
        mode: &'a str,
        trial: &'a str,
        root: &'a str,
        run_id: &'a str,
    ) -> Vec<&'a str> {
        vec![
            cmd,
            "--server",
            "h",
            "--family",
            "ipv4",
            "--direction",
            direction,
            "--mode",
            mode,
            "--trial",
            trial,
            "--evidence-root",
            root,
            "--run-id",
            run_id,
        ]
    }

    fn sample(bytes: u64, reverse: bool) -> String {
        crate::iperf::tests::sample_json(bytes, 300.0, reverse)
    }

    #[tokio::test]
    async fn iperf_command_and_trials() {
        let none = FakeRunner(None);
        let (r, out) = go(
            &[
                "iperf-command",
                "--server",
                "h",
                "--family",
                "ipv6",
                "--direction",
                "downstream",
            ],
            &none,
        )
        .await;
        assert_eq!(r.unwrap(), Verdict::Pass);
        assert_eq!(out.trim(), "iperf3 -c h -P 8 -t 300 -O 30 -J -6 -R");
        let (_, out) = go(
            &[
                "iperf-command",
                "--server",
                "h",
                "--family",
                "ipv4",
                "--direction",
                "udp-downstream",
            ],
            &none,
        )
        .await;
        assert_eq!(out.trim(), "iperf3 -c h -u -b 1000M -t 300 -O 30 -J -4 -R");

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let cfg = dir.path().join("cfg.json");
        std::fs::write(&cfg, r#"{"ids_rules":"approved-1"}"#).unwrap();
        let ok = FakeRunner(Some(sample(38_000_000_000, true)));
        for n in ["1", "2", "3"] {
            let mut a = iperf_args("iperf-trial", "downstream", "ips", n, root, "run-a");
            a.extend(["--configuration", cfg.to_str().unwrap()]);
            let (r, out) = go(&a, &ok).await;
            assert_eq!(r.unwrap(), Verdict::Pass, "{out}");
        }
        let json = dir.path().join("iperf.json");
        std::fs::write(&json, sample(1_000, false)).unwrap();
        let mut a = iperf_args("iperf-trial", "upstream", "ids", "1", root, "run-a");
        a.extend(["--from-json", json.to_str().unwrap()]);
        assert_eq!(go(&a, &none).await.0.unwrap(), Verdict::Fail);
        // Bidirectional is report-only: a conformant run passes as a report.
        let mut bidir: serde_json::Value = serde_json::from_str(&sample(1_000, false)).unwrap();
        bidir["start"]["test_start"]["bidir"] = 1.into();
        std::fs::write(&json, bidir.to_string()).unwrap();
        let mut a = iperf_args("iperf-trial", "bidirectional", "ids", "1", root, "run-a");
        a.extend(["--from-json", json.to_str().unwrap()]);
        assert_eq!(go(&a, &none).await.0.unwrap(), Verdict::Pass);
        // UDP results and UDP directions are not TCP trials (nothing recorded).
        std::fs::write(&json, crate::iperf::tests::udp_json(false)).unwrap();
        let mut a = iperf_args("iperf-trial", "upstream", "ids", "2", root, "run-a");
        a.extend(["--from-json", json.to_str().unwrap()]);
        let err = go(&a, &none).await.0.unwrap_err();
        assert!(err.to_string().contains("iperf-trial records TCP"), "{err}");
        let a = iperf_args("iperf-trial", "udp-upstream", "ids", "2", root, "run-a");
        assert!(go(&a, &none).await.0.is_err());
        // Runner failure and trial 0 are errors.
        let a = iperf_args("iperf-trial", "upstream", "ids", "1", root, "run-a");
        assert!(go(&a, &none).await.0.is_err());
        let a = iperf_args("iperf-trial", "upstream", "ids", "0", root, "run-a");
        assert!(go(&a, &none).await.0.is_err());

        let (r, out) = go(
            &[
                "matrix",
                "--evidence-root",
                root,
                "--run-id",
                "run-a",
                "--profile",
                "p01",
            ],
            &none,
        )
        .await;
        // Upstream/ipv4/ids has a failing trial -> overall Fail.
        assert_eq!(r.unwrap(), Verdict::Fail, "{out}");
        assert!(out.contains("udp-upstream"), "{out}");
        assert!(dir.path().join("run-a").join("matrix.json").is_file());
        assert!(dir.path().join("run-a").join("manifest.json").is_file());
        let (r, _) = go(
            &["matrix", "--evidence-root", root, "--run-id", "empty"],
            &none,
        )
        .await;
        assert_eq!(r.unwrap(), Verdict::Blocked);
    }

    #[tokio::test]
    async fn rerunning_a_failed_trial_keeps_the_failure() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let none = FakeRunner(None);
        let fail = FakeRunner(Some(sample(1_000, false)));
        let pass = FakeRunner(Some(sample(38_000_000_000, false)));
        for n in ["1", "3"] {
            let a = iperf_args("iperf-trial", "upstream", "ids", n, root, "r");
            assert_eq!(go(&a, &pass).await.0.unwrap(), Verdict::Pass);
        }
        let a = iperf_args("iperf-trial", "upstream", "ids", "2", root, "r");
        assert_eq!(go(&a, &fail).await.0.unwrap(), Verdict::Fail);
        let (r, out) = go(&a, &pass).await;
        assert_eq!(r.unwrap(), Verdict::Pass);
        assert!(out.contains("\"attempt\":2"), "{out}");
        let writer = EvidenceWriter::new(dir.path(), "r").unwrap();
        let trials = writer.read_trials().unwrap();
        assert_eq!(trials.len(), 4);
        let cell = trials[0].cell;
        let cell_trials: Vec<_> = trials.into_iter().filter(|t| t.cell == cell).collect();
        assert_eq!(
            crate::matrix::judge_cell(&cell_trials).verdict,
            Verdict::Fail
        );
        // Unparseable output of an executed run leaves a visible attempt.
        let garbage = FakeRunner(Some("not json".into()));
        let a = iperf_args("iperf-trial", "downstream", "ids", "1", root, "r");
        assert!(go(&a, &garbage).await.0.is_err());
        let trials = writer.read_trials().unwrap();
        let orphan = trials
            .iter()
            .find(|t| t.cell.direction == Direction::Downstream)
            .unwrap();
        assert_eq!(orphan.judgement.verdict, Verdict::Blocked);
        let (r, _) = go(&["matrix", "--evidence-root", root, "--run-id", "r"], &none).await;
        assert_eq!(r.unwrap(), Verdict::Fail);
    }

    #[tokio::test]
    async fn udp_reports_are_recorded_without_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let none = FakeRunner(None);
        let down = FakeRunner(Some(crate::iperf::tests::udp_json(true)));
        let mut a = iperf_args("iperf-udp", "downstream", "ids", "1", root, "u");
        a.extend(["--bitrate", "500M"]);
        let (r, out) = go(&a, &down).await;
        assert_eq!(r.unwrap(), Verdict::Pass, "{out}");
        assert!(out.contains("udp-downstream"), "{out}");
        // Wrong direction in the result -> blocked report.
        let a = iperf_args("iperf-udp", "udp-upstream", "ips", "1", root, "u");
        assert_eq!(go(&a, &down).await.0.unwrap(), Verdict::Blocked);
        // TCP JSON is refused, bidirectional is not a UDP direction.
        let json = dir.path().join("tcp.json");
        std::fs::write(&json, sample(1, false)).unwrap();
        let mut a = iperf_args("iperf-udp", "upstream", "ids", "2", root, "u");
        a.extend(["--from-json", json.to_str().unwrap()]);
        assert!(go(&a, &none).await.0.is_err());
        let a = iperf_args("iperf-udp", "bidirectional", "ids", "1", root, "u");
        assert!(go(&a, &none).await.0.is_err());
        let w = EvidenceWriter::new(dir.path(), "u").unwrap();
        let trials = w.read_trials().unwrap();
        assert_eq!(trials.len(), 2);
        assert!(trials.iter().all(|t| !t.cell.is_required()));
    }

    fn http_args<'a>(
        profile: &'a str,
        access: &'a str,
        root: &'a str,
        base: &'a str,
    ) -> Vec<&'a str> {
        vec![
            "http-trial",
            "--profile",
            profile,
            "--family",
            "ipv4",
            "--access",
            access,
            "--mode",
            "ids",
            "--trial",
            "1",
            "--evidence-root",
            root,
            "--run-id",
            "r1",
            "--base",
            base,
            "--warmup-secs",
            "0",
            "--measured-secs",
            "0.1",
        ]
    }

    #[tokio::test]
    async fn http_trial_short_window_is_blocked_with_evidence() {
        let origin = TestOrigin::start().await;
        let base = origin.base_url();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let insp = dir.path().join("inspection.json");
        std::fs::write(&insp, "{}").unwrap();
        let none = FakeRunner(None);
        let mut a = http_args("p02", "transparent", root, &base);
        a.extend([
            "--origin-admin",
            &base,
            "--appliance-source",
            "127.0.0.1",
            "--flows",
            "2",
            "--size",
            "65536",
            "--inspection-evidence",
            insp.to_str().unwrap(),
        ]);
        let (r, out) = go(&a, &none).await;
        assert_eq!(r.unwrap(), Verdict::Blocked, "{out}");
        let summary: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
        assert!(summary["goodput_bits_per_second"].as_f64().unwrap() > 0.0);
        let ev: TrialEvidence =
            evidence::read_json(std::path::Path::new(summary["evidence"].as_str().unwrap()))
                .unwrap();
        assert_eq!(
            ev.observed["origin_check"]["exclusions"],
            serde_json::json!({})
        );
        assert!(ev.observed["origin_check"]["confirmed"].as_u64().unwrap() > 0);
        assert!(ev.judgement.reasons.iter().any(|r| r.contains("flows")));
        assert!(
            ev.judgement
                .reasons
                .iter()
                .any(|r| r.contains("inspection evidence unusable"))
        );
        assert!(ev.configuration["tool"]["ca_pem"].is_null());
        assert_eq!(
            ev.configuration["tool"]["appliance_sources"][0],
            "127.0.0.1"
        );

        // Same trial again: a second attempt, and without an appliance source
        // every origin delivery was direct, so nothing counts.
        let mut a = http_args("p02", "transparent", root, &base);
        a.extend(["--origin-admin", &base, "--size", "4096", "--flows", "1"]);
        let (r, out) = go(&a, &none).await;
        assert_eq!(r.unwrap(), Verdict::Blocked, "{out}");
        let summary: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(summary["attempt"], 2);
        assert_eq!(summary["goodput_bits_per_second"], 0.0);
        let ev: TrialEvidence =
            evidence::read_json(std::path::Path::new(summary["evidence"].as_str().unwrap()))
                .unwrap();
        let ex = ev.observed["origin_check"]["exclusions"].to_string();
        assert!(ex.contains("not through the appliance"), "{ex}");

        // Inspection evidence for another trial is rejected item by item.
        let cell = CellId {
            profile: Profile::P02,
            direction: Direction::Downstream,
            family: Family::Ipv4,
            mode: SecurityMode::Ids,
            access: AccessType::Explicit,
        };
        let doc = crate::inspection::InspectionEvidence {
            schema: crate::inspection::SCHEMA.into(),
            run_id: "r1".into(),
            cell: cell.label(),
            trial: 2,
            from: "2000-01-01T00:00:00Z".into(),
            to: "2000-01-01T00:00:01Z".into(),
            objects: vec![],
        };
        std::fs::write(&insp, serde_json::to_string(&doc).unwrap()).unwrap();
        let mut a = http_args("p02", "explicit", root, "http://origin.invalid");
        a.extend([
            "--proxy",
            &base,
            "--hash-base",
            &base,
            "--size",
            "4096",
            "--flows",
            "1",
            "--inspection-evidence",
            insp.to_str().unwrap(),
            "--inspection-wait-secs",
            "0.1",
        ]);
        let (r, out) = go(&a, &none).await;
        assert_eq!(r.unwrap(), Verdict::Blocked, "{out}");
        assert!(
            out.contains("inspection evidence: trial 2 is not 1"),
            "{out}"
        );
        assert!(out.contains("does not cover the trial"), "{out}");
        assert!(out.contains("origin request evidence"), "{out}");
    }

    #[tokio::test]
    async fn hit_trials_need_prepopulation_and_interception() {
        let origin = TestOrigin::start().await;
        let base = origin.base_url();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let none = FakeRunner(None);
        let mut a = http_args("p04", "explicit", root, &base);
        a.extend([
            "--proxy",
            &base,
            "--size",
            "4096",
            "--hit-objects",
            "2",
            "--origin-admin",
            &base,
        ]);
        let (r, out) = go(&a, &none).await;
        assert_eq!(r.unwrap(), Verdict::Blocked, "{out}");
        assert!(out.contains("no passing prepopulation record"), "{out}");
        assert!(out.contains("needs a https:// origin URL"), "{out}");
        assert!(out.contains("--origin-ca is required"), "{out}");
        let ev: TrialEvidence = evidence::read_json(std::path::Path::new(
            serde_json::from_str::<serde_json::Value>(out.trim()).unwrap()["evidence"]
                .as_str()
                .unwrap(),
        ))
        .unwrap();
        let ex = ev.observed["goodput"]["exclusions"].to_string();
        assert!(ex.contains("no TLS peer certificate"), "{ex}");
        assert!(ex.contains("not a cache hit"), "{ex}");

        // A passing prepopulation record for the same objects satisfies it.
        let w = EvidenceWriter::new(dir.path(), "r1").unwrap();
        w.write_unique_json(
            PREPOPULATION_DIR,
            "prepopulation",
            &serde_json::json!({
                "schema": PREPOPULATION_SCHEMA, "verdict": "pass",
                "hit_prefix": "p04-hit", "hit_objects": 2, "size": 4096,
            }),
        )
        .unwrap();
        assert!(
            prepopulation_issue(&w, "p04-hit", 2, 4096)
                .unwrap()
                .is_none()
        );
        assert!(
            prepopulation_issue(&w, "p04-hit", 3, 4096)
                .unwrap()
                .is_some()
        );
    }

    fn client(base: &str) -> HttpClientArgs {
        HttpClientArgs {
            base: base.into(),
            hash_base: None,
            proxy: None,
            ca: None,
            origin_ca: None,
            origin_cert: None,
            flows: 8,
            size: OBJECT_SIZE,
        }
    }

    fn fake_pem(dir: &std::path::Path, name: &str, b64: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(
            &p,
            format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n"),
        )
        .unwrap();
        p
    }

    #[test]
    fn client_setup_must_match_the_cell() {
        use AccessType::{Explicit, Transparent};
        let has = |issues: &[String], s: &str| issues.iter().any(|i| i.contains(s));
        // P02: plain HTTP; transparent must not use a proxy.
        let c = client("http://o");
        assert!(
            cell_issues(Profile::P02, Transparent, &c)
                .unwrap()
                .is_empty()
        );
        let i = cell_issues(Profile::P02, Explicit, &c).unwrap();
        assert!(has(&i, "needs --proxy"), "{i:?}");
        let mut c = client("https://o");
        c.proxy = Some("http://p:3128".into());
        let i = cell_issues(Profile::P02, Transparent, &c).unwrap();
        assert!(has(&i, "needs a http://"), "{i:?}");
        assert!(has(&i, "must not use an explicit proxy"), "{i:?}");
        assert!(cell_issues(Profile::P02, Explicit, &c).unwrap().len() == 1);

        // P03/P04: HTTPS, inspection CA, origin CA disjoint from it, and a
        // reference for the origin's own certificate.
        let dir = tempfile::tempdir().unwrap();
        let inspection_ca = fake_pem(dir.path(), "insp.pem", "AAEC");
        let origin_ca = fake_pem(dir.path(), "origin-ca.pem", "AAED");
        let origin_cert = fake_pem(dir.path(), "server.pem", "AAEE");
        let mut c = client("http://o");
        c.hash_base = Some("http://direct".into());
        let i = cell_issues(Profile::P03, Transparent, &c).unwrap();
        assert_eq!(i.len(), 4, "{i:?}");
        assert!(has(&i, "--ca (the inspection CA"));
        assert!(has(&i, "--origin-ca is required"));
        assert!(has(&i, "no reference for the origin's own certificate"));
        let mut c = client("https://o");
        c.ca = Some(inspection_ca.clone());
        c.origin_ca = Some(origin_ca.clone());
        assert!(
            cell_issues(Profile::P04, Transparent, &c)
                .unwrap()
                .is_empty()
        );
        c.hash_base = Some("http://direct".into());
        assert_eq!(cell_issues(Profile::P04, Transparent, &c).unwrap().len(), 1);
        c.origin_cert = Some(origin_cert);
        assert!(
            cell_issues(Profile::P04, Transparent, &c)
                .unwrap()
                .is_empty()
        );
        // The origin CA inside the download bundle is a tunnel risk.
        c.origin_ca = Some(inspection_ca.clone());
        let i = cell_issues(Profile::P03, Transparent, &c).unwrap();
        assert!(has(&i, "contains the origin's own CA"), "{i:?}");
        c.ca = None;
        assert_eq!(cell_issues(Profile::P03, Transparent, &c).unwrap().len(), 1);
        // Unparseable PEM is a usage error.
        c.ca = Some(fake_pem(dir.path(), "bad.pem", "!!"));
        assert!(cell_issues(Profile::P03, Transparent, &c).is_err());
    }

    #[tokio::test]
    async fn inspected_trial_reads_origin_certificate() {
        let origin = TestOrigin::start().await;
        let base = origin.base_url();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let origin_cert = fake_pem(dir.path(), "server.pem", "AAEE");
        let none = FakeRunner(None);
        let mut a = http_args("p03", "transparent", root, &base);
        a.extend([
            "--size",
            "4096",
            "--origin-cert",
            origin_cert.to_str().unwrap(),
        ]);
        let (r, out) = go(&a, &none).await;
        assert_eq!(r.unwrap(), Verdict::Blocked, "{out}");
        let ev: TrialEvidence = evidence::read_json(std::path::Path::new(
            serde_json::from_str::<serde_json::Value>(out.trim()).unwrap()["evidence"]
                .as_str()
                .unwrap(),
        ))
        .unwrap();
        assert_eq!(
            ev.observed["origin_leaf_sha256"].as_array().unwrap().len(),
            1
        );
        // Invalid origin certificate file is a usage error before the trial.
        let bad = fake_pem(dir.path(), "bad.pem", "!!");
        let mut a = http_args("p03", "transparent", root, &base);
        a.extend(["--origin-cert", bad.to_str().unwrap()]);
        assert!(go(&a, &none).await.0.is_err());
    }

    #[tokio::test]
    async fn http_trial_argument_errors() {
        let origin = TestOrigin::start().await;
        let base = origin.base_url();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let none = FakeRunner(None);
        let missing = dir.path().join("missing.json");
        let missing = missing.to_str().unwrap();
        let cases: Vec<Vec<&str>> = vec![
            // Not part of the matrix.
            http_args("p02", "routed", root, &base),
            vec!["--grace-secs=-1"],
            vec!["--inspection-wait-secs=-1"],
            vec!["--ca", missing],
            vec!["--configuration", missing],
            vec!["--origin-admin", "http://127.0.0.1:1"],
            vec!["--flows", "0"],
        ];
        for (k, extra) in cases.iter().enumerate() {
            let a: Vec<&str> = if k == 0 {
                extra.clone()
            } else {
                let mut a = http_args("p02", "transparent", root, &base);
                a.extend(extra.iter().copied());
                a
            };
            assert!(go(&a, &none).await.0.is_err(), "case {k}: {a:?}");
        }
        let mut a = http_args("p02", "transparent", root, &base);
        a[10] = "0";
        assert!(go(&a, &none).await.0.is_err());
        // None of these started a trial.
        let w = EvidenceWriter::new(dir.path(), "r1").unwrap();
        assert!(w.read_trials().unwrap().is_empty());
    }

    #[tokio::test]
    async fn prepopulate_checks_residency() {
        let origin = TestOrigin::start().await;
        let base = origin.base_url();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let none = FakeRunner(None);
        // Downloads verify, but residency is unproven without the origin log.
        let (r, out) = go(
            &[
                "prepopulate",
                "--base",
                &base,
                "--size",
                "8192",
                "--hit-objects",
                "3",
            ],
            &none,
        )
        .await;
        assert_eq!(r.unwrap(), Verdict::Blocked, "{out}");
        assert!(out.contains("\"verified\":3"));
        assert!(out.contains("residency not verified"));
        // The test origin is no cache: the re-fetch is served by the origin.
        let (r, out) = go(
            &[
                "prepopulate",
                "--base",
                &base,
                "--size",
                "8192",
                "--hit-objects",
                "2",
                "--origin-admin",
                &base,
                "--evidence-root",
                root,
                "--run-id",
                "r1",
            ],
            &none,
        )
        .await;
        assert_eq!(r.unwrap(), Verdict::Blocked, "{out}");
        assert!(out.contains("served by the origin again"), "{out}");
        let w = EvidenceWriter::new(dir.path(), "r1").unwrap();
        let records = w.read_json_files(PREPOPULATION_DIR).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].1["verdict"], "blocked");
        assert_eq!(
            records[0].1["residency"]["check"]["exclusions"]
                .as_object()
                .unwrap()
                .len(),
            2
        );
        assert!(
            prepopulation_issue(&w, "p04-hit", 2, 8192)
                .unwrap()
                .is_some()
        );
        // Corrupt downloads fail.
        let (r, out) = go(
            &[
                "prepopulate",
                "--base",
                &base,
                "--size",
                "8192",
                "--hit-objects",
                "1",
                "--hit-prefix",
                "x-fault_corrupt",
            ],
            &none,
        )
        .await;
        assert_eq!(r.unwrap(), Verdict::Fail, "{out}");
        assert!(
            go(
                &["prepopulate", "--base", &base, "--timeout-secs", "NaN"],
                &none
            )
            .await
            .0
            .is_err()
        );
        assert!(
            go(
                &[
                    "prepopulate",
                    "--base",
                    &base,
                    "--size",
                    "1024",
                    "--hit-objects",
                    "1",
                    "--origin-admin",
                    "http://127.0.0.1:1",
                ],
                &none
            )
            .await
            .0
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["vop-loadgen", "prepopulate", "--base", "x", "--run-id", "r"])
                .is_err()
        );
    }

    #[test]
    fn exit_codes_and_helpers() {
        assert_eq!(exit_code(Verdict::Pass), 0);
        assert_eq!(exit_code(Verdict::Fail), 3);
        assert_eq!(exit_code(Verdict::Blocked), 4);
        assert_eq!(hit_seeds("p", 2), vec!["p-0", "p-1"]);
        assert!(workload_issues(&client("http://x")).is_empty());
        let mut c = client("http://x");
        c.flows = 2;
        c.size = 1;
        assert_eq!(workload_issues(&c).len(), 2);
        assert!(
            versions(&[("iperf3", Some("3.17".into())), ("none", None)]).contains_key("iperf3")
        );
        let mut m = BTreeMap::from([(1, "a".to_owned())]);
        merge_exclusions(
            &mut m,
            BTreeMap::from([(1, "b".to_owned()), (2, "c".to_owned())]),
        );
        assert_eq!(m[&1], "a; b");
        assert_eq!(m[&2], "c");
    }
}
