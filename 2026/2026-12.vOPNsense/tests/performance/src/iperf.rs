//! Requirements: TEST-P01, TEST-P05, PERF-001, PERF-002, PERF-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e343f7-2532-44bf-8964-2fb98035ecee
//!
//! TEST-P01 routed goodput from `iperf3 -J` results.
//!
//! The command is `iperf3 -c <server> -P 8 -t 300 -O 30 -J [-R|--bidir]
//! [-4|-6]`: iperf3 runs the 30 s omit (warm-up) period *in addition to* the
//! `-t` duration and excludes it from the end-of-test sums, so the measured
//! interval is 300 s. Goodput uses the receiver's payload byte count
//! (`end.sum_received.bytes`, application data only, no headers or
//! retransmissions) divided by `max(300 s, reported receiver seconds)`, which
//! never overstates TEST-P05 goodput.
//!
//! UDP loss (PERF-003, TEST-P05, AT-32) is measured separately with
//! `iperf3 -c <server> -u -b <rate> -t 300 -O 30 -J [-R] [-4|-6]` and reported
//! without a threshold.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::goodput::{
    Judgement, MEASURED_SECONDS, REQUIRED_FLOWS, TARGET_BITS_PER_SECOND, Verdict, WARMUP_SECONDS,
};
use crate::matrix::{Direction, Family};

/// Accepted deviation of the reported receiver interval from 300 s.
pub const DURATION_TOLERANCE_SECONDS: f64 = 1.0;

/// Parsing errors.
#[derive(Debug, thiserror::Error)]
pub enum IperfError {
    /// Not JSON.
    #[error("iperf3 output is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// A required field is missing.
    #[error("iperf3 JSON lacks {0}")]
    Missing(&'static str),
    /// The process could not be started.
    #[error("cannot run {program}: {source}")]
    Run {
        /// Program.
        program: String,
        /// Cause.
        source: std::io::Error,
    },
}

/// UDP statistics (reported, no threshold; PERF-003).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UdpStats {
    /// Lost datagrams.
    pub lost_packets: u64,
    /// Datagrams sent.
    pub packets: u64,
    /// Loss percentage.
    pub lost_percent: f64,
    /// Jitter in milliseconds.
    pub jitter_ms: f64,
}

/// Byte/seconds pair from an iperf3 sum.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Sum {
    /// Payload bytes.
    pub bytes: u64,
    /// Interval seconds.
    pub seconds: f64,
}

/// Relevant facts of one iperf3 run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IperfSummary {
    /// iperf3 version string.
    pub version: Option<String>,
    /// `TCP` or `UDP`.
    pub protocol: String,
    /// Parallel streams.
    pub num_streams: u64,
    /// Omitted (warm-up) seconds.
    pub omit_seconds: u64,
    /// Measured duration requested.
    pub duration_seconds: u64,
    /// Reverse mode (server sends).
    pub reverse: bool,
    /// Bidirectional mode.
    pub bidir: bool,
    /// Sender-side sum.
    pub sent: Option<Sum>,
    /// Receiver-side sum (goodput source).
    pub received: Option<Sum>,
    /// Receiver-side sum of the reverse direction in `--bidir` mode.
    pub received_bidir_reverse: Option<Sum>,
    /// TCP retransmissions reported by the sender.
    pub retransmits: Option<u64>,
    /// UDP statistics.
    pub udp: Option<UdpStats>,
    /// Error reported by iperf3.
    pub error: Option<String>,
}

fn sum(v: &Value) -> Option<Sum> {
    Some(Sum {
        bytes: v.get("bytes")?.as_u64()?,
        seconds: v.get("seconds")?.as_f64()?,
    })
}

fn flag(v: Option<&Value>) -> bool {
    v.is_some_and(|x| x.as_bool().unwrap_or(false) || x.as_u64().unwrap_or(0) != 0)
}

/// Parses `iperf3 -J` output.
pub fn parse(text: &str) -> Result<IperfSummary, IperfError> {
    let v: Value = serde_json::from_str(text)?;
    let error = v.get("error").and_then(Value::as_str).map(str::to_owned);
    let start = v.get("start");
    let test_start = start.and_then(|s| s.get("test_start"));
    let ts = match (test_start, &error) {
        (Some(ts), _) => ts.clone(),
        (None, Some(_)) => Value::Null,
        (None, None) => return Err(IperfError::Missing("start.test_start")),
    };
    let end = v.get("end").cloned().unwrap_or(Value::Null);
    let udp = end.get("sum").and_then(|s| {
        Some(UdpStats {
            lost_packets: s.get("lost_packets")?.as_u64()?,
            packets: s.get("packets")?.as_u64()?,
            lost_percent: s.get("lost_percent")?.as_f64()?,
            jitter_ms: s.get("jitter_ms")?.as_f64()?,
        })
    });
    let received = end
        .get("sum_received")
        .and_then(sum)
        .or_else(|| udp.as_ref().and_then(|_| end.get("sum").and_then(sum)));
    Ok(IperfSummary {
        version: start
            .and_then(|s| s.get("version"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        protocol: ts
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("TCP")
            .to_owned(),
        num_streams: ts.get("num_streams").and_then(Value::as_u64).unwrap_or(0),
        omit_seconds: ts.get("omit").and_then(Value::as_u64).unwrap_or(0),
        duration_seconds: ts.get("duration").and_then(Value::as_u64).unwrap_or(0),
        reverse: flag(ts.get("reverse")),
        bidir: flag(ts.get("bidir")),
        sent: end.get("sum_sent").and_then(sum),
        received,
        received_bidir_reverse: end.get("sum_received_bidir_reverse").and_then(sum),
        retransmits: end
            .get("sum_sent")
            .and_then(|s| s.get("retransmits"))
            .and_then(Value::as_u64),
        udp,
        error,
    })
}

/// Result of one TEST-P01 trial.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IperfTrial {
    /// Parsed run.
    pub summary: IperfSummary,
    /// Receiver payload bytes in the measured interval.
    pub counted_bytes: u64,
    /// Divisor used (seconds).
    pub divisor_seconds: f64,
    /// 8 x bytes / divisor.
    pub goodput_bits_per_second: f64,
    /// Reverse-direction goodput in `--bidir` runs (report only).
    pub bidir_reverse_bits_per_second: Option<f64>,
    /// Verdict.
    pub judgement: Judgement,
}

/// Goodput for a receiver sum: `8 * bytes / max(300, seconds)`.
pub fn sum_goodput(s: &Sum) -> (f64, f64) {
    let divisor = s.seconds.max(MEASURED_SECONDS as f64);
    (s.bytes as f64 * 8.0 / divisor, divisor)
}

/// Evaluates a parsed run against TEST-P01 / PERF-001.
pub fn evaluate(summary: IperfSummary, expected: Direction) -> IperfTrial {
    let mut blocked = Vec::new();
    let mut failed = Vec::new();
    if let Some(e) = &summary.error {
        failed.push(format!("iperf3 reported an error: {e}"));
    }
    if summary.protocol != "TCP" {
        blocked.push(format!(
            "protocol {} is not TCP bulk transfer",
            summary.protocol
        ));
    }
    if summary.num_streams != REQUIRED_FLOWS as u64 {
        blocked.push(format!(
            "{} parallel streams; {REQUIRED_FLOWS} required",
            summary.num_streams
        ));
    }
    if summary.omit_seconds < WARMUP_SECONDS {
        blocked.push(format!(
            "warm-up (omit) is {} s; at least {WARMUP_SECONDS} s required",
            summary.omit_seconds
        ));
    }
    if summary.duration_seconds != MEASURED_SECONDS {
        blocked.push(format!(
            "duration is {} s; {MEASURED_SECONDS} s required",
            summary.duration_seconds
        ));
    }
    let direction_ok = match expected {
        Direction::Upstream => !summary.reverse && !summary.bidir,
        Direction::Downstream => summary.reverse && !summary.bidir,
        Direction::Bidirectional => summary.bidir,
        Direction::UdpUpstream | Direction::UdpDownstream => false,
    };
    if !direction_ok {
        blocked.push(format!("run direction does not match {expected:?}"));
    }
    let (counted_bytes, goodput, divisor) = match &summary.received {
        Some(s) => {
            if (s.seconds - MEASURED_SECONDS as f64).abs() > DURATION_TOLERANCE_SECONDS {
                blocked.push(format!(
                    "receiver interval is {:.3} s, not {MEASURED_SECONDS} s",
                    s.seconds
                ));
            }
            let (g, d) = sum_goodput(s);
            (s.bytes, g, d)
        }
        None => {
            failed.push("no receiver-side result".to_owned());
            (0, 0.0, MEASURED_SECONDS as f64)
        }
    };
    let bidir_reverse_bits_per_second = summary
        .received_bidir_reverse
        .as_ref()
        .map(|s| sum_goodput(s).0);
    let exact_meets = u128::from(counted_bytes) * 8
        >= u128::from(TARGET_BITS_PER_SECOND) * u128::from(MEASURED_SECONDS)
        && goodput >= TARGET_BITS_PER_SECOND as f64;
    let judgement = if !failed.is_empty() {
        Judgement {
            verdict: Verdict::Fail,
            reasons: failed,
        }
    } else if !blocked.is_empty() {
        Judgement {
            verdict: Verdict::Blocked,
            reasons: blocked,
        }
    } else if expected == Direction::Bidirectional {
        Judgement::with(
            Verdict::Pass,
            "simultaneous bidirectional throughput is reported without a threshold",
        )
    } else if exact_meets {
        Judgement::pass()
    } else {
        Judgement::with(
            Verdict::Fail,
            format!("goodput {goodput:.0} bit/s is below {TARGET_BITS_PER_SECOND} bit/s"),
        )
    };
    IperfTrial {
        summary,
        counted_bytes,
        divisor_seconds: divisor,
        goodput_bits_per_second: goodput,
        bidir_reverse_bits_per_second,
        judgement,
    }
}

/// Builds the iperf3 argument vector for a TEST-P01 trial (LAN-side client;
/// upstream = client sends, downstream = `-R`, bidirectional = `--bidir`).
pub fn command(
    iperf3: &str,
    server: &str,
    port: Option<u16>,
    family: Family,
    direction: Direction,
) -> Vec<String> {
    let mut argv: Vec<String> = [
        iperf3, "-c", server, "-P", "8", "-t", "300", "-O", "30", "-J",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    argv.push(match family {
        Family::Ipv4 => "-4".into(),
        Family::Ipv6 => "-6".into(),
    });
    match direction {
        Direction::Upstream | Direction::UdpUpstream => {}
        Direction::Downstream | Direction::UdpDownstream => argv.push("-R".into()),
        Direction::Bidirectional => argv.push("--bidir".into()),
    }
    if let Some(p) = port {
        argv.push("-p".into());
        argv.push(p.to_string());
    }
    argv
}

/// Default UDP offered load for the loss report.
pub const DEFAULT_UDP_BITRATE: &str = "1000M";

/// Builds the iperf3 argument vector for a UDP loss report (`direction` is
/// [`Direction::UdpUpstream`] or [`Direction::UdpDownstream`]).
pub fn udp_command(
    iperf3: &str,
    server: &str,
    port: Option<u16>,
    family: Family,
    direction: Direction,
    bitrate: &str,
) -> Vec<String> {
    let mut argv: Vec<String> = [
        iperf3, "-c", server, "-u", "-b", bitrate, "-t", "300", "-O", "30", "-J",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    argv.push(match family {
        Family::Ipv4 => "-4".into(),
        Family::Ipv6 => "-6".into(),
    });
    if direction == Direction::UdpDownstream {
        argv.push("-R".into());
    }
    if let Some(p) = port {
        argv.push("-p".into());
        argv.push(p.to_string());
    }
    argv
}

/// Evaluates a UDP run as a report (no threshold): `Pass` means a
/// conformant report with loss statistics was recorded; otherwise
/// `Blocked` with the reasons.
pub fn evaluate_udp(summary: IperfSummary, expected: Direction) -> IperfTrial {
    let mut reasons = Vec::new();
    if let Some(e) = &summary.error {
        reasons.push(format!("iperf3 reported an error: {e}"));
    }
    if summary.protocol != "UDP" {
        reasons.push(format!("protocol {} is not UDP", summary.protocol));
    }
    if summary.omit_seconds < WARMUP_SECONDS {
        reasons.push(format!(
            "warm-up (omit) is {} s; at least {WARMUP_SECONDS} s required",
            summary.omit_seconds
        ));
    }
    if summary.duration_seconds != MEASURED_SECONDS {
        reasons.push(format!(
            "duration is {} s; {MEASURED_SECONDS} s required",
            summary.duration_seconds
        ));
    }
    let direction_ok = match expected {
        Direction::UdpUpstream => !summary.reverse && !summary.bidir,
        Direction::UdpDownstream => summary.reverse && !summary.bidir,
        _ => false,
    };
    if !direction_ok {
        reasons.push(format!("run direction does not match {expected:?}"));
    }
    if summary.udp.is_none() {
        reasons.push("no UDP loss statistics in the result".to_owned());
    }
    let (counted_bytes, goodput, divisor) = match &summary.received {
        Some(s) => {
            let (g, d) = sum_goodput(s);
            (s.bytes, g, d)
        }
        None => (0, 0.0, MEASURED_SECONDS as f64),
    };
    let judgement = if reasons.is_empty() {
        Judgement::with(
            Verdict::Pass,
            "UDP loss, jitter and throughput are reported without a threshold",
        )
    } else {
        Judgement {
            verdict: Verdict::Blocked,
            reasons,
        }
    };
    IperfTrial {
        summary,
        counted_bytes,
        divisor_seconds: divisor,
        goodput_bits_per_second: goodput,
        bidir_reverse_bits_per_second: None,
        judgement,
    }
}

/// Captured process output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit status code (`None` if killed by a signal).
    pub status: Option<i32>,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

/// Runs external commands (real implementation in `sys`).
pub trait CommandRunner {
    /// Runs `argv` to completion.
    fn run(&self, argv: &[String]) -> std::io::Result<CommandOutput>;
}

/// Runs iperf3 through `runner` and evaluates the result. iperf3 exits
/// non-zero on errors but still prints JSON with an `error` field.
pub fn run_trial(
    runner: &dyn CommandRunner,
    argv: &[String],
    direction: Direction,
) -> Result<IperfTrial, IperfError> {
    let out = runner.run(argv).map_err(|source| IperfError::Run {
        program: argv.first().cloned().unwrap_or_else(|| "iperf3".to_owned()),
        source,
    })?;
    let summary = parse(&out.stdout)?;
    Ok(evaluate(summary, direction))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;

    pub(crate) fn sample_json(bytes: u64, seconds: f64, reverse: bool) -> String {
        serde_json::json!({
            "start": {
                "version": "iperf 3.17",
                "test_start": {
                    "protocol": "TCP", "num_streams": 8, "blksize": 131072,
                    "omit": 30, "duration": 300, "reverse": if reverse {1} else {0}, "bidir": 0
                }
            },
            "intervals": [],
            "end": {
                "sum_sent": {"start": 0, "end": seconds, "seconds": seconds, "bytes": bytes + 1000, "bits_per_second": 1.0, "retransmits": 12},
                "sum_received": {"start": 0, "end": seconds, "seconds": seconds, "bytes": bytes, "bits_per_second": 1.0}
            }
        })
        .to_string()
    }

    #[test]
    fn parses_and_passes_at_target() {
        let s = parse(&sample_json(37_500_000_000, 300.0, true)).unwrap();
        assert_eq!(s.num_streams, 8);
        assert_eq!(s.omit_seconds, 30);
        assert!(s.reverse);
        assert_eq!(s.retransmits, Some(12));
        assert_eq!(s.version.as_deref(), Some("iperf 3.17"));
        let t = evaluate(s, Direction::Downstream);
        assert_eq!(t.judgement.verdict, Verdict::Pass, "{:?}", t.judgement);
        assert_eq!(t.goodput_bits_per_second, 1e9);
    }

    #[test]
    fn below_target_fails_and_long_interval_is_conservative() {
        let t = evaluate(
            parse(&sample_json(37_499_999_999, 300.0, false)).unwrap(),
            Direction::Upstream,
        );
        assert_eq!(t.judgement.verdict, Verdict::Fail);
        // 300.5 s reported: divide by 300.5, not 300.
        let t = evaluate(
            parse(&sample_json(37_500_000_000, 300.5, false)).unwrap(),
            Direction::Upstream,
        );
        assert_eq!(t.divisor_seconds, 300.5);
        assert_eq!(t.judgement.verdict, Verdict::Fail);
        // 299.9 s reported: divide by 300.
        let t = evaluate(
            parse(&sample_json(37_500_000_000, 299.9, false)).unwrap(),
            Direction::Upstream,
        );
        assert_eq!(t.divisor_seconds, 300.0);
        assert_eq!(t.judgement.verdict, Verdict::Pass);
    }

    #[test]
    fn nonconformant_runs_are_blocked() {
        let mut v: Value = serde_json::from_str(&sample_json(50_000_000_000, 10.0, false)).unwrap();
        v["start"]["test_start"]["num_streams"] = 4.into();
        v["start"]["test_start"]["omit"] = 0.into();
        v["start"]["test_start"]["duration"] = 10.into();
        let t = evaluate(parse(&v.to_string()).unwrap(), Direction::Downstream);
        assert_eq!(t.judgement.verdict, Verdict::Blocked);
        assert_eq!(t.judgement.reasons.len(), 5, "{:?}", t.judgement.reasons);
    }

    #[test]
    fn errors_and_missing_results_fail() {
        let t = evaluate(
            parse(r#"{"start":{},"error":"unable to connect to server"}"#).unwrap(),
            Direction::Upstream,
        );
        assert_eq!(t.judgement.verdict, Verdict::Fail);
        assert!(t.judgement.reasons[0].contains("unable to connect"));
        assert!(matches!(parse("{}"), Err(IperfError::Missing(_))));
        assert!(matches!(parse("nope"), Err(IperfError::Json(_))));
        let mut v: Value = serde_json::from_str(&sample_json(1, 300.0, false)).unwrap();
        v["end"] = Value::Null;
        let t = evaluate(parse(&v.to_string()).unwrap(), Direction::Upstream);
        assert_eq!(t.judgement.verdict, Verdict::Fail);
    }

    #[test]
    fn udp_and_bidir_reporting() {
        let udp = serde_json::json!({
            "start": {"test_start": {"protocol": "UDP", "num_streams": 8, "omit": 30, "duration": 300, "reverse": false, "bidir": false}},
            "end": {"sum": {"seconds": 300.0, "bytes": 1000, "lost_packets": 3, "packets": 100, "lost_percent": 3.0, "jitter_ms": 0.25}}
        });
        let s = parse(&udp.to_string()).unwrap();
        assert_eq!(s.udp.as_ref().unwrap().lost_packets, 3);
        assert_eq!(s.received.unwrap().bytes, 1000);
        let t = evaluate(s, Direction::Upstream);
        assert_eq!(t.judgement.verdict, Verdict::Blocked);

        let mut v: Value =
            serde_json::from_str(&sample_json(40_000_000_000, 300.0, false)).unwrap();
        v["start"]["test_start"]["bidir"] = true.into();
        v["end"]["sum_received_bidir_reverse"] =
            serde_json::json!({"seconds": 300.0, "bytes": 30_000_000_000u64});
        let t = evaluate(parse(&v.to_string()).unwrap(), Direction::Bidirectional);
        assert_eq!(t.judgement.verdict, Verdict::Pass);
        assert_eq!(t.bidir_reverse_bits_per_second, Some(800_000_000.0));
        let t = evaluate(parse(&v.to_string()).unwrap(), Direction::Upstream);
        assert_eq!(t.judgement.verdict, Verdict::Blocked);
    }

    #[test]
    fn command_lines() {
        let argv = command(
            "iperf3",
            "198.51.100.1",
            None,
            Family::Ipv4,
            Direction::Upstream,
        );
        assert_eq!(
            argv.join(" "),
            "iperf3 -c 198.51.100.1 -P 8 -t 300 -O 30 -J -4"
        );
        let argv = command(
            "iperf3",
            "2001:db8::1",
            Some(5202),
            Family::Ipv6,
            Direction::Downstream,
        );
        assert!(argv.join(" ").ends_with("-J -6 -R -p 5202"));
        let argv = command("iperf3", "h", None, Family::Ipv6, Direction::Bidirectional);
        assert_eq!(argv.last().unwrap(), "--bidir");
    }

    pub(crate) fn udp_json(reverse: bool) -> String {
        serde_json::json!({
            "start": {"version": "iperf 3.17", "test_start": {"protocol": "UDP", "num_streams": 1, "omit": 30, "duration": 300, "reverse": reverse, "bidir": false}},
            "end": {"sum": {"seconds": 300.0, "bytes": 37_000_000_000u64, "lost_packets": 30, "packets": 3_000_000, "lost_percent": 0.001, "jitter_ms": 0.05}}
        })
        .to_string()
    }

    #[test]
    fn udp_reports() {
        let argv = udp_command(
            "iperf3",
            "h",
            Some(5201),
            Family::Ipv6,
            Direction::UdpDownstream,
            "900M",
        );
        assert_eq!(
            argv.join(" "),
            "iperf3 -c h -u -b 900M -t 300 -O 30 -J -6 -R -p 5201"
        );
        let argv = udp_command(
            "iperf3",
            "h",
            None,
            Family::Ipv4,
            Direction::UdpUpstream,
            "1G",
        );
        assert!(argv.join(" ").ends_with("-J -4"));
        let t = evaluate_udp(parse(&udp_json(true)).unwrap(), Direction::UdpDownstream);
        assert_eq!(t.judgement.verdict, Verdict::Pass, "{:?}", t.judgement);
        assert_eq!(t.summary.udp.as_ref().unwrap().lost_packets, 30);
        assert!(t.goodput_bits_per_second > 0.0);
        // Wrong direction, TCP results, errors and missing stats are blocked.
        let t = evaluate_udp(parse(&udp_json(true)).unwrap(), Direction::UdpUpstream);
        assert_eq!(t.judgement.verdict, Verdict::Blocked);
        let t = evaluate_udp(
            parse(&sample_json(1, 300.0, false)).unwrap(),
            Direction::UdpUpstream,
        );
        assert_eq!(t.judgement.verdict, Verdict::Blocked);
        assert!(t.judgement.reasons.iter().any(|r| r.contains("not UDP")));
        let t = evaluate_udp(
            parse(r#"{"start":{},"error":"x"}"#).unwrap(),
            Direction::Bidirectional,
        );
        assert_eq!(t.judgement.reasons.len(), 6, "{:?}", t.judgement.reasons);
        assert_eq!(t.counted_bytes, 0);
        // TCP evaluation never accepts a UDP direction.
        let t = evaluate(parse(&udp_json(false)).unwrap(), Direction::UdpUpstream);
        assert_eq!(t.judgement.verdict, Verdict::Blocked);
    }

    struct Fake {
        out: RefCell<Option<std::io::Result<CommandOutput>>>,
    }

    impl CommandRunner for Fake {
        fn run(&self, _argv: &[String]) -> std::io::Result<CommandOutput> {
            self.out
                .borrow_mut()
                .take()
                .unwrap_or_else(|| Err(std::io::Error::other("used twice")))
        }
    }

    #[test]
    fn run_trial_uses_runner() {
        let fake = Fake {
            out: RefCell::new(Some(Ok(CommandOutput {
                status: Some(0),
                stdout: sample_json(37_600_000_000, 300.0, true),
                stderr: String::new(),
            }))),
        };
        let argv = command("iperf3", "h", None, Family::Ipv4, Direction::Downstream);
        let t = run_trial(&fake, &argv, Direction::Downstream).unwrap();
        assert_eq!(t.judgement.verdict, Verdict::Pass);
        let err = run_trial(&fake, &argv, Direction::Downstream).unwrap_err();
        assert!(err.to_string().contains("cannot run iperf3"));
    }
}
