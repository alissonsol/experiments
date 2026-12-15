//! Requirements: QUAL-002, QUAL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c28dc2-10c0-4ac8-9e25-dd55ec6aae1b
//!
//! Lab actions: fixed argv executed on an endpoint declared in the
//! environment file. Appliance actions run locally when the appliance has
//! no SSH descriptor; everything else runs through `ssh` in batch mode with
//! strict host-key checking. Each argv element is quoted for the remote
//! shell (POSIX or PowerShell), so the remote side receives exactly the
//! declared words. WinRM endpoints are accepted for inventory but actions on
//! them are reported as blocked.

use crate::env::{
    APPLIANCE_ENDPOINT, Action, Client, ClientOs, ClientRole, QualEnv, SshAccess, Transport,
    WAN_SERVER_ENDPOINT,
};
use crate::model::EndpointKind;
use crate::results::StepOutcome;
use async_trait::async_trait;
use std::time::Duration;

/// Exit status a lab action uses to report "blocked".
pub const EXIT_BLOCKED: i32 = 4;
/// Exit status `ssh` uses for its own errors.
pub const EXIT_SSH_ERROR: i32 = 255;

/// Output of a finished command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommandOutput {
    /// Exit status (`None` if killed by a signal or timed out).
    pub status: Option<i32>,
    /// Captured stdout.
    pub stdout: Vec<u8>,
    /// Captured stderr.
    pub stderr: Vec<u8>,
    /// The timeout expired and the command was killed.
    pub timed_out: bool,
}

/// Executes a fixed argv (no shell).
#[async_trait]
pub trait CommandRunner: Send + Sync {
    /// Runs `argv` with a timeout.
    async fn run(&self, argv: &[String], timeout: Duration) -> std::io::Result<CommandOutput>;
}

/// Remote shell dialect, for argument quoting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    /// POSIX `sh` (Ubuntu, macOS, the appliance, the WAN server).
    Posix,
    /// PowerShell (Windows OpenSSH with PowerShell as the default shell).
    PowerShell,
}

/// Where an action runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Endpoint name.
    pub endpoint: String,
    /// SSH access; `None` means local execution on the harness host.
    pub ssh: Option<SshAccess>,
    /// Remote shell.
    pub shell: Shell,
}

/// A resolved action, ready to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    /// The action.
    pub action: Action,
    /// The target.
    pub target: Target,
    /// The exact argv the harness executes.
    pub argv: Vec<String>,
}

fn client_matches(kind: EndpointKind, client: &Client) -> bool {
    match kind {
        EndpointKind::EnrolledClient => client.role == ClientRole::Enrolled,
        EndpointKind::DirectClient => {
            matches!(client.role, ClientRole::Direct | ClientRole::Incompatible)
        }
        EndpointKind::AnyClient => true,
        EndpointKind::Appliance | EndpointKind::WanServer => false,
    }
}

/// Resolves an action id for a step, or explains why the step is blocked.
pub fn prepare(env: &QualEnv, action_id: &str, kind: EndpointKind) -> Result<Prepared, String> {
    let action = env.action(action_id).ok_or_else(|| {
        format!("lab action `{action_id}` is not declared in the environment file")
    })?;
    let target = match (kind, action.endpoint.as_str()) {
        (EndpointKind::Appliance, APPLIANCE_ENDPOINT) => Target {
            endpoint: APPLIANCE_ENDPOINT.into(),
            ssh: env.appliance.ssh.clone(),
            shell: Shell::Posix,
        },
        (EndpointKind::WanServer, WAN_SERVER_ENDPOINT) => {
            let w = env
                .wan_server
                .as_ref()
                .ok_or_else(|| "no [wan_server] is declared".to_owned())?;
            Target {
                endpoint: WAN_SERVER_ENDPOINT.into(),
                ssh: Some(w.ssh.clone()),
                shell: Shell::Posix,
            }
        }
        (_, name) => {
            let client = env
                .client(name)
                .filter(|c| client_matches(kind, c))
                .ok_or_else(|| {
                    format!(
                        "lab action `{action_id}` targets endpoint `{name}`, which is not a {}",
                        kind.label()
                    )
                })?;
            if client.transport == Transport::Winrm {
                return Err(format!(
                    "endpoint `{name}` uses WinRM; vop-qual executes actions over OpenSSH only (enable the Windows OpenSSH server)"
                ));
            }
            let shell = if client.os == ClientOs::Windows {
                Shell::PowerShell
            } else {
                Shell::Posix
            };
            Target {
                endpoint: client.name.clone(),
                ssh: Some(client.access.clone()),
                shell,
            }
        }
    };
    let argv = command_argv(&env.tools.ssh.to_string_lossy(), &target, &action.argv);
    Ok(Prepared {
        action: action.clone(),
        target,
        argv,
    })
}

/// POSIX single-quote quoting.
pub fn quote_posix(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// PowerShell single-quote quoting.
pub fn quote_powershell(word: &str) -> String {
    format!("'{}'", word.replace('\'', "''"))
}

/// The argv the harness executes for an action on a target.
pub fn command_argv(ssh_bin: &str, target: &Target, argv: &[String]) -> Vec<String> {
    let Some(ssh) = &target.ssh else {
        return argv.to_vec();
    };
    let mut out = vec![
        ssh_bin.to_owned(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
        "-o".into(),
        "ConnectTimeout=15".into(),
        "-p".into(),
        ssh.port.to_string(),
        "-l".into(),
        ssh.user.clone(),
    ];
    if let Some(id) = &ssh.identity_file {
        out.push("-i".into());
        out.push(id.to_string_lossy().into_owned());
        out.push("-o".into());
        out.push("IdentitiesOnly=yes".into());
    }
    if let Some(kh) = &ssh.known_hosts {
        out.push("-o".into());
        out.push(format!("UserKnownHostsFile={}", kh.to_string_lossy()));
    }
    out.push("--".into());
    out.push(ssh.host.clone());
    let remote = match target.shell {
        Shell::Posix => argv
            .iter()
            .map(|w| quote_posix(w))
            .collect::<Vec<_>>()
            .join(" "),
        Shell::PowerShell => {
            let words: Vec<String> = argv.iter().map(|w| quote_powershell(w)).collect();
            format!("& {}; exit $LASTEXITCODE", words.join(" "))
        }
    };
    out.push(remote);
    out
}

/// Maps a command result to a step outcome.
pub fn classify(output: &CommandOutput, via_ssh: bool) -> StepOutcome {
    if output.timed_out {
        return StepOutcome::fail("the action timed out and was killed");
    }
    match output.status {
        Some(0) => StepOutcome::Pass,
        Some(EXIT_BLOCKED) => StepOutcome::blocked("the lab action reported blocked (exit 4)"),
        Some(EXIT_SSH_ERROR) if via_ssh => {
            StepOutcome::blocked("ssh could not reach the endpoint (exit 255)")
        }
        Some(code) => StepOutcome::fail(format!("the lab action exited with status {code}")),
        None => StepOutcome::fail("the lab action was terminated by a signal"),
    }
}

/// Renders the log of an executed command.
pub fn render_log(argv: &[String], output: &CommandOutput) -> Vec<u8> {
    let mut log = format!(
        "argv: {}\nstatus: {}\ntimed_out: {}\n--- stdout ---\n",
        serde_json::to_string(argv).unwrap_or_default(),
        output
            .status
            .map_or_else(|| "none".to_owned(), |s| s.to_string()),
        output.timed_out
    )
    .into_bytes();
    log.extend_from_slice(&output.stdout);
    log.extend_from_slice(b"\n--- stderr ---\n");
    log.extend_from_slice(&output.stderr);
    log
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::tests::VALID;

    fn env_with(extra: &str) -> QualEnv {
        QualEnv::parse(&format!("{VALID}\n{extra}")).unwrap()
    }

    #[test]
    fn quoting() {
        assert_eq!(quote_posix("it's"), "'it'\\''s'");
        assert_eq!(quote_posix("$(rm -rf /)"), "'$(rm -rf /)'");
        assert_eq!(quote_powershell("it's"), "'it''s'");
    }

    #[test]
    fn local_appliance_action() {
        let env = env_with("");
        let p = prepare(&env, "at28.reboot-host", EndpointKind::Appliance).unwrap();
        assert_eq!(p.target.ssh, None);
        assert_eq!(p.argv, vec!["sudo", "-n", "systemctl", "reboot"]);
    }

    #[test]
    fn ssh_client_action() {
        let env = env_with("");
        let p = prepare(&env, "at09.connectivity", EndpointKind::AnyClient).unwrap();
        assert_eq!(p.argv[0], "/usr/bin/ssh");
        let n = p.argv.len();
        assert_eq!(p.argv[n - 3], "--");
        assert_eq!(p.argv[n - 2], "192.0.2.50");
        assert_eq!(p.argv[n - 1], "'/opt/qual/at09-connectivity.sh' 'it'\\''s'");
        assert!(p.argv.contains(&"StrictHostKeyChecking=yes".to_owned()));
        assert!(p.argv.contains(&"BatchMode=yes".to_owned()));
        // enrolled client also satisfies EnrolledClient, but not DirectClient
        assert!(prepare(&env, "at09.connectivity", EndpointKind::EnrolledClient).is_ok());
        let e = prepare(&env, "at09.connectivity", EndpointKind::DirectClient).unwrap_err();
        assert!(
            e.contains("not a unenrolled/incompatible LAN client"),
            "{e}"
        );
    }

    #[test]
    fn wan_server_windows_and_errors() {
        let env = env_with(
            "[[action]]\nid = \"at08.dhcp4\"\nendpoint = \"wan-server\"\nargv = [\"/opt/qual/dhcp4\"]\n\
             [[action]]\nid = \"at37.direct\"\nendpoint = \"win-1\"\nargv = [\"x\"]\n\
             [[action]]\nid = \"at10.wrong\"\nendpoint = \"appliance\"\nargv = [\"x\"]\n",
        );
        let p = prepare(&env, "at08.dhcp4", EndpointKind::WanServer).unwrap();
        assert!(p.argv.contains(&"-i".to_owned()));
        assert!(
            p.argv
                .contains(&"UserKnownHostsFile=/home/qual/.ssh/known_hosts".to_owned())
        );
        assert_eq!(p.argv.last().unwrap(), "'/opt/qual/dhcp4'");
        let e = prepare(&env, "at37.direct", EndpointKind::DirectClient).unwrap_err();
        assert!(e.contains("WinRM"), "{e}");
        let e = prepare(&env, "at10.wrong", EndpointKind::WanServer).unwrap_err();
        assert!(e.contains("not a WAN-side server"), "{e}");
        let e = prepare(&env, "at99.none", EndpointKind::Appliance).unwrap_err();
        assert!(e.contains("not declared"), "{e}");

        // WAN-server action without a declared WAN server cannot be built
        let mut no_wan = env.clone();
        no_wan.wan_server = None;
        let e = prepare(&no_wan, "at08.dhcp4", EndpointKind::WanServer).unwrap_err();
        assert!(e.contains("no [wan_server]"), "{e}");
    }

    #[test]
    fn powershell_target() {
        let target = Target {
            endpoint: "w".into(),
            ssh: Some(SshAccess {
                host: "h".into(),
                user: "u".into(),
                port: 2222,
                identity_file: None,
                known_hosts: None,
            }),
            shell: Shell::PowerShell,
        };
        let argv = command_argv(
            "ssh",
            &target,
            &["pwsh".into(), "-File".into(), "C:\\q\\it's.ps1".into()],
        );
        assert_eq!(
            argv.last().unwrap(),
            "& 'pwsh' '-File' 'C:\\q\\it''s.ps1'; exit $LASTEXITCODE"
        );
        assert!(argv.contains(&"2222".to_owned()));
        assert!(!argv.contains(&"-i".to_owned()));
    }

    #[test]
    fn classification_and_log() {
        let out = |status, timed_out| CommandOutput {
            status,
            timed_out,
            ..Default::default()
        };
        assert_eq!(classify(&out(Some(0), false), true), StepOutcome::Pass);
        assert!(matches!(
            classify(&out(Some(4), false), false),
            StepOutcome::Blocked { .. }
        ));
        assert!(matches!(
            classify(&out(Some(255), false), true),
            StepOutcome::Blocked { .. }
        ));
        assert!(matches!(
            classify(&out(Some(255), false), false),
            StepOutcome::Fail { .. }
        ));
        assert!(matches!(
            classify(&out(Some(1), false), true),
            StepOutcome::Fail { .. }
        ));
        assert!(matches!(
            classify(&out(None, false), true),
            StepOutcome::Fail { .. }
        ));
        assert!(matches!(
            classify(&out(None, true), true),
            StepOutcome::Fail { .. }
        ));
        let log = render_log(
            &["a".into()],
            &CommandOutput {
                status: Some(0),
                stdout: b"OUT".to_vec(),
                stderr: b"ERR".to_vec(),
                timed_out: false,
            },
        );
        let text = String::from_utf8(log).unwrap();
        assert!(text.contains("argv: [\"a\"]") && text.contains("OUT") && text.contains("ERR"));
        let text = String::from_utf8(render_log(&[], &out(None, true))).unwrap();
        assert!(text.contains("status: none"));
    }
}
