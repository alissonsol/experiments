//! Requirements: QUAL-001, FG-04, SEC-002, SEC-003, PRX-001, PRX-002, PRX-003, PRX-005, AV-001, AV-003, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4260978c-3cb8-4fe7-88d7-3a9ec552a4f4
//!
//! After the first apply, `vop-live-vm activate` lets the controller reach
//! its steady state and, optionally, exercises a real LAN client:
//!
//! 1. **Steady state.** The background work the daemon starts in normal
//!    mode for the configuration & security area (IDS rule sync, guest
//!    stream ingestion) and the proxy/CA/cache area (classification and
//!    table pushes, CA checks). The first rule sync receives the guest's
//!    rule inventory and submits the `ids.policy` push, which renders the
//!    payload Suricata instance (design 14.3); this waits for it.
//! 2. **LAN client** (`--client <client.sh>`, run.sh `VOP_QA_CLIENT=1`):
//!    the operator flow of design 15.3–15.5 through the controller's own
//!    handlers: authorize the client's MAC with its DHCP reservation, arm
//!    the trust probe, run the probe from the client (curl with the
//!    inspection CA from the enrollment package, as
//!    `Install-vOPNsenseCA.ps1` does), type the verification code, then
//!    request content through the transparent proxy (HTTP and HTTPS) from
//!    the QA origin behind the appliance's WAN.
//!
//! The client is driven over SSH by `client.sh exec` (fixed argv: the
//! script path, `exec`, one command string).

use crate::evidence;
use anyhow::{Context, Result, anyhow, bail};
use axum::extract::State;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use vop_contracts::api::{AuthorizeClientRequest, VerifyCodeRequest};
use vop_domain::enrollment::{ClientKind, ClientStatus};
use vop_domain::network::MacAddr;
use vop_domain::operation::{Operation, OperationState};
use vopnsensed::api::extract::{Json, Operator, Path as AxPath};
use vopnsensed::app::AppState;
use vopnsensed::areas::proxy_ca_cache::{ca, clients};

/// LAN MAC of the QA client (client.sh).
pub const CLIENT_MAC: &str = "52:54:00:51:00:50";
/// DHCP reservation of the QA client (activation configuration).
pub const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 50);
/// The QA origin in the client VM's `origin` namespace, also the
/// appliance's static WAN gateway.
pub const ORIGIN_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
/// Static WAN address of the appliance in the QA client topology.
pub const WAN_ADDR: &str = "198.51.100.10/24";
/// Host name of the QA origin's TLS certificate.
pub const ORIGIN_HOST: &str = "origin.vop-qa.test";
/// A second name of the QA origin's certificate: the SNI exclusion of the
/// QA configuration (spliced by Squid, never bumped).
pub const EXCLUDED_HOST: &str = "noinspect.vop-qa.test";
/// The QA origin's IPv6 address (ULA), also the appliance's WAN gateway.
pub const ORIGIN_IP6: Ipv6Addr = Ipv6Addr::new(0xfd51, 0xc0de, 0x100, 0, 0, 0, 0, 1);
/// Static WAN IPv6 address of the appliance in the QA client topology.
pub const WAN_ADDR6: &str = "fd51:c0de:100::10/64";
/// The appliance's WAN IPv6 address alone (the peer the origin sees for
/// proxied IPv6 requests; IPv6 is not translated).
pub const WAN_IP6: &str = "fd51:c0de:100::10";
/// Static ULA prefix of the QA LAN (SLAAC plus DHCPv6, assisted RA).
pub const LAN_PREFIX6: &str = "fd51:c0de:1::/64";
/// The appliance's LAN IPv6 gateway address.
pub const LAN_GW6: Ipv6Addr = Ipv6Addr::new(0xfd51, 0xc0de, 1, 0, 0, 0, 0, 1);
/// DHCPv6 range of the QA LAN.
pub const DHCP6_START: Ipv6Addr = Ipv6Addr::new(0xfd51, 0xc0de, 1, 0, 0, 0, 0, 0x1000);
/// Last address of the DHCPv6 range.
pub const DHCP6_END: Ipv6Addr = Ipv6Addr::new(0xfd51, 0xc0de, 1, 0, 0, 0, 0, 0x1fff);
/// A second IPv4 address of the enrolled client that no lease names
/// (PRX-003/007: never routed directly).
pub const NEW_IP4: &str = "192.168.1.77";
/// A new IPv6 address of the enrolled client (like an RFC 8981 temporary
/// address), not yet learned when it is first used.
pub const NEW_IP6: &str = "fd51:c0de:1::77";
/// MAC and addresses of the unenrolled client (a macvlan in the client
/// VM's network namespace `unenr`).
pub const UNENROLLED_MAC: &str = "52:54:00:51:00:99";
/// IPv4 address of the unenrolled client (static, outside the DHCP pool).
pub const UNENROLLED_IP4: &str = "192.168.1.60";
/// IPv6 address of the unenrolled client.
pub const UNENROLLED_IP6: &str = "fd51:c0de:1::60";

fn api<T>(r: Result<T, vopnsensed::error::ApiFailure>, what: &str) -> Result<T> {
    r.map_err(|e| anyhow!("{what}: {} ({:?})", e.0.message, e.0.code))
}

fn operator() -> Operator {
    Operator {
        actor: crate::activate::actor(),
        via: vopnsensed::auth::Via::Socket,
        origin: vopnsensed::ops::Origin::Ctl,
    }
}

/// The newest operation of `kind` requested at or after `since`, waited for.
async fn wait_kind(
    ctx: &AppState,
    kind: &str,
    since: vop_domain::UtcTimestamp,
    limit: Duration,
) -> Result<Operation> {
    let start = Instant::now();
    loop {
        let found = ctx
            .ops
            .list(100)
            .map_err(|e| anyhow!("operations: {}", e.message))?
            .into_iter()
            .filter(|o| o.kind == kind && o.requested_at >= since)
            .max_by_key(|o| o.requested_at);
        if let Some(op) = found {
            return ctx
                .ops
                .wait(op.id)
                .await
                .ok_or_else(|| anyhow!("operation {} vanished", op.id));
        }
        if start.elapsed() > limit {
            bail!("no {kind} operation within {} s", limit.as_secs());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn print_op(tag: &str, op: &Operation) {
    for s in &op.steps {
        println!(
            "[{tag}] {} {:?} {}",
            s.name,
            s.state,
            s.message.clone().unwrap_or_default()
        );
    }
    println!(
        "[{tag}] {} ended {:?}: {}",
        op.kind,
        op.state,
        op.message.clone().unwrap_or_default()
    );
}

/// Step 1: starts the areas' background work and waits for the first
/// `ids.policy` push (payload Suricata rendered from the rule inventory).
pub async fn steady_state(ctx: &AppState, state: &Path) -> Result<Operation> {
    let since = ctx.clock.now();
    vopnsensed::areas::config_security::start(ctx.clone()).await;
    vopnsensed::areas::proxy_ca_cache::start(ctx.clone()).await;
    println!("[steady] background work started: IDS rule sync, stream ingestion, classification");
    let op = wait_kind(ctx, "ids.policy", since, Duration::from_secs(600))
        .await
        .context("waiting for the IDS policy push after the first rule sync")?;
    print_op("ids.policy", &op);
    evidence(
        state,
        "ids-policy-operation.json",
        &serde_json::to_value(&op)?,
    )?;
    if op.state != OperationState::Succeeded {
        bail!(
            "the IDS policy push ended {:?}: {}",
            op.state,
            op.message.clone().unwrap_or_default()
        );
    }
    Ok(op)
}

/// One command on the client (`client.sh exec CMD`): status and output.
async fn client_exec(script: &Path, cmd: &str, limit: Duration) -> Result<(i32, String)> {
    let child = tokio::process::Command::new(script)
        .arg("exec")
        .arg(cmd)
        .stdin(std::process::Stdio::null())
        .output();
    let out = tokio::time::timeout(limit, child)
        .await
        .map_err(|_| anyhow!("client command timed out after {} s", limit.as_secs()))??;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok((out.status.code().unwrap_or(-1), text))
}

/// Copies `data` to `path` on the client (`client.sh put PATH`).
async fn client_put(script: &Path, path: &str, data: &[u8]) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut child = tokio::process::Command::new(script)
        .arg("put")
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("client put: no stdin"))?;
    stdin.write_all(data).await?;
    drop(stdin);
    let st = child.wait().await?;
    if !st.success() {
        bail!("client put {path}: {st}");
    }
    Ok(())
}

/// The `X-Vop-Probe` header value of a header dump.
pub fn probe_header(headers: &str) -> Option<String> {
    headers.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(vop_contracts::probe::PROBE_HEADER)
            .then(|| v.trim().to_owned())
    })
}

/// The verification code the client utility shows: the first 8 hex
/// digits of the probe MAC, upper case, as `XXXX-XXXX`.
pub fn verification_code(header: &str) -> Option<String> {
    let h = header.get(..8)?;
    if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let h = h.to_ascii_uppercase();
    Some(format!("{}-{}", &h[..4], &h[4..]))
}

/// One client check: its command, expected substring, and outcome.
#[derive(Debug, serde::Serialize)]
pub struct ClientCheck {
    pub name: &'static str,
    pub command: String,
    pub expect: &'static str,
    pub status: i32,
    pub output: String,
    pub pass: bool,
}

/// Squid's public trust bundle on the guest (the include's first
/// `tls_outgoing_options cafile=`).
pub const GUEST_NSS_BUNDLE: &str = "/usr/local/share/certs/ca-root-nss.crt";

/// Console commands that make Squid on the QA guest trust the QA origin
/// CA (`client.sh origin-ca`): QA harness only, so HTTPS inspection can be
/// exercised against the isolated QA origin, whose CA no public bundle
/// holds. The PEM travels one line per command (short console lines) to a
/// staging file, is checked with `openssl x509`, appended to the bundle
/// once, and Squid re-reads its configuration.
pub fn qa_origin_trust_commands(pem: &str) -> Result<Vec<String>> {
    let lines: Vec<&str> = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let ok = lines.first() == Some(&"-----BEGIN CERTIFICATE-----")
        && lines.last() == Some(&"-----END CERTIFICATE-----")
        && lines.iter().all(|l| {
            l.len() <= 80
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=- ".contains(&b))
        });
    if !ok {
        bail!("the QA origin CA is not a single PEM certificate");
    }
    let staging = "/tmp/vop-qa-origin-ca.pem";
    let mut out = vec![format!(": > {staging}")];
    out.extend(
        lines
            .iter()
            .map(|l| format!("printf '%s\\n' '{l}' >> {staging}")),
    );
    let marker = "/usr/local/share/certs/.vop-qa-origin-ca";
    out.push(format!("openssl x509 -noout -subject -in {staging}"));
    out.push(format!(
        "[ -e {marker} ] || {{ cat {staging} >> {GUEST_NSS_BUNDLE} && touch {marker}; }}"
    ));
    out.push("squid -k reconfigure && echo VOP_OK".to_owned());
    Ok(out)
}

/// Runs [`qa_origin_trust_commands`] on the guest console with the CA
/// printed by `client.sh origin-ca`.
pub async fn qa_trust_origin_ca(
    state: &Path,
    console: std::net::SocketAddr,
    script: &Path,
) -> Result<()> {
    let out = tokio::process::Command::new(script)
        .arg("origin-ca")
        .stdin(std::process::Stdio::null())
        .output()
        .await?;
    if !out.status.success() {
        bail!("client.sh origin-ca: {}", out.status);
    }
    let commands = qa_origin_trust_commands(&String::from_utf8_lossy(&out.stdout))?;
    let run = crate::console_run(
        state,
        console,
        &commands,
        Duration::from_secs(120),
        "qa-origin-trust-transcript.log",
    )
    .await?;
    if run.len() != commands.len()
        || run.iter().any(|c| c.status != 0)
        || !run.last().is_some_and(|c| c.output.contains("VOP_OK"))
    {
        bail!("trusting the QA origin CA on the guest failed: {run:?}");
    }
    Ok(())
}

/// The transparent-proxy checks run on the enrolled client.
pub fn client_checks() -> Vec<(&'static str, String, &'static str)> {
    let o = ORIGIN_IP;
    let h = ORIGIN_HOST;
    let tls = format!("--resolve {h}:443:{o} --cacert vop-ca.pem");
    vec![
        (
            "http-clean-transparent",
            format!(
                "curl -sS --max-time 60 -o clean.out -w 'code=%{{http_code}}\\n' http://{o}/clean.txt; cat clean.out"
            ),
            "vOPNsense QA clean",
        ),
        (
            "http-eicar-transparent",
            format!(
                "curl -sS --max-time 60 -D eicar.h -o eicar.out -w 'code=%{{http_code}}\\n' http://{o}/eicar.com; tr -d '\\r' < eicar.h | grep -iE '^(HTTP/|x-vop)'; head -c 400 eicar.out; echo; grep -q EICAR-STANDARD eicar.out && echo VOP_PASSED_THROUGH || echo VOP_NOT_DELIVERED"
            ),
            "VOP_NOT_DELIVERED",
        ),
        (
            "https-clean-inspected",
            format!(
                "curl -sS -v --max-time 60 {tls} -o tclean.out -w 'code=%{{http_code}}\\n' https://{h}/clean.txt 2>&1 | grep -E '^\\* +(subject|issuer|SSL certificate verify)|code='; cat tclean.out"
            ),
            "vOPNsense QA clean",
        ),
        (
            "https-issuer-is-inspection-ca",
            format!(
                "echo | timeout 30 openssl s_client -connect {o}:443 -servername {h} 2>/dev/null | openssl x509 -noout -issuer -subject"
            ),
            "vOPNsense Inspection CA",
        ),
        (
            "https-eicar-inspected",
            format!(
                "curl -sS --max-time 60 {tls} -D teicar.h -o teicar.out -w 'code=%{{http_code}}\\n' https://{h}/eicar.com; tr -d '\\r' < teicar.h | grep -iE '^(HTTP/|x-vop)'; head -c 400 teicar.out; echo; grep -q EICAR-STANDARD teicar.out && echo VOP_PASSED_THROUGH || echo VOP_NOT_DELIVERED"
            ),
            "VOP_NOT_DELIVERED",
        ),
        // The vOPNsense block page (c-icap's VIRUS_FOUND template from
        // guestd's overlay) passed through Squid unchanged, with the
        // transaction reference filled (`%{X-Vop-Txid}>ih`).
        (
            "block-page-http",
            block_page_check("eicar"),
            "VOP_BLOCK_PAGE_TXID",
        ),
        (
            "block-page-https",
            block_page_check("teicar"),
            "VOP_BLOCK_PAGE_TXID",
        ),
        // SNI exclusion (design 15.6): the excluded name is spliced, so the
        // client sees the origin's own certificate; the other name is
        // bumped (https-issuer-is-inspection-ca).
        (
            "sni-excluded-spliced",
            format!(
                "echo | timeout 30 openssl s_client -connect {o}:443 -servername {EXCLUDED_HOST} 2>/dev/null | openssl x509 -noout -issuer -subject"
            ),
            "vOPNsense QA origin CA",
        ),
        (
            "sni-excluded-content",
            format!(
                "curl -sS --max-time 60 --resolve {EXCLUDED_HOST}:443:{o} --cacert /opt/vop/origin-ca.pem -o nclean.out -w 'code=%{{http_code}}\\n' https://{EXCLUDED_HOST}/clean.txt; cat nclean.out"
            ),
            "vOPNsense QA clean",
        ),
        (
            "explicit-proxy-https-inspected",
            format!(
                "curl -sS --max-time 60 -x http://192.168.1.1:3128 --cacert vop-ca.pem -o xtclean.out -w 'code=%{{http_code}}\\n' https://{o}/clean.txt; cat xtclean.out"
            ),
            "vOPNsense QA clean",
        ),
        // Design 14.3 item 6: a CONNECT inside a bumped connection (curl
        // treats the intercepted origin port as an HTTPS proxy, so its
        // CONNECT travels inside the TLS Squid bumped) is refused, never
        // tunnelled uninspected.
        (
            "connect-inside-bump-refused",
            format!(
                "curl -sS -v --max-time 60 --proxy https://{o}:443 --proxy-cacert vop-ca.pem -o inner.out https://{o}/clean.txt 2>&1 | grep -iE '^< HTTP/|x-vop-reason|tunnel failed'; grep -q 'vOPNsense QA clean' inner.out 2>/dev/null && echo VOP_PASSED_THROUGH; true"
            ),
            "403",
        ),
        (
            "explicit-proxy-from-client",
            format!(
                "curl -sS --max-time 60 -x http://192.168.1.1:3128 -o xclean.out -w 'code=%{{http_code}}\\n' http://{o}/clean.txt; cat xclean.out"
            ),
            "vOPNsense QA clean",
        ),
    ]
}

/// Reads the block answer saved by an EICAR check (`<stem>.h`,
/// `<stem>.out`): `VOP_BLOCK_PAGE_TXID` when the body is the vOPNsense
/// block page (403) and its transaction reference is filled.
pub fn block_page_check(stem: &str) -> String {
    format!(
        "tr -d '\\r' < {stem}.h | head -n 1; t=$(grep -o 'id=\"vop-txn\">[^<]*' {stem}.out | cut -d'>' -f2); s=$(grep -o 'id=\"vop-signature\">[^<]*' {stem}.out | cut -d'>' -f2); echo \"signature=$s txn=$t\"; if head -n 1 {stem}.h | grep -q ' 403' && grep -q 'Blocked by vOPNsense' {stem}.out && [ -n \"$t\" ] && [ \"$t\" != - ]; then echo VOP_BLOCK_PAGE_TXID; fi"
    )
}

/// Curl from one source address: prints `code=`, `rc=` and the origin's
/// `X-Vop-Origin-Peer`, then `VOP_DIRECT` when the origin saw `src`,
/// `VOP_VIA_PROXY` when it saw the appliance's WAN address [`WAN_IP6`]
/// (IPv6 is not translated, so that is the proxy), `VOP_OTHER_PEER` for
/// any other peer, and `VOP_REFUSED` when the connection was refused or
/// reset.
pub fn sourced_fetch(src: &str, url: &str, extra: &str) -> String {
    sourced_fetch_via("", src, url, extra)
}

/// [`sourced_fetch`] with curl run through `runner` (e.g. in a network
/// namespace).
pub fn sourced_fetch_via(runner: &str, src: &str, url: &str, extra: &str) -> String {
    format!(
        "rm -f sf.h sf.out; {runner} curl -sS --max-time 30 --interface {src} {extra} -D sf.h -o sf.out -w 'code=%{{http_code}}\\n' {url}; rc=$?; echo rc=$rc; p=$(tr -d '\\r' < sf.h 2>/dev/null | sed -n 's/^[Xx]-[Vv]op-[Oo]rigin-[Pp]eer: //p' | tail -n 1); echo peer=$p; head -c 200 sf.out 2>/dev/null; echo; case $rc in 7|35|52|56) echo VOP_REFUSED ;; 0) if [ \"$p\" = {src} ]; then echo VOP_DIRECT; elif [ \"$p\" = {WAN_IP6} ]; then echo VOP_VIA_PROXY; elif [ -n \"$p\" ]; then echo VOP_OTHER_PEER; fi ;; esac"
    )
}

/// The IPv6 checks from a learned address of the enrolled client.
pub fn ipv6_checks(src: &str) -> Vec<(&'static str, String, &'static str)> {
    let o6 = ORIGIN_IP6;
    let h = ORIGIN_HOST;
    let tls = format!("--resolve {h}:443:[{o6}] --cacert vop-ca.pem");
    vec![
        (
            "http6-clean-intercepted",
            sourced_fetch(src, &format!("http://[{o6}]/clean.txt"), ""),
            "VOP_VIA_PROXY",
        ),
        (
            "https6-clean-inspected",
            format!(
                "curl -sS -v --max-time 60 --interface {src} {tls} -o t6clean.out -w 'code=%{{http_code}}\\n' https://{h}/clean.txt 2>&1 | grep -E '^\\* +(subject|issuer)|code='; cat t6clean.out"
            ),
            "vOPNsense Inspection CA",
        ),
        (
            "https6-eicar-inspected",
            format!(
                "curl -sS --max-time 60 --interface {src} {tls} -D t6eicar.h -o t6eicar.out -w 'code=%{{http_code}}\\n' https://{h}/eicar.com; grep -q EICAR-STANDARD t6eicar.out && echo VOP_PASSED_THROUGH || echo VOP_NOT_DELIVERED"
            ),
            "VOP_NOT_DELIVERED",
        ),
        (
            "block-page-https6",
            block_page_check("t6eicar"),
            "VOP_BLOCK_PAGE_TXID",
        ),
    ]
}

/// Commands that give the client VM an unenrolled second client: a
/// macvlan on the LAN NIC with its own MAC in the network namespace
/// `unenr`, static addresses (no lease, never authorized).
pub fn unenrolled_setup() -> String {
    format!(
        "sudo ip netns del unenr 2>/dev/null; sudo ip netns add unenr && sudo ip link add link vqlan name vqun address {UNENROLLED_MAC} type macvlan mode bridge && sudo ip link set vqun netns unenr && sudo ip -n unenr link set lo up && sudo ip -n unenr addr add {UNENROLLED_IP4}/24 dev vqun && sudo ip -n unenr addr add {UNENROLLED_IP6}/64 dev vqun nodad && sudo ip -n unenr link set vqun up && sudo ip -n unenr route add default via 192.168.1.1 && sudo ip -n unenr -6 route add default via {LAN_GW6} && echo VOP_OK; sudo ip -n unenr -br addr"
    )
}

/// The checks of the unenrolled client (PRX-006: it still goes direct).
pub fn unenrolled_checks() -> Vec<(&'static str, String, &'static str)> {
    let o = ORIGIN_IP;
    let o6 = ORIGIN_IP6;
    let ns = "sudo ip netns exec unenr sudo -u ubuntu";
    vec![
        (
            "unenrolled-https-direct",
            format!(
                "echo | {ns} timeout 30 openssl s_client -connect {o}:443 -servername {ORIGIN_HOST} 2>/dev/null | openssl x509 -noout -issuer"
            ),
            "vOPNsense QA origin CA",
        ),
        (
            "unenrolled-http-direct",
            format!(
                "{ns} curl -sS --max-time 30 -o /tmp/uclean.out -w 'code=%{{http_code}}\\n' http://{o}/clean.txt; cat /tmp/uclean.out"
            ),
            "vOPNsense QA clean",
        ),
        (
            "unenrolled-http6-direct",
            sourced_fetch_via(ns, UNENROLLED_IP6, &format!("http://[{o6}]/clean.txt"), ""),
            "VOP_DIRECT",
        ),
    ]
}

/// Global addresses of the client's LAN NIC in the LAN prefix.
fn lan6_addrs(out: &str) -> Vec<Ipv6Addr> {
    out.split_whitespace()
        .filter_map(|w| w.split('/').next()?.parse::<Ipv6Addr>().ok())
        .filter(|a| a.segments()[..4] == LAN_GW6.segments()[..4])
        .collect()
}

/// The enrolled client's addresses as the controller classifies them.
async fn controller_addresses(ctx: &AppState, mac: MacAddr) -> Result<Vec<IpAddr>> {
    let list = api(clients::list(State(ctx.clone())).await, "clients")?.0;
    Ok(list
        .clients
        .into_iter()
        .find(|v| v.binding.as_ref().is_some_and(|b| b.mac == mac))
        .map(|v| v.addresses)
        .unwrap_or_default())
}

/// Polls the controller (refreshing the tables) until it classifies
/// `want` as one of the client's addresses.
async fn wait_learned(ctx: &AppState, mac: MacAddr, want: IpAddr, limit: Duration) -> Result<()> {
    let start = Instant::now();
    loop {
        let _ = clients::refresh_tables(ctx).await;
        let have = controller_addresses(ctx, mac).await?;
        if have.contains(&want) {
            println!("[client] the controller learned {want}: {have:?}");
            return Ok(());
        }
        if start.elapsed() > limit {
            bail!(
                "the controller did not learn {want} within {} s (addresses {have:?})",
                limit.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn run_check(
    script: &Path,
    name: &'static str,
    command: String,
    expect: &'static str,
) -> ClientCheck {
    let (status, output) = client_exec(script, &command, Duration::from_secs(120))
        .await
        .unwrap_or_else(|e| (-1, e.to_string()));
    let pass = output.contains(expect) && !output.contains("VOP_PASSED_THROUGH");
    println!(
        "[client] {} {name}: {}",
        if pass { "PASS" } else { "FAIL" },
        output.trim().replace('\n', " | ")
    );
    ClientCheck {
        name,
        command,
        expect,
        status,
        output,
        pass,
    }
}

fn phase_failure(name: &'static str, e: &anyhow::Error) -> ClientCheck {
    println!("[client] FAIL {name}: {e:#}");
    ClientCheck {
        name,
        command: String::new(),
        expect: "",
        status: -1,
        output: format!("{e:#}"),
        pass: false,
    }
}

/// IPv6 (NET-005, PRX-003): the client's SLAAC/DHCPv6 addresses reach the
/// controller through guestd's NDP observations, land in `vop_enrolled6`,
/// and the client's IPv6 HTTP/HTTPS is intercepted.
async fn ipv6_phase(ctx: &AppState, script: &Path, mac: MacAddr) -> Vec<ClientCheck> {
    let mut checks = Vec::new();
    let start = Instant::now();
    let addrs = loop {
        let out = client_exec(
            script,
            "ip -6 -o addr show dev vqlan scope global",
            Duration::from_secs(30),
        )
        .await
        .map(|(_, o)| o)
        .unwrap_or_default();
        let a = lan6_addrs(&out);
        if !a.is_empty() {
            println!(
                "[client] IPv6 on vqlan: {}",
                out.trim().replace('\n', " | ")
            );
            break a;
        }
        if start.elapsed() > Duration::from_secs(180) {
            checks.push(phase_failure(
                "ipv6-client-address",
                &anyhow!("no address in {LAN_PREFIX6} on the client: {out}"),
            ));
            return checks;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    };
    checks.push(ClientCheck {
        name: "ipv6-client-address",
        command: "ip -6 -o addr show dev vqlan scope global".into(),
        expect: LAN_PREFIX6,
        status: 0,
        output: format!("{addrs:?}"),
        pass: true,
    });
    // Traffic from every address to the gateway makes the appliance
    // resolve it (NDP), which guestd reports.
    let ping = addrs
        .iter()
        .map(|a| format!("ping -6 -c 2 -W 2 -I {a} {LAN_GW6} >/dev/null 2>&1; echo {a} rc=$?"))
        .collect::<Vec<_>>()
        .join("; ");
    let _ = client_exec(script, &ping, Duration::from_secs(60)).await;
    let mut learned = None;
    for a in &addrs {
        match wait_learned(ctx, mac, IpAddr::V6(*a), Duration::from_secs(300)).await {
            Ok(()) => {
                learned = Some(*a);
                break;
            }
            Err(e) => println!("[client] {e:#}"),
        }
    }
    let Some(src) = learned else {
        checks.push(phase_failure(
            "ndp-learned-enrolled6",
            &anyhow!("no IPv6 address of the client reached the controller ({addrs:?})"),
        ));
        return checks;
    };
    checks.push(ClientCheck {
        name: "ndp-learned-enrolled6",
        command: "controller: clients list addresses".into(),
        expect: "learned",
        status: 0,
        output: format!(
            "learned {src}; controller addresses {:?}",
            controller_addresses(ctx, mac).await.unwrap_or_default()
        ),
        pass: true,
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    for (name, command, expect) in ipv6_checks(&src.to_string()) {
        checks.push(run_check(script, name, command, expect).await);
    }
    checks
}

/// PRX-003/007: a new address of the enrolled client is never routed
/// directly (the link-layer classification resets it until the address is
/// learned, then it is intercepted); an unenrolled client still goes
/// direct (PRX-006).
async fn new_address_phase(ctx: &AppState, script: &Path, mac: MacAddr) -> Vec<ClientCheck> {
    let o = ORIGIN_IP;
    let o6 = ORIGIN_IP6;
    let mut checks = Vec::new();
    let add4 = format!("sudo ip addr add {NEW_IP4}/24 dev vqlan 2>&1; ");
    checks.push(
        run_check(
            script,
            "prx-new-ipv4-http-not-direct",
            add4 + &sourced_fetch(NEW_IP4, &format!("http://{o}/clean.txt"), ""),
            "VOP_REFUSED",
        )
        .await,
    );
    checks.push(
        run_check(
            script,
            "prx-new-ipv4-https-not-direct",
            sourced_fetch(
                NEW_IP4,
                &format!("https://{ORIGIN_HOST}/clean.txt"),
                &format!("--resolve {ORIGIN_HOST}:443:{o} --cacert /opt/vop/origin-ca.pem"),
            ),
            "VOP_REFUSED",
        )
        .await,
    );
    let _ = client_exec(
        script,
        &format!("sudo ip addr del {NEW_IP4}/24 dev vqlan"),
        Duration::from_secs(30),
    )
    .await;
    let add6 = format!("sudo ip -6 addr add {NEW_IP6}/64 dev vqlan nodad 2>&1; ");
    checks.push(
        run_check(
            script,
            "prx-new-ipv6-not-direct",
            add6 + &sourced_fetch(NEW_IP6, &format!("http://[{o6}]/clean.txt"), ""),
            "VOP_REFUSED",
        )
        .await,
    );
    let new6: Ipv6Addr = NEW_IP6.parse().unwrap_or(Ipv6Addr::UNSPECIFIED);
    match wait_learned(ctx, mac, IpAddr::V6(new6), Duration::from_secs(300)).await {
        Ok(()) => {
            tokio::time::sleep(Duration::from_secs(5)).await;
            checks.push(
                run_check(
                    script,
                    "prx-new-ipv6-learned-intercepted",
                    sourced_fetch(NEW_IP6, &format!("http://[{o6}]/clean.txt"), ""),
                    "VOP_VIA_PROXY",
                )
                .await,
            );
        }
        Err(e) => checks.push(phase_failure("prx-new-ipv6-learned-intercepted", &e)),
    }
    let _ = client_exec(
        script,
        &format!("sudo ip -6 addr del {NEW_IP6}/64 dev vqlan"),
        Duration::from_secs(30),
    )
    .await;
    checks.push(run_check(script, "unenrolled-setup", unenrolled_setup(), "VOP_OK").await);
    for (name, command, expect) in unenrolled_checks() {
        checks.push(run_check(script, name, command, expect).await);
    }
    checks
}

/// Step 2: enrolls the QA client through the controller and runs the
/// transparent-proxy checks on it. Returns the checks (evidence written).
pub async fn client_phase(
    ctx: &AppState,
    state: &Path,
    script: PathBuf,
) -> Result<Vec<ClientCheck>> {
    let mac: MacAddr = CLIENT_MAC
        .parse()
        .map_err(|e| anyhow!("{CLIENT_MAC}: {e:?}"))?;
    // The client VM is reachable over vop-qa-ctl once cloud-init ran.
    let start = Instant::now();
    loop {
        match client_exec(
            &script,
            "cloud-init status --wait >/dev/null 2>&1; ip -4 -o addr show vqlan; ip netns list",
            Duration::from_secs(300),
        )
        .await
        {
            Ok((0, out)) if out.contains("192.168.1.") => {
                println!("[client] up: {}", out.trim().replace('\n', " | "));
                break;
            }
            Ok((_, out)) if start.elapsed() > Duration::from_secs(900) => {
                bail!("the QA client has no LAN lease: {out}")
            }
            Err(e) if start.elapsed() > Duration::from_secs(900) => {
                return Err(e.context("the QA client is not reachable over vop-qa-ctl"));
            }
            _ => tokio::time::sleep(Duration::from_secs(10)).await,
        }
    }
    let leases = ctx.ports.guest.client()?.leases().await?;
    let lease = leases.dhcp4.iter().find(|l| l.mac == mac);
    println!("[client] guest lease for {CLIENT_MAC}: {lease:?}");
    if lease.map(|l| l.ip) != Some(CLIENT_IP) {
        bail!("the QA client did not get its reservation {CLIENT_IP}: {lease:?}");
    }

    // Authorize (design 15.3: MAC + reserved address on LAN).
    let since = ctx.clock.now();
    api(
        clients::authorize(
            State(ctx.clone()),
            operator(),
            Json(AuthorizeClientRequest {
                display_name: "vop-qa-client".into(),
                kind: ClientKind::Device,
                mac,
                network: "LAN".into(),
                dhcp4_reservation: Some(CLIENT_IP),
                duid: None,
                enroll: true,
            }),
        )
        .await,
        "authorize",
    )?;
    let op = wait_kind(ctx, "clients.authorize", since, Duration::from_secs(60)).await?;
    print_op("clients.authorize", &op);
    let list = api(clients::list(State(ctx.clone())).await, "clients")?.0;
    let view = list
        .clients
        .iter()
        .find(|v| v.binding.as_ref().is_some_and(|b| b.mac == mac))
        .ok_or_else(|| anyhow!("the authorized client is not listed"))?;
    let id = view.client.id;
    println!("[client] authorized {id}: {:?}", view.client.status);

    // The enrollment package's CA certificate (PEM), as the operator downloads it.
    let (generation, fp) = api(ca::generation_fp(ctx, None), "CA generation")?;
    let pkg = api(ca::package(ctx, generation), "enrollment package")?;
    let crt = pkg
        .files
        .iter()
        .find(|f| f.name.ends_with(".crt"))
        .ok_or_else(|| anyhow!("the enrollment package has no .crt"))?;
    client_put(&script, "vop-ca.pem", &crt.content).await?;
    println!("[client] CA generation {generation} ({fp}) copied to the client");

    // Arm, probe, type the code (retried while the probe table and the
    // stream ingestion catch up).
    let since = ctx.clock.now();
    api(
        clients::probe_arm(State(ctx.clone()), operator(), AxPath(id.to_string())).await,
        "probe arm",
    )?;
    let op = wait_kind(ctx, "clients.probe_arm", since, Duration::from_secs(60)).await?;
    print_op("clients.probe_arm", &op);
    // The client is dual-stack: the probe name has A and AAAA records
    // (the LAN gateway). The default (IPv6 preferred, as the client
    // utility on a dual-stack host) is tried first; after 90 s the QA
    // flow falls back to IPv4 and records the dual-stack result.
    let probe = |family: &str| {
        format!(
            "n=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \\n'); curl -sS {family} -v --max-time 20 --cacert vop-ca.pem -D probe.h -o probe.json \"https://enroll-probe.vopnsense.internal/probe?nonce=$n\" 2>probe.err; echo \"rc=$? nonce=$n\"; grep -E '^\\* +(Connected|Trying|connect to)' probe.err | head -n 4; tr -d '\\r' < probe.h; cat probe.json"
        )
    };
    let start = Instant::now();
    let mut family = "";
    let mut dual_stack_out = String::new();
    let (probe_out, code) = loop {
        let cmd = probe(family);
        let (_, out) = client_exec(&script, &cmd, Duration::from_secs(60)).await?;
        if let Some(code) = probe_header(&out).as_deref().and_then(verification_code) {
            break (out, code);
        }
        if family.is_empty() {
            dual_stack_out = out.clone();
            if start.elapsed() > Duration::from_secs(90) {
                println!("[client] dual-stack probe not answered; falling back to IPv4");
                family = "-4";
            }
        }
        if start.elapsed() > Duration::from_secs(270) {
            bail!("the trust probe did not answer: {out}");
        }
        println!(
            "[client] probe not answered yet: {}",
            out.trim().replace('\n', " | ")
        );
        tokio::time::sleep(Duration::from_secs(10)).await;
    };
    println!("[client] probe answered; verification code {code}");
    let mut probe_check = vec![
        ClientCheck {
            name: "trust-probe-dual-stack",
            command: probe(""),
            expect: "X-Vop-Probe",
            status: 0,
            output: if family.is_empty() {
                probe_out.clone()
            } else {
                dual_stack_out
            },
            pass: family.is_empty(),
        },
        ClientCheck {
            name: "trust-probe",
            command: probe(family),
            expect: "X-Vop-Probe",
            status: 0,
            output: probe_out,
            pass: true,
        },
    ];
    let start = Instant::now();
    let active = loop {
        match clients::verify_code(
            State(ctx.clone()),
            operator(),
            AxPath(id.to_string()),
            Json(VerifyCodeRequest { code: code.clone() }),
        )
        .await
        {
            Ok(v) => break v.0,
            Err(e) if start.elapsed() < Duration::from_secs(120) => {
                println!("[client] verify-code: {} (retrying)", e.0.message);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(e) => bail!("verify-code: {}", e.0.message),
        }
    };
    println!(
        "[client] verified: status {:?}, addresses {:?}",
        active.client.status, active.addresses
    );
    if active.client.status != ClientStatus::Active {
        bail!(
            "the client is {:?} after verification",
            active.client.status
        );
    }
    // The tables are pushed in the background; push them now as well.
    match clients::refresh_tables(ctx).await {
        Ok(m) => println!("[client] {m}"),
        Err(e) => println!("[client] table refresh: {}", e.message),
    }
    tokio::time::sleep(Duration::from_secs(5)).await;

    let mut checks = std::mem::take(&mut probe_check);
    for (name, command, expect) in client_checks() {
        checks.push(run_check(&script, name, command, expect).await);
    }
    evidence(state, "client-checks.json", &serde_json::to_value(&checks)?)?;
    checks.extend(ipv6_phase(ctx, &script, mac).await);
    evidence(state, "client-checks.json", &serde_json::to_value(&checks)?)?;
    checks.extend(new_address_phase(ctx, &script, mac).await);
    evidence(state, "client-checks.json", &serde_json::to_value(&checks)?)?;
    let list = api(clients::list(State(ctx.clone())).await, "clients")?.0;
    evidence(state, "clients.json", &serde_json::to_value(&list)?)?;
    Ok(checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_qa_origin_ca_travels_in_short_checked_lines() {
        let pem = "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAKHBfpegPjMCMA0GCSqGSIb3DQEBCwUAMBExDzANBgNVBAMMBnRl\nc3RDQTAeFw0=\n-----END CERTIFICATE-----\n";
        let c = qa_origin_trust_commands(pem).expect("commands");
        assert_eq!(c.len(), 8);
        assert!(c[1].starts_with("printf '%s\\n' '-----BEGIN CERTIFICATE-----' >> "));
        assert!(c.iter().all(|l| !l.contains('\n')), "{c:?}");
        assert!(c.iter().all(|l| l.len() < 200), "{c:?}");
        assert!(c[6].contains(GUEST_NSS_BUNDLE));
        assert_eq!(c[7], "squid -k reconfigure && echo VOP_OK");
        assert!(qa_origin_trust_commands("not a pem").is_err());
        assert!(qa_origin_trust_commands(&pem.replace("MIIB", "MI'IB")).is_err());
    }

    #[test]
    fn the_probe_header_and_code_are_read_like_the_client_utility() {
        let h = "HTTP/1.1 200 OK\nx-vop-probe: 0a1b2c3d4e5f\nContent-Type: application/json\n";
        let v = probe_header(h).expect("header");
        assert_eq!(v, "0a1b2c3d4e5f");
        assert_eq!(verification_code(&v).as_deref(), Some("0A1B-2C3D"));
        assert_eq!(verification_code("0a1b"), None);
        assert_eq!(verification_code("zzzzzzzz"), None);
        assert_eq!(probe_header("HTTP/1.1 403\n"), None);
    }

    #[test]
    fn every_client_check_targets_the_qa_origin() {
        let checks = client_checks();
        assert!(checks.len() >= 5);
        for (name, cmd, _) in checks {
            if name.starts_with("block-page") {
                // Reads the answer an EICAR check saved.
                assert!(cmd.contains("eicar.out"), "{cmd}");
                continue;
            }
            assert!(
                cmd.contains("198.51.100.1") || cmd.contains(ORIGIN_HOST),
                "{cmd}"
            );
        }
        for (_, cmd, _) in ipv6_checks("fd51:c0de:1::5")
            .into_iter()
            .chain(unenrolled_checks())
        {
            assert!(
                cmd.contains("fd51:c0de:100::1")
                    || cmd.contains("198.51.100.1")
                    || cmd.contains("eicar.out"),
                "{cmd}"
            );
            assert!(!cmd.contains('\n'), "{cmd}");
        }
    }

    #[test]
    fn the_qa_addresses_are_consistent() {
        let net = |a: Ipv6Addr| u128::from(a) >> 64;
        let (lan, len) = LAN_PREFIX6.split_once('/').expect("prefix");
        assert_eq!(len, "64");
        let lan: Ipv6Addr = lan.parse().expect("lan");
        for a in [LAN_GW6, DHCP6_START, DHCP6_END] {
            assert_eq!(net(a), net(lan), "{a}");
        }
        for a in [NEW_IP6, UNENROLLED_IP6] {
            assert_eq!(net(a.parse().expect("a")), net(lan), "{a}");
        }
        let (wan, len) = WAN_ADDR6.split_once('/').expect("wan");
        assert_eq!((wan, len), (WAN_IP6, "64"));
        assert_eq!(net(wan.parse().expect("wan")), net(ORIGIN_IP6));
        assert_eq!(
            lan6_addrs(
                "2: vqlan    inet6 fd51:c0de:1::1234/64 scope global dynamic\n inet6 fd00::1/64"
            ),
            vec!["fd51:c0de:1::1234".parse::<Ipv6Addr>().expect("a")]
        );
    }

    #[test]
    fn sourced_fetches_classify_the_path() {
        let c = sourced_fetch("fd51:c0de:1::77", "http://[fd51:c0de:100::1]/clean.txt", "");
        assert!(c.contains("--interface fd51:c0de:1::77"));
        assert!(
            c.contains("VOP_REFUSED") && c.contains("VOP_DIRECT") && c.contains("VOP_VIA_PROXY")
        );
        assert!(block_page_check("eicar").contains("eicar.out"));
        assert!(unenrolled_setup().contains(UNENROLLED_MAC));
    }
}
