//! Requirements: CERT-001, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42308dc0-a106-4d2a-b140-4d6fa200af7b
//!
//! Production dependencies of the runtime wiring: the RSA key source
//! (`openssl genpkey`, fixed argv in `vop_certs::sys`), the client
//! utility scripts packaged in `<release>/share/client`, and the host
//! metric sampler over `/proc` and `/sys/class/net`.

use std::path::PathBuf;
use std::sync::Arc;

use vop_certs::export::ClientScripts;
use vop_certs::keys::KeyGenerator;
use vop_certs::sys::OpenSslRsaKeySource;
use vop_telemetry::metrics::{HOST_SAMPLE_INTERVAL, HostSampler};
use vop_telemetry::sys::LinuxHostSource;

use crate::app::AppContext;
use crate::wiring::WiringDeps;

/// Label of the host samples.
pub const HOST_LABEL: &str = "host";

/// The production wiring dependencies.
pub fn production_deps(ctx: &AppContext) -> WiringDeps {
    let scripts = ctx
        .settings
        .install
        .as_ref()
        .map(|i| i.release_path.join("share/client"))
        .and_then(|d| match ClientScripts::from_dir(&d) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!(error = %e, dir = %d.display(), "client scripts not packaged; enrollment packages carry the certificate only");
                None
            }
        });
    let mut paths = vec![PathBuf::from("/")];
    if let Some(r) = ctx.runtime_root() {
        paths.push(r.path().to_path_buf());
    }
    let mut sampler = HostSampler::new(
        LinuxHostSource::new(),
        HOST_LABEL,
        paths,
        HOST_SAMPLE_INTERVAL,
    );
    WiringDeps {
        keygen: KeyGenerator::new(Arc::new(OpenSslRsaKeySource::default())),
        scripts,
        host_sampler: Some(Box::new(move |now| sampler.sample(now))),
    }
}
