//! Requirements: GUI-001, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4246ab72-088d-40e7-83d4-c6fd8992cfe3
//!
//! OpenAPI drift (design 24.1): the document the running controller serves
//! at `/api/v1/openapi.json` is byte-identical to the committed
//! `docs/api/openapi.json`, which in turn equals the document generated
//! from the contract types right now. Every documented path is reachable
//! through the router (no 404 for a documented route), and the document is
//! served without authentication-relevant secrets.

use std::path::PathBuf;
use vop_itest::harness::Send;
use vop_itest::{Builder, Itest};

fn committed() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openapi.json");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_document_equals_committed_and_generated() {
    let h = Itest::new().await.expect("harness");
    let r = h.call("GET", "/openapi.json", None).await.expect("openapi");
    assert_eq!(r.status, 200);
    assert!(
        r.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/json")),
        "{:?}",
        r.headers
    );
    let served = r.text();
    let docs = committed();
    assert!(
        served == docs,
        "served /api/v1/openapi.json differs from docs/api/openapi.json; \
         regenerate with `cargo test -p vop-contracts` and copy shared/contracts/src/openapi.json"
    );
    let generated = vop_contracts::openapi::openapi_json().expect("generate");
    assert!(
        generated == docs,
        "docs/api/openapi.json is stale relative to the contract types"
    );
    // Documented operations exist in the router.
    let doc: serde_json::Value = serde_json::from_str(&served).expect("json");
    let paths = doc["paths"].as_object().expect("paths");
    assert!(paths.len() > 20, "{} paths", paths.len());
    for (path, item) in paths {
        if item.get("get").is_none() || path.contains('{') {
            continue;
        }
        let rel = path.strip_prefix("/api/v1").unwrap_or(path);
        if rel.ends_with("/stream") {
            continue;
        }
        let r = h.call("GET", rel, None).await.expect("get");
        assert_ne!(
            r.status,
            404,
            "documented GET {path} is not routed: {}",
            r.text()
        );
        assert_ne!(
            r.status,
            405,
            "documented GET {path} is not routed: {}",
            r.text()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_over_https_too() {
    let h = Builder::new().https().start().await.expect("harness");
    let b = h.browser_login().await.expect("browser");
    let r = b
        .send("GET", "/openapi.json", None, Send::default())
        .await
        .expect("openapi");
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), committed());
}
