//! Requirements: GUI-001, DEV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bcdd1b-746f-43d9-b3a0-01319aeac3b0
//!
//! Tauri build script: validates tauri.conf.json and the capability file,
//! and generates the permission set of the single custom command `api`
//! (`allow-api`), so the webview can invoke nothing else of the app.

fn main() {
    let attrs = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(&["api"]));
    if let Err(e) = tauri_build::try_build(attrs) {
        println!("cargo:warning=tauri-build failed: {e:#}");
        std::process::exit(1);
    }
}
