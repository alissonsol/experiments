//! Requirements: GUI-001, DEV-005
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
