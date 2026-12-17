//! Requirements: GUI-001, GUI-002, APP-003, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428ca661-2eb8-4dc4-969c-90e7d1f2f92c
//!
//! Tauri runtime glue of the native shell (design 21.4). Excluded from unit
//! coverage because it needs a display; every decision it executes is made
//! in the tested modules ([`crate::request`], [`crate::uds_bridge`],
//! [`crate::relay`], [`crate::shell`], [`crate::tray`], [`crate::notify`]).
//!
//! * The only custom command is `api` (capabilities/default.json allows it,
//!   `core:event`, `core:window` and `notification`; nothing else).
//! * The relay runs for the lifetime of the process, independent of the
//!   window, so the tray and notifications stay live while the window is
//!   hidden.
//! * Closing the window hides it to the tray; "Quit" ends only this GUI
//!   process. Neither touches the controller (APP-005).
//! * A second launch shows the running instance's window and exits
//!   ([`crate::instance`]), so there is one tray icon, relay and notifier.
//! * No network listener or network client exists in this process: the
//!   controller is reached only over its Unix socket.

use crate::instance::{Claim, claim, instance_name, serve};
use crate::relay::{RelayConfig, RelayPayload, RelaySink, StreamStatus, run_relay};
use crate::request::ApiRequest;
use crate::shell::{Effects, ShellState, fetch_seed};
use crate::tray::{FLASH_INTERVAL_MS, Flasher, ICON_SIZE, TrayColour, icon_rgba};
use crate::uds_bridge::{BridgeError, BridgeFailure, BridgeReply, UdsBridge, own_uid};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::image::Image;
use tauri::ipc::Response;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Listener, Manager, RunEvent, WindowEvent};
use tauri_plugin_notification::NotificationExt;
use tokio::net::UnixListener;
use tokio::sync::watch;

/// Tauri event carrying [`RelayPayload`]s to the webview.
pub const EVENT_CHANNEL: &str = "vop-event";
/// Tauri event from the webview asking for the current stream status.
pub const SUBSCRIBE_EVENT: &str = "vop-subscribe";
const TRAY_ID: &str = "vop-tray";
const MAIN_WINDOW: &str = "main";
const MENU_OPEN: &str = "open";
const MENU_QUIT: &str = "quit";

/// State shared by the command, the relay sink and the tray timer.
struct Shared {
    bridge: Arc<UdsBridge>,
    shell: Mutex<ShellState>,
    flasher: Mutex<Flasher>,
    tooltip: Mutex<String>,
}

/// Keeps the relay running; dropping the sender stops it.
struct RelayStop(#[allow(dead_code)] watch::Sender<bool>);

/// Forwards one webview request to the controller (design 21.1).
#[tauri::command]
async fn api(
    state: tauri::State<'_, Arc<Shared>>,
    request: ApiRequest,
) -> Result<Response, BridgeFailure> {
    match state.bridge.call(&request).await {
        Ok(BridgeReply::Json(reply)) => serde_json::to_string(&reply)
            .map(Response::new)
            .map_err(|e| BridgeError::Protocol(e.to_string()).to_failure()),
        Ok(BridgeReply::Bytes(bytes)) => Ok(Response::new(bytes)),
        Err(e) => Err(e.to_failure()),
    }
}

fn icon(colour: TrayColour, highlight: bool) -> Image<'static> {
    Image::new_owned(
        icon_rgba(colour, highlight, ICON_SIZE),
        ICON_SIZE,
        ICON_SIZE,
    )
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(MAIN_WINDOW) {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Redraws the tray when its view or flash frame changed.
fn refresh_tray(app: &AppHandle, shared: &Shared) {
    let Ok(view) = shared.shell.lock().map(|s| s.view()) else {
        return;
    };
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    if let Ok(mut last) = shared.tooltip.lock()
        && *last != view.tooltip
    {
        let _ = tray.set_tooltip(Some(&view.tooltip));
        last.clone_from(&view.tooltip);
    }
    let frame = shared.flasher.lock().ok().and_then(|mut f| f.tick(&view));
    if let Some((colour, highlight)) = frame {
        let _ = tray.set_icon(Some(icon(colour, highlight)));
    }
}

fn apply_effects(app: &AppHandle, shared: &Arc<Shared>, effects: Effects) {
    for n in effects.notifications {
        let _ = app
            .notification()
            .builder()
            .title(n.title)
            .body(n.body)
            .show();
    }
    if effects.tray_changed {
        refresh_tray(app, shared);
    }
    if let Some(version) = effects.seed {
        let app = app.clone();
        let shared = shared.clone();
        tauri::async_runtime::spawn(async move {
            let seed = fetch_seed(&shared.bridge).await;
            let effects = shared
                .shell
                .lock()
                .map(|mut s| s.on_seed(version, &seed))
                .unwrap_or_default();
            apply_effects(&app, &shared, effects);
        });
    }
}

/// Relay output: to the webview, then to the tray and notifier.
struct AppSink {
    app: AppHandle,
    shared: Arc<Shared>,
}

impl RelaySink for AppSink {
    fn deliver(&self, payload: RelayPayload) {
        let _ = self.app.emit(EVENT_CHANNEL, &payload);
        let effects = self
            .shared
            .shell
            .lock()
            .map(|mut s| s.on_payload(&payload))
            .unwrap_or_default();
        apply_effects(&self.app, &self.shared, effects);
    }
}

fn setup(
    app: &mut tauri::App,
    shared: Arc<Shared>,
    instance: Option<(u32, UnixListener)>,
) -> tauri::Result<()> {
    let handle = app.handle().clone();

    if let Some((uid, listener)) = instance {
        let h = handle.clone();
        tauri::async_runtime::spawn(serve(listener, uid, move || show_main(&h)));
    }

    let open = MenuItem::with_id(app, MENU_OPEN, "Open vOPNsense", true, None::<&str>)?;
    let quit = MenuItem::with_id(
        app,
        MENU_QUIT,
        "Quit GUI (the appliance keeps running)",
        true,
        None::<&str>,
    )?;
    let menu = Menu::with_items(app, &[&open, &quit])?;
    let view = shared
        .shell
        .lock()
        .map(|s| s.view())
        .unwrap_or_else(|_| ShellState::new().view());
    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon(view.colour, false))
        .tooltip(&view.tooltip)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            MENU_OPEN => show_main(app),
            MENU_QUIT => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;

    // A webview that (re)subscribes gets the current stream status.
    let (h, s) = (handle.clone(), shared.clone());
    handle.listen(SUBSCRIBE_EVENT, move |_| {
        let status = s
            .shell
            .lock()
            .map(|x| x.connection())
            .unwrap_or(StreamStatus::Connecting);
        let _ = h.emit(EVENT_CHANNEL, RelayPayload::status(status));
    });

    let (stop_tx, stop_rx) = watch::channel(false);
    app.manage(RelayStop(stop_tx));
    let sink: Arc<dyn RelaySink> = Arc::new(AppSink {
        app: handle.clone(),
        shared: shared.clone(),
    });
    tauri::async_runtime::spawn(run_relay(
        shared.bridge.clone(),
        sink,
        RelayConfig::default(),
        stop_rx,
    ));

    let (h, s) = (handle, shared);
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(FLASH_INTERVAL_MS));
        loop {
            tick.tick().await;
            refresh_tray(&h, &s);
        }
    });
    Ok(())
}

/// Claims the per-user instance socket. `Err(())` means another instance
/// was shown and this process must exit.
fn single_instance() -> Result<Option<(u32, UnixListener)>, ()> {
    let Some(uid) = own_uid() else {
        return Ok(None);
    };
    match tauri::async_runtime::block_on(claim(&instance_name(uid), uid)) {
        Ok(Claim::Primary(listener)) => Ok(Some((uid, listener))),
        Ok(Claim::Forwarded) => Err(()),
        Err(e) => {
            eprintln!("vopnsense-native: single-instance guard unavailable: {e}");
            Ok(None)
        }
    }
}

/// Runs the native GUI; returns the process exit code.
pub fn run() -> i32 {
    let Ok(instance) = single_instance() else {
        // The running instance shows its window instead.
        return 0;
    };
    let shared = Arc::new(Shared {
        bridge: Arc::new(UdsBridge::from_env()),
        shell: Mutex::new(ShellState::new()),
        flasher: Mutex::new(Flasher::new()),
        tooltip: Mutex::new(String::new()),
    });
    let for_setup = shared.clone();
    let built = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(shared)
        .invoke_handler(tauri::generate_handler![api])
        .setup(move |app| Ok(setup(app, for_setup, instance)?))
        .on_window_event(|window, event| {
            // Close to the tray; the controller is not affected (APP-005).
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!());
    match built {
        Ok(app) => {
            app.run(|_, event| {
                // Only the tray's Quit (explicit exit code) ends the process.
                if let RunEvent::ExitRequested {
                    api, code: None, ..
                } = event
                {
                    api.prevent_exit();
                }
            });
            0
        }
        Err(e) => {
            eprintln!("vopnsense-native: cannot start the GUI: {e}");
            1
        }
    }
}
