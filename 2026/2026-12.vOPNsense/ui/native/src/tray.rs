//! Requirements: GUI-001, GUI-002, MON-001, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fc78da-15b6-4562-baff-99a9e6fefb4e
//!
//! Tray model of the native shell (design 21.4): the icon colour follows the
//! appliance state (green operational; amber degraded, fail-open,
//! recovering, maintenance; red fail-closed and error; blue while setting
//! up, installing, updating or provisioning; grey when stopped, unknown or
//! when the controller is unreachable), the tooltip names the state and the
//! number of unacknowledged attention items, and the icon flashes while any
//! attention item is unacknowledged (design 21.3). Icons are drawn here as
//! RGBA pixels, so no image files or decoders are needed at runtime.

use crate::relay::StreamStatus;

/// Tray icon edge length (pixels).
pub const ICON_SIZE: u32 = 32;
/// Flash half-period (ms).
pub const FLASH_INTERVAL_MS: u64 = 600;

/// Icon colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayColour {
    /// Operational.
    Green,
    /// Degraded or a failure policy that keeps forwarding.
    Amber,
    /// Fail-closed or error.
    Red,
    /// Setting up or changing.
    Blue,
    /// Stopped, unknown or unreachable.
    Grey,
}

impl TrayColour {
    /// RGB value.
    pub fn rgb(self) -> [u8; 3] {
        match self {
            TrayColour::Green => [0x2e, 0xa0, 0x43],
            TrayColour::Amber => [0xe3, 0x9b, 0x0b],
            TrayColour::Red => [0xd1, 0x24, 0x2f],
            TrayColour::Blue => [0x21, 0x6e, 0xd8],
            TrayColour::Grey => [0x8a, 0x8f, 0x98],
        }
    }
}

/// Colour of an `AppState` (snake_case wire name).
pub fn colour_for_state(state: &str) -> TrayColour {
    match state {
        "operational" => TrayColour::Green,
        "degraded" | "fail_open" | "recovering" | "maintenance" => TrayColour::Amber,
        "fail_closed" | "error" => TrayColour::Red,
        "starting"
        | "checking_prerequisites"
        | "awaiting_authorization"
        | "installing"
        | "updating"
        | "configuration_required"
        | "provisioning" => TrayColour::Blue,
        _ => TrayColour::Grey,
    }
}

/// Human label of an `AppState`.
pub fn state_label(state: &str) -> String {
    let mut out = String::with_capacity(state.len());
    for (i, word) in state.split('_').filter(|w| !w.is_empty()).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            if i == 0 {
                out.extend(first.to_uppercase());
            } else {
                out.push(first);
            }
            out.push_str(chars.as_str());
        }
    }
    if out.is_empty() {
        "Unknown".to_owned()
    } else {
        out
    }
}

/// What the tray shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayView {
    /// Colour.
    pub colour: TrayColour,
    /// Tooltip.
    pub tooltip: String,
    /// Flash until acknowledged.
    pub flashing: bool,
}

/// Inputs of the tray view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayModel {
    /// Last known `AppState` wire name.
    pub state: Option<String>,
    /// Event stream status.
    pub connection: StreamStatus,
    /// Unacknowledged attention items.
    pub pending_attention: usize,
}

impl Default for TrayModel {
    fn default() -> Self {
        TrayModel {
            state: None,
            connection: StreamStatus::Connecting,
            pending_attention: 0,
        }
    }
}

impl TrayModel {
    /// The view for the current inputs.
    pub fn view(&self) -> TrayView {
        let connected = self.connection == StreamStatus::Open;
        let (colour, mut tooltip) = match (&self.state, connected) {
            (Some(s), true) => (
                colour_for_state(s),
                format!("vOPNsense: {}", state_label(s)),
            ),
            (_, false) => (
                TrayColour::Grey,
                "vOPNsense: controller not connected".to_owned(),
            ),
            (None, true) => (TrayColour::Grey, "vOPNsense: state unknown".to_owned()),
        };
        match self.pending_attention {
            0 => {}
            1 => tooltip.push_str(" — 1 item needs attention"),
            n => tooltip.push_str(&format!(" — {n} items need attention")),
        }
        TrayView {
            colour,
            tooltip,
            flashing: self.pending_attention > 0,
        }
    }
}

/// Draws the tray icon: a filled disc in the state colour with a dark rim;
/// the flash frame (`highlight`) adds a bright outer ring and a white centre.
pub fn icon_rgba(colour: TrayColour, highlight: bool, size: u32) -> Vec<u8> {
    let [r, g, b] = colour.rgb();
    let n = size as usize;
    let mut px = vec![0u8; n * n * 4];
    let c = (size as f32 - 1.0) / 2.0;
    let outer = size as f32 / 2.0;
    let disc = outer * 0.78;
    let rim = disc - (size as f32 / 16.0).max(1.0);
    let centre = disc * 0.35;
    for y in 0..n {
        for x in 0..n {
            let dx = x as f32 - c;
            let dy = y as f32 - c;
            let d = (dx * dx + dy * dy).sqrt();
            let rgba: Option<[u8; 4]> = if d <= centre && highlight {
                Some([0xff, 0xff, 0xff, 0xff])
            } else if d <= rim {
                Some([r, g, b, 0xff])
            } else if d <= disc {
                Some([r / 2, g / 2, b / 2, 0xff])
            } else if highlight && d <= outer {
                Some([0xff, 0xd7, 0x00, 0xff])
            } else {
                None
            };
            if let Some(v) = rgba {
                let i = (y * n + x) * 4;
                px[i..i + 4].copy_from_slice(&v);
            }
        }
    }
    px
}

/// Flash sequencer: decides which frame to show at each tick.
#[derive(Debug, Default, Clone)]
pub struct Flasher {
    shown: Option<(TrayColour, bool)>,
    phase: bool,
}

impl Flasher {
    /// A sequencer with nothing shown yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Called every [`FLASH_INTERVAL_MS`] (and after a view change); returns
    /// the frame `(colour, highlight)` to draw when it differs from the one
    /// shown.
    pub fn tick(&mut self, view: &TrayView) -> Option<(TrayColour, bool)> {
        self.phase = view.flashing && !self.phase;
        let frame = (view.colour, self.phase);
        if self.shown == Some(frame) {
            return None;
        }
        self.shown = Some(frame);
        Some(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_colours() {
        assert_eq!(colour_for_state("operational"), TrayColour::Green);
        for s in ["degraded", "fail_open", "recovering", "maintenance"] {
            assert_eq!(colour_for_state(s), TrayColour::Amber, "{s}");
        }
        for s in ["fail_closed", "error"] {
            assert_eq!(colour_for_state(s), TrayColour::Red, "{s}");
        }
        for s in [
            "starting",
            "checking_prerequisites",
            "awaiting_authorization",
            "installing",
            "updating",
            "configuration_required",
            "provisioning",
        ] {
            assert_eq!(colour_for_state(s), TrayColour::Blue, "{s}");
        }
        for s in ["stopped", "", "new_state"] {
            assert_eq!(colour_for_state(s), TrayColour::Grey, "{s}");
        }
        let all = [
            TrayColour::Green,
            TrayColour::Amber,
            TrayColour::Red,
            TrayColour::Blue,
            TrayColour::Grey,
        ];
        let rgbs: std::collections::HashSet<[u8; 3]> = all.iter().map(|c| c.rgb()).collect();
        assert_eq!(rgbs.len(), all.len(), "distinct colours");
    }

    #[test]
    fn labels() {
        assert_eq!(state_label("fail_closed"), "Fail closed");
        assert_eq!(state_label("operational"), "Operational");
        assert_eq!(
            state_label("checking_prerequisites"),
            "Checking prerequisites"
        );
        assert_eq!(state_label("__"), "Unknown");
    }

    #[test]
    fn views() {
        let mut m = TrayModel::default();
        assert_eq!(
            m.view(),
            TrayView {
                colour: TrayColour::Grey,
                tooltip: "vOPNsense: controller not connected".into(),
                flashing: false
            }
        );
        m.connection = StreamStatus::Open;
        assert_eq!(m.view().tooltip, "vOPNsense: state unknown");
        m.state = Some("fail_closed".into());
        assert_eq!(m.view().colour, TrayColour::Red);
        assert_eq!(m.view().tooltip, "vOPNsense: Fail closed");
        m.pending_attention = 1;
        assert!(m.view().flashing);
        assert_eq!(
            m.view().tooltip,
            "vOPNsense: Fail closed — 1 item needs attention"
        );
        m.pending_attention = 3;
        assert!(m.view().tooltip.ends_with("3 items need attention"));
        m.connection = StreamStatus::Reconnecting;
        let v = m.view();
        assert_eq!(v.colour, TrayColour::Grey, "unreachable controller is grey");
        assert!(v.flashing, "pending items keep flashing while reconnecting");
    }

    #[test]
    fn icons_are_drawn_in_the_state_colour() {
        let px = icon_rgba(TrayColour::Green, false, ICON_SIZE);
        assert_eq!(px.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
        let at = |px: &[u8], x: u32, y: u32| {
            let i = ((y * ICON_SIZE + x) * 4) as usize;
            [px[i], px[i + 1], px[i + 2], px[i + 3]]
        };
        assert_eq!(at(&px, 16, 16), [0x2e, 0xa0, 0x43, 0xff]);
        assert_eq!(at(&px, 0, 0)[3], 0, "corners are transparent");
        let hi = icon_rgba(TrayColour::Green, true, ICON_SIZE);
        assert_eq!(at(&hi, 16, 16), [0xff, 0xff, 0xff, 0xff]);
        assert_eq!(at(&hi, 16, 0), [0xff, 0xd7, 0x00, 0xff], "flash ring");
        assert_ne!(px, hi);
        assert_eq!(icon_rgba(TrayColour::Red, false, 4).len(), 64);
    }

    #[test]
    fn flasher_alternates_only_while_flashing() {
        let mut f = Flasher::new();
        let steady = TrayView {
            colour: TrayColour::Green,
            tooltip: String::new(),
            flashing: false,
        };
        assert_eq!(f.tick(&steady), Some((TrayColour::Green, false)));
        assert_eq!(f.tick(&steady), None, "nothing to redraw");
        let flashing = TrayView {
            flashing: true,
            ..steady.clone()
        };
        assert_eq!(f.tick(&flashing), Some((TrayColour::Green, true)));
        assert_eq!(f.tick(&flashing), Some((TrayColour::Green, false)));
        assert_eq!(f.tick(&flashing), Some((TrayColour::Green, true)));
        // Acknowledged: back to the steady frame at once.
        assert_eq!(f.tick(&steady), Some((TrayColour::Green, false)));
        let red = TrayView {
            colour: TrayColour::Red,
            ..steady
        };
        assert_eq!(f.tick(&red), Some((TrayColour::Red, false)));
    }
}
