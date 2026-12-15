//! Requirements: GUI-001, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4244b088-51fc-412b-8df3-7b8b1dfb0748
//!
//! Entry point of `vopnsense-native`; everything lives in the library.

fn main() {
    std::process::exit(vopnsense_native::run());
}
