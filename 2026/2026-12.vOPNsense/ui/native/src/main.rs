//! Requirements: GUI-001, APP-005
//!
//! Entry point of `vopnsense-native`; everything lives in the library.

fn main() {
    std::process::exit(vopnsense_native::run());
}
