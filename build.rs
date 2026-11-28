//! Build script: exposes `WORMHOLE_VERSION` to the crate. Releases set it from the git tag
//! (GoReleaser passes `WORMHOLE_VERSION={{ .Version }}`); local builds fall back to the Cargo
//! version, so `cargo build` needs nothing set. A build script is used rather than
//! `option_env!` because `concat!` (for clap's version string) only accepts literals.

fn main() {
    println!("cargo:rerun-if-env-changed=WORMHOLE_VERSION");
    let version = std::env::var("WORMHOLE_VERSION")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_default());
    println!("cargo:rustc-env=WORMHOLE_VERSION={version}");
}
