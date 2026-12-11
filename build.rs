use std::env;
use std::error::Error;
use std::process::Command;

use vergen::{CargoBuilder, Emitter, RustcBuilder};
use vergen_gitcl::GitclBuilder;

fn main() -> Result<(), Box<dyn Error>> {
    Emitter::default()
        .add_instructions(&CargoBuilder::default().target_triple(true).build()?)?
        .add_instructions(&RustcBuilder::default().semver(true).build()?)?
        .add_instructions(&GitclBuilder::default().sha(true).build()?)?
        .emit()?;

    // Same as vergen 7's VERGEN_GIT_SEMVER: `git describe`, or the crate
    // version if there are no tags
    let semver = Command::new("git")
        .arg("describe")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_owned())
        .map_or_else(|| env::var("CARGO_PKG_VERSION"), Ok)?;
    println!("cargo:rustc-env=RAC_GIT_SEMVER={semver}");

    // vergen >= 8 no longer emits the cargo profile
    println!("cargo:rustc-env=RAC_CARGO_PROFILE={}", env::var("PROFILE")?);

    Ok(())
}
