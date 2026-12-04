use std::env;
use std::error::Error;
use std::process::Command;

use vergen::{Cargo, Emitter, Rustc};
use vergen_gitcl::Gitcl;

fn main() -> Result<(), Box<dyn Error>> {
    Emitter::default()
        .add_instructions(&Cargo::builder().target_triple(true).build())?
        .add_instructions(&Rustc::builder().semver(true).build())?
        .add_instructions(&Gitcl::builder().sha(true).build())?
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
