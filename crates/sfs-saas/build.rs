//! Build script of `zero-sfs-saas`: on Windows it asks for a decision on
//! AWS-LC's CPU jitter source.
//!
//! AWS-LC draws its first random numbers from the jitter of the CPU, checks the
//! source at the start of a process and calls `abort()` when the check fails:
//! the program ends without a word. In a Windows VM that failed 27 of 30 runs of
//! the tests in `sync_cli.rs`. Only an environment variable at build time leaves
//! the source out; `.cargo/config.toml` sets it for this workspace, but not for a
//! build that takes this crate as a dependency.

const SWITCH: &str = "AWS_LC_SYS_NO_JITTER_ENTROPY";

fn main() {
    let target = std::env::var("TARGET").unwrap_or_default().replace('-', "_");
    // The two names under which aws-lc-sys looks for the variable.
    let names = [SWITCH.to_owned(), format!("{SWITCH}_{target}")];
    println!("cargo:rerun-if-changed=build.rs");
    for name in &names {
        println!("cargo:rerun-if-env-changed={name}");
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if names.iter().all(|name| std::env::var_os(name).is_none()) {
        eprintln!(
            "zero-sfs-saas: set {SWITCH}=1 for this build (in the environment, or under [env] in .cargo/config.toml).\n\
             AWS-LC then takes its random numbers from Windows and the CPU. Without it a program can end at its start\n\
             without a word, when AWS-LC's CPU jitter source does not pass its own check. {SWITCH}=0 keeps that source."
        );
        std::process::exit(1);
    }
}
