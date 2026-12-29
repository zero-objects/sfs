//! What the files beside the crates name has to fit the release.

use std::path::Path;

/// DKMS does not build a version again that it has built: with the version of the
/// release before, an update keeps its module, which reads another format.
#[test]
fn dkms_has_the_version_of_the_release() {
    let kernel = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kernel");
    if !kernel.exists() {
        return; // the published crate has no driver beside it
    }
    let conf = std::fs::read_to_string(kernel.join("dkms.conf")).expect("kernel/dkms.conf");
    let wanted = format!("PACKAGE_VERSION=\"{}\"", env!("CARGO_PKG_VERSION"));
    assert!(conf.lines().any(|l| l == wanted), "{wanted} in kernel/dkms.conf");
}
