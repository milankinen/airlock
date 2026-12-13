//! Build script for the shared RPC crate.
//!
//! Generates the Rust code of the RPC protocols from their schemas.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let mut cmd = capnpc::CompilerCommand::new();
    cmd.file("schema/network.capnp")
        .file("schema/supervisor.capnp")
        .file("schema/monitor.capnp")
        .file("schema/cli.capnp");
    // capnp looks for its standard schemas (e.g. `/capnp/stream.capnp`)
    // only in the system include dirs. A capnp that is installed in a
    // prefix (mise conda, Homebrew) keeps them in `<prefix>/include`.
    if let Some(dir) = capnp_include_dir() {
        cmd.import_path(dir);
    }
    cmd.run().expect("capnpc schema compilation failed");
    println!("cargo:rerun-if-env-changed=PATH");
}

/// Find the include dir of the `capnp` that the build uses.
///
/// Returns:
///   `<dir of capnp>/../include`, or `None` if it has no standard schemas.
fn capnp_include_dir() -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    let bin = env::split_paths(&path).find(|dir| dir.join("capnp").is_file())?;
    include_dir_beside(&bin).or_else(|| {
        // IDEs run cargo outside mise and find the mise shim on PATH. The
        // shim dir has no include dir, so ask mise for the real capnp.
        let out = Command::new("mise")
            .args(["which", "capnp"])
            .output()
            .ok()?;
        let real = PathBuf::from(String::from_utf8(out.stdout).ok()?.trim());
        include_dir_beside(real.parent()?)
    })
}

/// Return `<bin>/../include` if it contains the standard schemas.
fn include_dir_beside(bin: &Path) -> Option<PathBuf> {
    let include = bin.parent()?.join("include");
    include.join("capnp/c++.capnp").is_file().then_some(include)
}
