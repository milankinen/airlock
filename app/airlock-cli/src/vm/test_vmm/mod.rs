//! Test VM backend.
//!
//! Runs the sandbox processes as host processes, with no VM. A fake guest
//! supervisor serves the same RPC as the real guest, so the full start,
//! boot, process and network flow of the host runs on any host, fast and
//! without VM assets. It is NOT a sandbox: the processes have no isolation
//! and see the host file system. Only the tests of airlock use it, and a
//! start without the test env var refuses it.
//!
//! The fake guest supports:
//!  * processes with a terminal or with pipes, signals and kill
//!  * daemons with restarts and graceful stop, and their log files
//!  * port forwards, because the guest loopback is the host loopback
//!  * an HTTP proxy for plain HTTP, that the process env points to. The
//!    host network rules apply to the requests through it. HTTPS and
//!    programs that do not use the proxy go out with no rules.
//!
//! It ignores mounts, image layers, caches, the disk, the CA cert and the
//! host bridges (clipboard, browser, MCP).

mod backend;
mod daemons;
mod guest;
pub(crate) mod loopback;
mod proxy;
mod spawn;
#[cfg(test)]
mod tests;

use super::backend::VmmBackend;
use crate::messages;

/// Env var that allows the test backend. Any value that is not empty
/// allows it.
const TESTING_ENV: &str = "AIRLOCK_INTERNAL_TESTING";

/// Load the test backend.
/// Returns:
///   The backend, or error if the test env var is not set.
pub fn load() -> anyhow::Result<&'static dyn VmmBackend> {
    // Tests must not change the process env, so they skip the check.
    if !cfg!(test) && std::env::var_os(TESTING_ENV).is_none_or(|v| v.is_empty()) {
        anyhow::bail!(messages::vm::TEST_VMM_REFUSED);
    }
    Ok(&backend::TestVmm)
}
