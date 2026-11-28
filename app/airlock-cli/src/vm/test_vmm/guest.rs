//! Fake guest supervisor of the test backend.
//!
//! Serves the supervisor RPC on the host. Processes run as host processes,
//! with a host env that is changed for the host: a private home dir and the
//! host programs on the path. The guest loopback is the host loopback.
//! Calls for features that need a VM do nothing or fail.

use std::cell::{Cell, OnceCell, RefCell};
use std::os::unix::io::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::rc::Rc;

use airlock_common::BROWSER_SHIM;
use airlock_common::network_capnp::network_proxy;
use airlock_common::supervisor_capnp::{pty_config, supervisor};
use capnp_rpc::{RpcSystem, rpc_twoparty_capnp, twoparty};
use futures::AsyncReadExt;
use tokio::task::AbortHandle;

use super::daemons::{self, DaemonSet};
use super::loopback;
use super::proxy::Proxy;
use super::spawn::{self, Command, Groups};
use crate::messages;
use crate::util::VerifiedPath;

/// Start the fake guest on the guest ends of the two channels.
/// Args:
///  - `supervisor_end`: Guest end of the supervisor channel
///  - `network_end`: Guest end of the network channel
///  - `sandbox_dir`: Sandbox dir for the home dir and the logs
///  - `groups`: Record of the process groups that the guest starts
///
/// Returns:
///   The tasks of the guest, or error if the setup fails.
pub(super) fn start(
    supervisor_end: UnixStream,
    network_end: UnixStream,
    sandbox_dir: &VerifiedPath,
    groups: Rc<Groups>,
) -> anyhow::Result<Vec<AbortHandle>> {
    let home = sandbox_dir.join("process/home")?;
    home.mkdirs()?;

    // The host serves the network as the bootstrap capability, so the
    // guest is the client on this channel.
    let mut network_rpc = RpcSystem::new(
        transport(network_end, rpc_twoparty_capnp::Side::Client)?,
        None,
    );
    let network: network_proxy::Client = network_rpc.bootstrap(rpc_twoparty_capnp::Side::Server);

    let guest = Guest {
        network,
        proxy: OnceCell::new(),
        home: home.to_string(),
        daemon_logs: sandbox_dir.join("process/daemons")?,
        groups,
        booted: Cell::new(false),
        daemons: RefCell::default(),
    };
    let client: supervisor::Client = capnp_rpc::new_client(guest);
    let supervisor_rpc = RpcSystem::new(
        transport(supervisor_end, rpc_twoparty_capnp::Side::Server)?,
        Some(client.client),
    );
    Ok(vec![
        tokio::task::spawn_local(network_rpc).abort_handle(),
        tokio::task::spawn_local(supervisor_rpc).abort_handle(),
    ])
}

/// Make the RPC transport of `side` on one channel end.
fn transport(
    end: UnixStream,
    side: rpc_twoparty_capnp::Side,
) -> anyhow::Result<Box<twoparty::VatNetwork<impl futures::AsyncRead + Unpin + use<>>>> {
    // The host end works as a TCP stream on macOS, see `rpc::vsock_transport`.
    let fd: OwnedFd = end.into();
    // SAFETY: `fd` is an open socket that this function owns.
    let std_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd.into_raw_fd()) };
    std_stream.set_nonblocking(true)?;
    let stream = tokio::net::UnixStream::from_std(std_stream)?;
    let (reader, writer) = tokio_util::compat::TokioAsyncReadCompatExt::compat(stream).split();
    Ok(Box::new(twoparty::VatNetwork::new(
        reader,
        writer,
        side,
        capnp::message::ReaderOptions::default(),
    )))
}

/// The fake guest supervisor.
struct Guest {
    /// Network of the host. The HTTP proxy uses it.
    network: network_proxy::Client,
    /// HTTP proxy of the processes. Set on the boot.
    proxy: OnceCell<Proxy>,
    /// Home dir of the processes.
    home: String,
    /// Record of the process groups.
    groups: Rc<Groups>,
    /// Dir of the daemon log dirs.
    daemon_logs: VerifiedPath,
    /// `true` after the boot.
    booted: Cell<bool>,
    /// Daemons from the boot.
    daemons: RefCell<DaemonSet>,
}

impl Guest {
    /// Make the host env of a process from its guest env `env`.
    fn host_env(&self, env: &[String]) -> Vec<(String, String)> {
        let proxy_port = self.proxy.get().map_or(0, Proxy::port);
        host_env(
            env,
            &self.home,
            &std::env::var("PATH").unwrap_or_default(),
            proxy_port,
        )
    }
}

/// Make the host env of a process from its guest env.
/// Args:
///  - `env`: Guest env as `KEY=VALUE`
///  - `home`: Home dir of the processes
///  - `host_path`: `PATH` of the host
///  - `proxy_port`: Port of the HTTP proxy on `127.0.0.1`
///
/// Returns:
///   The env with `HOME` set to `home`, the host path after the guest path,
///   no browser shim, and the HTTP proxy env.
fn host_env(env: &[String], home: &str, host_path: &str, proxy_port: u16) -> Vec<(String, String)> {
    let shim_dir = BROWSER_SHIM.rsplit_once('/').map_or("/", |(dir, _)| dir);
    let mut out: Vec<(String, String)> = env
        .iter()
        .map(|e| e.split_once('=').unwrap_or((e, "")))
        .filter(|(k, _)| !matches!(*k, "HOME" | "PATH" | "BROWSER") && !PROXY_ENV.contains(k))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let guest_path = env
        .iter()
        .rev()
        .find_map(|e| e.strip_prefix("PATH="))
        .unwrap_or_default()
        .split(':')
        .filter(|p| !p.is_empty() && *p != shim_dir)
        .collect::<Vec<_>>()
        .join(":");
    let path = match (guest_path.is_empty(), host_path.is_empty()) {
        (true, _) => host_path.to_string(),
        (false, true) => guest_path,
        (false, false) => format!("{guest_path}:{host_path}"),
    };
    out.push(("HOME".into(), home.into()));
    out.push(("PATH".into(), path));
    // Only plain HTTP goes through the proxy. Thus no `HTTPS_PROXY`.
    let proxy = format!("http://127.0.0.1:{proxy_port}");
    let no_proxy = "localhost,127.0.0.1";
    for (key, value) in PROXY_ENV.iter().zip([&*proxy, &*proxy, no_proxy, no_proxy]) {
        out.push((key.to_string(), value.to_string()));
    }
    out
}

/// Proxy env vars that the fake guest sets.
const PROXY_ENV: [&str; 4] = ["HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"];

/// Read a text list of a request.
fn texts(list: capnp::text_list::Reader<'_>) -> Result<Vec<String>, capnp::Error> {
    list.iter().map(|t| Ok(t?.to_str()?.to_string())).collect()
}

impl supervisor::Server for Guest {
    async fn boot(
        self: Rc<Self>,
        params: supervisor::BootParams,
        _results: supervisor::BootResults,
    ) -> Result<(), capnp::Error> {
        if self.booted.replace(true) {
            return Err(capnp::Error::failed("boot was already called".into()));
        }
        // Start the proxy first: the daemons get its port in their env.
        let proxy = Proxy::start(self.network.clone())
            .await
            .map_err(|e| capnp::Error::failed(format!("start the HTTP proxy: {e}")))?;
        let _ = self.proxy.set(proxy);
        let daemons = params
            .get()?
            .get_daemons()?
            .iter()
            .map(|d| daemons::parse(d, |env| self.host_env(env)))
            .collect::<Result<Vec<_>, _>>()?;
        let set = DaemonSet::start(daemons, &self.daemon_logs, &self.groups)
            .map_err(|e| capnp::Error::failed(format!("{e:#}")))?;
        *self.daemons.borrow_mut() = set;
        Ok(())
    }

    async fn shutdown(
        self: Rc<Self>,
        _params: supervisor::ShutdownParams,
        _results: supervisor::ShutdownResults,
    ) -> Result<(), capnp::Error> {
        Ok(())
    }

    async fn spawn(
        self: Rc<Self>,
        params: supervisor::SpawnParams,
        mut results: supervisor::SpawnResults,
    ) -> Result<(), capnp::Error> {
        if !self.booted.get() {
            return Err(capnp::Error::failed("spawn called before boot".into()));
        }
        let params = params.get()?;
        let command = Command {
            cmd: params.get_cmd()?.to_str()?.to_string(),
            args: texts(params.get_args()?)?,
            env: self.host_env(&texts(params.get_env()?)?),
            cwd: params.get_cwd()?.to_str()?.to_string(),
        };
        let pty = match params.get_pty()?.which()? {
            pty_config::Size(size) => {
                let size = size?;
                Some((size.get_rows(), size.get_cols()))
            }
            pty_config::None(()) => None,
        };
        let process = spawn::spawn(&command, pty, params.get_stdin()?, &self.groups)
            .map_err(|e| capnp::Error::failed(format!("spawn {}: {e}", command.cmd)))?;
        results.get().set_proc(process);
        Ok(())
    }

    async fn poll_stats(
        self: Rc<Self>,
        _params: supervisor::PollStatsParams,
        mut results: supervisor::PollStatsResults,
    ) -> Result<(), capnp::Error> {
        results.get().init_snapshot();
        Ok(())
    }

    async fn report_deny(
        self: Rc<Self>,
        params: supervisor::ReportDenyParams,
        _results: supervisor::ReportDenyResults,
    ) -> Result<(), capnp::Error> {
        tracing::trace!("test vm: {} denies", params.get()?.get_denies()?.len());
        Ok(())
    }

    async fn connect_to_guest_port(
        self: Rc<Self>,
        params: supervisor::ConnectToGuestPortParams,
        results: supervisor::ConnectToGuestPortResults,
    ) -> Result<(), capnp::Error> {
        loopback::connect_to_guest_port(params, results).await
    }

    async fn poll_daemons(
        self: Rc<Self>,
        _params: supervisor::PollDaemonsParams,
        mut results: supervisor::PollDaemonsResults,
    ) -> Result<(), capnp::Error> {
        let daemons = self.daemons.borrow();
        daemons.write_states(results.get().init_states(daemons.len()));
        Ok(())
    }

    async fn shutdown_daemons(
        self: Rc<Self>,
        _params: supervisor::ShutdownDaemonsParams,
        _results: supervisor::ShutdownDaemonsResults,
    ) -> Result<(), capnp::Error> {
        self.daemons.borrow().shutdown();
        Ok(())
    }

    async fn sync_clock(
        self: Rc<Self>,
        _params: supervisor::SyncClockParams,
        _results: supervisor::SyncClockResults,
    ) -> Result<(), capnp::Error> {
        Ok(())
    }

    async fn bind_host_port(
        self: Rc<Self>,
        params: supervisor::BindHostPortParams,
        results: supervisor::BindHostPortResults,
    ) -> Result<(), capnp::Error> {
        loopback::bind_host_port(params, results).await
    }

    async fn add_mcp_server(
        self: Rc<Self>,
        _params: supervisor::AddMcpServerParams,
        _results: supervisor::AddMcpServerResults,
    ) -> Result<(), capnp::Error> {
        Err(capnp::Error::failed(messages::vm::TEST_VMM_NO_MCP.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::host_env;

    /// The `entries` as owned strings.
    fn env(entries: &[&str]) -> Vec<String> {
        entries.iter().map(ToString::to_string).collect()
    }

    /// Test that the host env replaces `HOME`, puts the host path after the
    /// guest path, drops the browser shim and sets the proxy env, so host
    /// programs run with a private home dir and use the HTTP proxy.
    ///   1. Make the host env of a guest env with the browser shim and a
    ///      proxy var
    ///   2. Check `HOME`, `PATH`, the proxy vars and that `BROWSER` is gone
    ///   3. Check that an empty guest path gives only the host path
    #[test]
    fn host_env_replaces_home_appends_host_path_and_sets_proxy_without_browser_shim() {
        let guest = env(&[
            "HOME=/root",
            "PATH=/run/airlock/bin:/usr/local/bin",
            "BROWSER=/run/airlock/bin/xdg-open",
            "http_proxy=http://guest:1",
            "LANG=C.UTF-8",
        ]);
        let proxy = "http://127.0.0.1:3128";
        let no_proxy = "localhost,127.0.0.1";
        assert_eq!(
            host_env(&guest, "/sandbox/home", "/usr/bin:/bin", 3128),
            [
                ("LANG".into(), "C.UTF-8".into()),
                ("HOME".into(), "/sandbox/home".into()),
                ("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()),
                ("HTTP_PROXY".into(), proxy.into()),
                ("http_proxy".into(), proxy.into()),
                ("NO_PROXY".into(), no_proxy.into()),
                ("no_proxy".into(), no_proxy.into()),
            ]
        );
        assert_eq!(
            host_env(&env(&["PATH="]), "/h", "/bin", 1)[1],
            ("PATH".into(), "/bin".into())
        );
    }
}
