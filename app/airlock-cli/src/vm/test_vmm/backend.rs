//! Test VM backend and handle.
//!
//! The boot starts the fake guest on one end of a socket pair for each
//! guest port, and gives the other end to the host. The stop kills all
//! processes that the fake guest started.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::os::unix::io::OwnedFd;
use std::rc::Rc;
use std::time::Duration;

use tokio::task::AbortHandle;

use super::guest;
use super::spawn::Groups;
use crate::messages;
use crate::settings::Vmm;
use crate::vm::backend::{HandleFuture, IdMap, VmHandle, VmStopped, VmmBackend};
use crate::vm::config::VmConfig;

/// Time limit for the stop to wait until the killed processes are gone.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// VM backend that runs the sandbox processes on the host.
pub struct TestVmm;

impl VmmBackend for TestVmm {
    fn kind(&self) -> Vmm {
        Vmm::Test
    }

    fn kernel_console(&self) -> &'static str {
        ""
    }

    // No shares: the processes see the host files with their real owners.
    fn id_map(&self, _container_uid: u32, _container_gid: u32) -> Option<(IdMap, IdMap)> {
        None
    }

    fn needs_boot_files(&self) -> bool {
        false
    }

    // The boot runs in a `LocalSet`, so the fake guest can use local tasks.
    fn boot_vm<'a>(
        &'a self,
        config: &'a VmConfig,
    ) -> HandleFuture<'a, anyhow::Result<Box<dyn VmHandle>>> {
        Box::pin(async move {
            let groups = Rc::new(Groups::default());
            let (supervisor_host, supervisor_guest) = crate::util::fd::socket_pair()?;
            let (network_host, network_guest) = crate::util::fd::socket_pair()?;
            let tasks = guest::start(
                supervisor_guest,
                network_guest,
                &config.runtime_dir,
                Rc::clone(&groups),
            )?;
            let ports = HashMap::from([
                (airlock_common::SUPERVISOR_PORT, supervisor_host.into()),
                (airlock_common::NETWORK_PORT, network_host.into()),
            ]);
            Ok(Box::new(TestVm {
                ports: RefCell::new(ports),
                groups,
                tasks,
                stopped: Cell::new(false),
            }) as Box<dyn VmHandle>)
        })
    }
}

/// Handle of a running test VM.
struct TestVm {
    /// Host ends of the guest ports that the host did not take yet.
    ports: RefCell<HashMap<u32, OwnedFd>>,
    /// Process groups of the started processes.
    groups: Rc<Groups>,
    /// Tasks of the fake guest.
    tasks: Vec<AbortHandle>,
    /// `true` after the stop.
    stopped: Cell<bool>,
}

impl TestVm {
    /// Stop the fake guest, so it starts no more processes, and kill the
    /// processes that it started.
    fn kill(&self) {
        for task in &self.tasks {
            task.abort();
        }
        self.groups.kill_all();
    }
}

impl VmHandle for TestVm {
    fn vsock_connect(&self, port: u32) -> HandleFuture<'_, anyhow::Result<OwnedFd>> {
        Box::pin(async move {
            if self.stopped.get() {
                return Err(VmStopped(messages::vm::TEST_VM_STOPPED.into()).into());
            }
            self.ports
                .borrow_mut()
                .remove(&port)
                .ok_or_else(|| anyhow::anyhow!(messages::vm::test_vm_port_used(port)))
        })
    }

    fn stop(&mut self) -> HandleFuture<'_, anyhow::Result<()>> {
        Box::pin(async move {
            self.stopped.set(true);
            self.kill();
            // The relay tasks of the processes reap the killed processes.
            let deadline = tokio::time::Instant::now() + STOP_TIMEOUT;
            while !self.groups.all_gone() {
                if tokio::time::Instant::now() >= deadline {
                    anyhow::bail!(messages::sandbox::VM_STOP_NOT_CONFIRMED);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok(())
        })
    }
}

impl Drop for TestVm {
    fn drop(&mut self) {
        if !self.stopped.get() {
            self.kill();
        }
    }
}
