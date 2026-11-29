//! The hidden `airlock internal` commands.
//!
//! Only airlock starts these commands. `vmm` runs the sandbox process of
//! one sandbox. Its parent gives it the init socket and the held sandbox
//! locks. `vm-libkrun` runs the libkrun VM of one sandbox. `shell-env`
//! writes its environment for the user's shell that reads it.

use clap::{Args, Subcommand};

use crate::context::Context;
use crate::sandbox;

/// CLI arguments for `airlock internal`.
#[derive(Args, Debug)]
pub struct InternalArgs {
    #[command(subcommand)]
    pub command: InternalCommand,
}

/// The internal commands.
#[derive(Subcommand, Debug)]
pub enum InternalCommand {
    /// Run the sandbox process of one sandbox
    #[command(name = SANDBOX_PROCESS_ARGS[1])]
    SandboxProcess(SandboxProcessArgs),
    /// Run the libkrun VM process of one sandbox (VM description on stdin)
    #[cfg(vm_libkrun)]
    #[command(name = VMM_LIBKRUN_ARGS[1])]
    VmmLibkrun,
    /// Write the environment of this process between markers
    #[command(name = SHELL_ENV_ARGS[1])]
    ShellEnv,
}

/// Arguments that write the environment for the user's shell.
pub const SHELL_ENV_ARGS: [&str; 2] = ["internal", "shell-env"];

/// Check if the arguments of this process ask for the environment output.
/// `main` checks this before the argument parse: the output must have no
/// other text, and the command needs no context.
pub fn is_shell_env() -> bool {
    std::env::args_os().skip(1).eq(SHELL_ENV_ARGS)
}

/// Arguments that start the sandbox process.
pub const SANDBOX_PROCESS_ARGS: [&str; 2] = ["internal", "vmm"];

/// Arguments that start the libkrun VM process.
#[cfg(vm_libkrun)]
pub const VMM_LIBKRUN_ARGS: [&str; 2] = ["internal", "vm-libkrun"];

/// Check if the arguments of this process start the libkrun VM process.
/// `main` checks this before the argument parse, because the VM process
/// must start before the context, logs and signal handlers.
#[cfg(vm_libkrun)]
pub fn is_vmm_libkrun() -> bool {
    std::env::args_os().skip(1).eq(VMM_LIBKRUN_ARGS)
}

/// CLI arguments for `airlock internal vmm`.
#[derive(Args, Debug)]
pub struct SandboxProcessArgs {
    /// Descriptor of the init socket
    pub init_fd: i32,
}

/// Entry point for `airlock internal`.
/// Returns:
///   Exit code of the command.
pub async fn main(args: InternalArgs, context: Context) -> i32 {
    match args.command {
        InternalCommand::SandboxProcess(args) => {
            Box::pin(sandbox::run_sandbox_process(args.init_fd, context)).await
        }
        // `main` normally starts it earlier. This arm is for completeness.
        #[cfg(vm_libkrun)]
        InternalCommand::VmmLibkrun => crate::vm::libkrun::vmm_main(),
        // `main` normally runs it earlier. This arm is for completeness.
        InternalCommand::ShellEnv => sandbox::write_shell_env(),
    }
}
