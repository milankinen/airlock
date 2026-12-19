//! The deprecated `airlock sandboxes` command (alias `sandbox`).
//!
//! Keeps the old subcommands for scripts. Each subcommand prints a
//! deprecation warning and then runs the top-level command that replaces
//! it: `ls`, `info`, `config` or `rm`.

use clap::{Args, Subcommand};

use super::cmd_config::{self, ConfigArgs};
use super::cmd_info::{self, InfoArgs};
use super::cmd_ls::{self, LsArgs};
use super::cmd_rm::{self, RmArgs};
use crate::context::Context;
use crate::{cli, messages};

/// CLI arguments for `airlock sandboxes`.
#[derive(Args, Debug)]
pub struct SandboxArgs {
    #[command(subcommand)]
    cmd: SandboxCmd,
}

/// Subcommands of `airlock sandboxes`. Each one has the arguments of the
/// top-level command that replaces it.
#[derive(Subcommand, Debug)]
enum SandboxCmd {
    /// Deprecated: use `airlock ls`
    #[command(alias = "ls")]
    List(LsArgs),
    /// Deprecated: use `airlock info`
    Info(InfoArgs),
    /// Deprecated: use `airlock config`
    Config(ConfigArgs),
    /// Deprecated: use `airlock rm`
    #[command(alias = "rm")]
    Remove(RmArgs),
}

/// Entry point for `airlock sandboxes`.
/// Returns:
///   Process exit code of the top-level command that replaces the
///   subcommand.
pub async fn main(args: SandboxArgs, context: &Context) -> i32 {
    let new_cmd = match args.cmd {
        SandboxCmd::List(_) => "ls",
        SandboxCmd::Info(_) => "info",
        SandboxCmd::Config(_) => "config",
        SandboxCmd::Remove(_) => "rm",
    };
    cli::log!(
        "{} {}",
        cli::yellow("!"),
        messages::cli::sandboxes_deprecated(new_cmd)
    );
    match args.cmd {
        SandboxCmd::List(args) => cmd_ls::main(&args, context).await,
        SandboxCmd::Info(args) => cmd_info::main(&args, context.clone()).await,
        SandboxCmd::Config(args) => cmd_config::main(&args, context).await,
        SandboxCmd::Remove(args) => cmd_rm::main(&args, context).await,
    }
}
