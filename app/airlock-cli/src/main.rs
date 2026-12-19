//! `airlock` command line tool.
//!
//! Host-side CLI for the airlock VM sandbox. Parses the arguments and runs
//! the selected subcommand.

#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_types))]

mod acp;
mod approval;
mod attachments;
mod cache;
pub(crate) mod cli;
mod config;
mod constants;
mod context;
mod daemon;
mod data_dir;
mod db;
mod diagnostics;
mod masking;
mod mcp;
mod messages;

pub(crate) mod network;
mod oci;
mod packs;
mod rpc;
mod runtime;
mod sandbox;
mod self_update;
pub(crate) mod services;
mod settings;
mod templates;
#[cfg(test)]
mod test_cfg;
mod util;
mod vault;
mod vm;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use tokio::task::LocalSet;

use crate::cli::{
    cmd_acp, cmd_completions, cmd_config, cmd_exec, cmd_info, cmd_internal, cmd_ls, cmd_network,
    cmd_rm, cmd_sandbox, cmd_secret, cmd_self_update, cmd_start, cmd_stop, cmd_templates,
};
use crate::context::Context;
use crate::settings::Settings;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    // The VM process needs no context and must start nothing else.
    #[cfg(vm_libkrun)]
    if cli::cmd_internal::is_vmm_libkrun() {
        vm::libkrun::vmm_main();
    }

    // Do this before any thread starts or reads the environment.
    diagnostics::disable_release_backtraces();

    // A shell completion request answers and exits here. The shell calls
    // airlock for each request, so it must not start other parts of the
    // program or write other output.
    clap_complete::CompleteEnv::with_factory(Program::command)
        .var(cli::cmd_completions::ENV_VAR)
        .complete();

    // The approval dialog runs as a child process of this program. It needs
    // no context, and it must not start any other part of the program.
    #[cfg(not(target_os = "macos"))]
    if std::env::args().nth(1).as_deref() == Some(messages::grants::DIALOG_ARG) {
        std::process::exit(approval::dialog::child_main());
    }

    // Install the panic and fatal signal handlers first. Then a panic in a
    // later init step is also visible.
    diagnostics::install_panic_hook();
    diagnostics::install_fatal_signal_handlers();

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Split argv at "--" before clap parses it.
    let raw_args: Vec<String> = std::env::args().collect();
    let (airlock_args, extra_args) = split_at_separator(&raw_args);

    let mut command = Program::command()
        .version(cli::version_string(true).leak() as &str)
        .after_help(cli::platform_status());
    // Build first: the help template needs the list of commands with the
    // `help` command that the build adds.
    command.build();
    let help_template = cli::help_template(&command);
    let matches = command
        .help_template(help_template)
        .try_get_matches_from(&airlock_args)
        .unwrap_or_else(|e| exit_with_clap_error(&e));
    let parsed = Program::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    cli::initialize(parsed.global.quiet);

    // Completions do not need the context.
    if let Command::Completions(ref args) = parsed.command {
        if !extra_args.is_empty() {
            cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
            std::process::exit(2);
        }
        std::process::exit(cli::cmd_completions::main(args));
    }

    // Self-update does not need the context. Thus a bad settings file or
    // data directory cannot block an update that can fix it.
    if let Command::SelfUpdate(ref args) = parsed.command {
        if !extra_args.is_empty() {
            cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
            std::process::exit(2);
        }
        std::process::exit(cmd_self_update::main(args).await);
    }

    // Process-wide context for all subcommands: settings, vault and database.
    // A malformed settings file is a fatal error, so the user does not get
    // defaults without notice. The move of the old cache must come before
    // all other use of the data directory.
    let context = match load_context() {
        Ok(context) => context,
        Err(e) => {
            cli::error!("{e:#}");
            std::process::exit(1);
        }
    };
    // A failure only delays the move to the next command. Until then, a
    // cache cleanup can remove an image that only an old image file keeps,
    // and the next start downloads it again.
    if let Err(e) = oci::migrate_image_files(&context.db, &context.data).await {
        tracing::warn!("move image files of older versions: {e:#}");
    }

    let local = LocalSet::new();
    let exit_code = local
        .run_until(async {
            let result: anyhow::Result<i32> = match parsed.command {
                Command::Start(args) => cli::cmd_start::main(args, extra_args, context).await,
                Command::Exec(args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_NOT_WITH_EXEC);
                        std::process::exit(2);
                    }
                    cli::cmd_exec::main(args, &context).await
                }
                Command::Acp(args) => cli::cmd_acp::main(args, extra_args, &context).await,
                Command::Info(ref args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
                        std::process::exit(2);
                    }
                    Ok(cli::cmd_info::main(args, context).await)
                }
                Command::Stop(ref args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
                        std::process::exit(2);
                    }
                    cli::cmd_stop::main(args, &context).await
                }
                Command::Remove(ref args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
                        std::process::exit(2);
                    }
                    Ok(cli::cmd_rm::main(args, &context).await)
                }
                Command::Ls(ref args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
                        std::process::exit(2);
                    }
                    Ok(cli::cmd_ls::main(args, &context).await)
                }
                Command::Config(ref args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
                        std::process::exit(2);
                    }
                    Ok(cli::cmd_config::main(args, &context).await)
                }
                Command::Network(args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
                        std::process::exit(2);
                    }
                    cli::cmd_network::main(args, &context).await
                }
                Command::Secrets(args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
                        std::process::exit(2);
                    }
                    Ok(cli::cmd_secret::main(args, &context))
                }
                Command::Sandboxes(args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
                        std::process::exit(2);
                    }
                    Ok(cli::cmd_sandbox::main(args, &context).await)
                }
                Command::Templates(args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
                        std::process::exit(2);
                    }
                    Ok(cli::cmd_templates::main(args, &context).await)
                }
                Command::Internal(args) => {
                    if !extra_args.is_empty() {
                        cli::error!("{}", messages::app::DASH_ARGS_ONLY_WITH_START);
                        std::process::exit(2);
                    }
                    Ok(Box::pin(cli::cmd_internal::main(args, context)).await)
                }
                Command::SelfUpdate(_) => unreachable!("self-update runs before the context"),
                Command::Completions(_) => unreachable!("completions run before the context"),
            };
            result.unwrap_or_else(|e| {
                cli::error!("{}", messages::app::command_failed(&e));
                1
            })
        })
        .await;

    // Last trace before exit. If airlock.log does not have it after the
    // sandbox stops, the process died abnormally. Look for a panic or a
    // "[airlock] fatal signal N" marker above it.
    tracing::info!("cli exit: code={exit_code}");
    std::process::exit(exit_code);
}

/// Print the clap error or help text and exit. The help text gets an
/// empty line at the end.
fn exit_with_clap_error(e: &clap::Error) -> ! {
    use clap::error::ErrorKind;
    if matches!(
        e.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    ) {
        // Clap removes the trailing line breaks from the help template, thus
        // write the empty line here.
        let _ = e.print();
        if e.use_stderr() {
            eprintln!();
        } else {
            println!();
        }
        std::process::exit(e.exit_code());
    }
    e.exit()
}

/// Load the user settings, move the cache of an older version into the
/// data directory, and make the process context.
fn load_context() -> anyhow::Result<Context> {
    let settings = Settings::load()?;
    let data_dir = cache::migrate_legacy_cache(settings.data_dir()?);
    Context::new(settings, &data_dir)
}

/// Top-level CLI definition. Clap derives the argument parser from it.
#[derive(Parser)]
#[command(
    name = "airlock",
    version,
    about = "Lightweight VM sandbox for running untrusted code"
)]
struct Program {
    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Args, Debug)]
struct GlobalArgs {
    /// Suppress airlock cli output
    #[arg(short, long, default_value_t = false)]
    quiet: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Start the sandbox VM for the current project directory
    Start(cmd_start::StartArgs),
    /// Stop a sandbox and end its sessions (default: the sandbox of the current project)
    Stop(cmd_stop::StopArgs),
    /// Remove sandboxes (default: the sandbox of the current project)
    #[command(name = "rm", alias = "remove")]
    Remove(cmd_rm::RmArgs),
    /// List the sandboxes in the airlock data directory
    #[command(name = "ls", alias = "list")]
    Ls(cmd_ls::LsArgs),
    /// Execute a command in the sandbox VM (starts the sandbox if it does not run)
    #[command(alias = "x")]
    Exec(cmd_exec::ExecArgs),
    /// Run an ACP agent for an editor in the sandbox of the editor project
    Acp(cmd_acp::AcpArgs),
    /// Show the details of a sandbox (default: the sandbox of the current project)
    #[command(alias = "show")]
    Info(cmd_info::InfoArgs),
    /// Print the config of a sandbox (default: the config of the current project)
    Config(cmd_config::ConfigArgs),
    /// Add port forwards to the running sandbox
    Network(cmd_network::NetworkArgs),
    /// Manage secrets stored in the system keyring
    #[command(alias = "secret")]
    Secrets(cmd_secret::SecretArgs),
    /// Deprecated: use `ls`, `info`, `config` and `rm`
    #[command(alias = "sandbox", hide = true)]
    Sandboxes(cmd_sandbox::SandboxArgs),
    /// Create, list, inspect and remove sandbox templates
    #[command(alias = "template")]
    Templates(cmd_templates::TemplateArgs),
    /// Update airlock to the latest release
    SelfUpdate(cmd_self_update::SelfUpdateArgs),
    /// Print or install shell completions
    Completions(cmd_completions::CompletionsArgs),
    /// Internal commands (only airlock starts them)
    #[command(hide = true)]
    Internal(cmd_internal::InternalArgs),
}

/// Split argv at the first "--".
/// Returns:
///   The args before "--" and the args after it.
fn split_at_separator(args: &[String]) -> (Vec<String>, Vec<String>) {
    if let Some(pos) = args.iter().position(|a| a == "--") {
        (args[..pos].to_vec(), args[pos + 1..].to_vec())
    } else {
        (args.to_vec(), vec![])
    }
}
