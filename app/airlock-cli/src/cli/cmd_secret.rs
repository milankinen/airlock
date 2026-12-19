//! The `airlock secrets` command.
//!
//! Lists, adds and removes user secrets in the configured vault. Also
//! gives new secret values to the running sandbox of the project: the
//! network then injects the new values with no restart.

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand};

use crate::context::Context;
use crate::sandbox::{self, FindOpts};
use crate::vault::{Vault, VaultStorageType, ui, validate_secret_name};
use crate::{cli, messages};

/// CLI arguments for `airlock secrets`.
#[derive(Args, Debug)]
pub struct SecretArgs {
    #[command(subcommand)]
    cmd: SecretCmd,
}

/// Subcommands of `airlock secrets`.
#[derive(Subcommand, Debug)]
enum SecretCmd {
    /// List secrets: names, save times, masked value previews (never full values)
    #[command(alias = "ls")]
    List,
    /// Add or replace a secret. Asks for the value without echo
    // The value never comes from the command line, only from the prompt or
    // `--stdin`. This is a hard rule: argv values leak through shell history
    // and `ps`.
    Add {
        /// Secret name, must match `[A-Z_][A-Z0-9_]*` (use as `${NAME}` in config)
        name: String,
        /// Read the value from stdin until EOF (removes one trailing newline)
        #[arg(long)]
        stdin: bool,
        /// Do not ask to confirm a plaintext vault (no effect on other vaults)
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Remove a secret.
    #[command(alias = "rm")]
    Remove {
        /// Secret name
        name: String,
    },
    /// Give the current values of the injected secrets to the running sandbox of the project
    Reload {
        /// In a git worktree, also look for the sandbox of the main repository
        #[arg(long)]
        follow_git_worktree: bool,
    },
}

/// Entry point for `airlock secrets`.
/// Returns:
///   Process exit code: 0 on success or abort, 1 on error.
pub async fn main(args: SecretArgs, context: &Context) -> i32 {
    let vault = &context.vault;
    let result = match args.cmd {
        // A template can read host variables. Thus `reload` works also with
        // no vault.
        SecretCmd::Reload {
            follow_git_worktree,
        } => reload(context, follow_git_worktree).await,
        cmd => {
            if vault.storage_type() == VaultStorageType::Disabled {
                cli::error!("{}", ui::disabled_message());
                return 1;
            }
            run(cmd, vault)
        }
    };
    match result {
        Ok(()) => 0,
        Err(e) if e.is::<ui::Aborted>() => {
            cli::error!("{}", messages::cli::ABORTED);
            0
        }
        Err(e) => {
            cli::error!("{e:#}");
            1
        }
    }
}

fn run(cmd: SecretCmd, vault: &Vault) -> anyhow::Result<()> {
    match cmd {
        SecretCmd::List => list(vault),
        SecretCmd::Add { name, stdin, yes } => add(vault, &name, stdin, yes),
        SecretCmd::Remove { name } => remove(vault, &name),
        SecretCmd::Reload { .. } => unreachable!("reload runs in main"),
    }
}

// ── Subcommands ──────────────────────────────────────────────────────────────

fn list(vault: &Vault) -> anyhow::Result<()> {
    let mut items = vault.list_secrets().context(messages::cli::READ_VAULT)?;
    items.sort_by(|a, b| a.name.cmp(&b.name));
    if items.is_empty() {
        cli::log!("{}", messages::cli::NO_SECRETS);
        return Ok(());
    }
    let name_w = items
        .iter()
        .map(|m| m.name.chars().count())
        .max()
        .unwrap_or(4)
        .max(messages::cli::SECRETS_COL_NAME.len());
    let value_w = items
        .iter()
        .map(|m| m.preview.chars().count())
        .max()
        .unwrap_or(5)
        .max(messages::cli::SECRETS_COL_VALUE.len());
    println!(
        "{:<name_w$}  {:<value_w$}  {}",
        messages::cli::SECRETS_COL_NAME,
        messages::cli::SECRETS_COL_VALUE,
        messages::cli::SECRETS_COL_SAVED_AT
    );
    for item in items {
        println!(
            "{:<name_w$}  {:<value_w$}  {}",
            item.name,
            item.preview,
            cli::format_local_time(item.saved_at)
        );
    }
    Ok(())
}

fn add(vault: &Vault, name: &str, use_stdin: bool, yes: bool) -> anyhow::Result<()> {
    validate_secret_name(name)?;
    ui::ensure_writable(vault, yes)?;
    let value = if use_stdin {
        ui::read_from_stdin()?
    } else {
        ui::read_from_prompt("value")?
    };
    if value.is_empty() {
        bail!(messages::vault::SECRET_VALUE_EMPTY);
    }
    vault
        .set_secret(name, &value)
        .context(messages::cli::WRITE_VAULT)?;
    cli::log!("{} {}", cli::check(), messages::cli::secret_stored(name));
    Ok(())
}

fn remove(vault: &Vault, name: &str) -> anyhow::Result<()> {
    if vault
        .remove_secret(name)
        .context(messages::cli::WRITE_VAULT)?
    {
        cli::log!("{} {}", cli::check(), messages::cli::secret_removed(name));
    } else {
        cli::log!("{}", messages::cli::no_secret_named(name));
    }
    Ok(())
}

/// Give the current values of the injected secrets to the running sandbox
/// that serves the working directory, and print what changed.
async fn reload(context: &Context, follow_git_worktree: bool) -> anyhow::Result<()> {
    let opts = FindOpts {
        parents: true,
        follow_git_worktree,
    };
    let Some(sandbox) = sandbox::find(context, &context.work, opts).await? else {
        bail!(messages::cli::no_running_sandbox(&context.work));
    };
    let process = sandbox.connect(context).await?;
    let report = process.reload_secrets(&context.vault).await?;
    if report.changed.is_empty() && report.unchanged.is_empty() && report.undefined.is_empty() {
        cli::log!("{}", messages::cli::NO_INJECTED_SECRETS);
        return Ok(());
    }
    if !report.changed.is_empty() {
        let text = messages::cli::secrets_reloaded(&report.changed);
        cli::log!("{} {text}", cli::check());
    }
    if !report.unchanged.is_empty() {
        cli::log!("{}", messages::cli::secrets_unchanged(&report.unchanged));
    }
    if !report.undefined.is_empty() {
        let text = messages::cli::secrets_undefined(&report.undefined);
        cli::log!("{} {text}", cli::yellow("!"));
    }
    Ok(())
}
