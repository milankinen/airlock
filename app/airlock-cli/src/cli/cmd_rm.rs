//! The `airlock rm` command (alias `remove`).
//!
//! Deletes sandboxes from the airlock data directory, with their local
//! project config. Without ids, it is the sandbox of the project in the
//! current directory.

use std::ffi::OsStr;

use clap::Args;
use clap_complete::ArgValueCandidates;

use super::cmd_completions;
use crate::cli::prompt::choose;
use crate::context::Context;
use crate::sandbox::{self, FindOpts, Sandbox};
use crate::util::verified_path::VerifiedPath;
use crate::{cli, messages, oci};

/// CLI arguments for `airlock rm`.
#[derive(Args, Debug)]
pub struct RmArgs {
    /// Sandbox ids (see `airlock ls`). Default: the sandbox of the current project
    #[arg(add = ArgValueCandidates::new(cmd_completions::sandbox_ids))]
    pub ids: Vec<String>,
    /// Do not ask for confirmation
    #[arg(short = 'f', long)]
    pub force: bool,
}

/// Remove the sandboxes `ids`, or the sandbox of the project, after
/// confirmation (unless `--force`).
///
/// A sandbox goes with its registry entry and its local project config.
/// The project `.airlock/` directory stays.
/// Returns:
///   Process exit code: 0 on success or abort, 1 on error.
// The config is not loaded. `rm` needs only the sandbox paths, and a broken
// config is a common reason to start again.
//
// The sandbox lock stays held until the removal is complete. Thus a parallel
// `airlock start` cannot take the sandbox during the removal.
pub async fn main(args: &RmArgs, context: &Context) -> i32 {
    if args.ids.is_empty() {
        run(args, context, &context.work).await
    } else {
        remove_ids(context, &args.ids, args.force).await
    }
}

/// Remove the sandbox of the project of `host_cwd` (see [`main`]).
// The argument lets tests run it without a change to the current directory
// of the process.
pub(super) async fn run(args: &RmArgs, context: &Context, host_cwd: &VerifiedPath) -> i32 {
    match sandbox::find(context, host_cwd, FindOpts::default()).await {
        Ok(Some(sandbox)) => rm_box(args, context, &sandbox).await,
        Ok(None) => {
            cli::log!("{}", messages::cli::NO_SANDBOX_TO_REMOVE);
            0
        }
        Err(e) => {
            cli::error!("{}", messages::cli::sandbox_lookup_failed(format!("{e:#}")));
            1
        }
    }
}

/// Remove the sandbox `sandbox` from the data directory.
/// Returns:
///   Process exit code.
async fn rm_box(args: &RmArgs, context: &Context, sandbox: &Sandbox) -> i32 {
    // Fail before the question. The removal checks again under the lock.
    if sandbox.is_running() {
        cli::error!("{}", messages::sandbox::SANDBOX_RUNNING_STOP_FIRST);
        return 1;
    }
    if !confirm(args) {
        cli::error!("{}", messages::cli::ABORTED);
        return 0;
    }
    if let Err(e) = sandbox.remove(context).await {
        cli::error!(
            "{}",
            messages::cli::failed_to_remove_sandbox(format!("{e:#}"))
        );
        return 1;
    }
    oci::gc_sweep(&context.db, &context.data).await;
    cli::log!("{}", messages::cli::SANDBOX_REMOVED);
    0
}
/// Ask to confirm the removal of the sandbox. With `--force`, do not ask.
/// Returns:
///   True if confirmed. Abort, Esc, no terminal or a failed prompt is "no".
fn confirm(args: &RmArgs) -> bool {
    if args.force {
        return true;
    }
    matches!(
        choose::confirm(
            messages::cli::REMOVE_SANDBOX_TITLE,
            &[],
            messages::cli::REMOVE_SANDBOX_YES
        ),
        Ok(true)
    )
}

/// Remove the registered sandboxes `ids`, each after a confirmation (unless
/// `force`). Then remove the images that no sandbox uses.
/// Returns:
///   Exit code 1 if a sandbox was not removed because of an error.
async fn remove_ids(context: &Context, ids: &[String], force: bool) -> i32 {
    let mut code = 0;
    let mut removed = false;
    for id in ids {
        match remove_id(context, id, force).await {
            Ok(true) => removed = true,
            Ok(false) => {}
            Err(e) => {
                cli::error!("{e:#}");
                code = 1;
            }
        }
    }
    if removed {
        oci::gc_sweep(&context.db, &context.data).await;
    }
    code
}

/// Remove the registered sandbox `id` after a confirmation (unless
/// `force`).
/// Returns:
///   `true` if the sandbox was removed, `false` if the user aborted.
async fn remove_id(context: &Context, id: &str, force: bool) -> anyhow::Result<bool> {
    let sandbox = sandbox::get(context, id).await?;
    // Fail before the question. The removal checks again under the lock.
    anyhow::ensure!(
        !sandbox.is_running(),
        messages::cli::sandbox_id_running_stop_first(id)
    );
    if !force && !confirm_id(id, sandbox.path()) {
        cli::error!("{}", messages::cli::aborted_id(id));
        return Ok(false);
    }
    sandbox.remove(context).await?;
    cli::log!("{}", messages::cli::sandbox_id_removed(id));
    Ok(true)
}

/// Ask to confirm the removal of the sandbox `id` of `project`.
/// Returns:
///   True if confirmed. Abort, Esc, no terminal or a failed prompt is "no".
fn confirm_id(id: &str, project: &OsStr) -> bool {
    let title = messages::cli::remove_sandbox_id_title(id);
    let note = messages::cli::project_note(project.display());
    matches!(
        choose::confirm(&title, &[&note], messages::cli::REMOVE_SANDBOX_YES),
        Ok(true)
    )
}
