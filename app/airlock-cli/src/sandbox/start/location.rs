//! The sandbox location step of `airlock start`.
//!
//! Finds or registers the sandbox of the project, with no questions. A
//! sandbox that an older version kept in the project is not supported. A
//! new sandbox replaces it after a question.

use super::Exit;
use crate::cli::prompt::PromptError;
use crate::cli::prompt::choose::{Choice, Choose};
use crate::context::Context;
use crate::sandbox::first_start::FirstStart;
use crate::sandbox::lock::SandboxLock;
use crate::sandbox::{self, Sandbox, registry};
use crate::util::VerifiedPath;
use crate::{cli, messages};

/// Find or register the sandbox of the project `host_cwd`, and make its
/// directory. Asks no questions and takes no lock. For `airlock start`.
/// Args:
///  - `context`: Process context (settings, registry, data directory)
///  - `host_cwd`: Canonical project directory
///
/// Returns:
///   The sandbox, or the exit for an error.
pub async fn find_or_register(context: &Context, host_cwd: &VerifiedPath) -> Result<Sandbox, Exit> {
    let candidates = sandbox::lookup::candidates(context, host_cwd, false, false).await?;
    let id = if let Some(found) = candidates.into_iter().next() {
        found.id
    } else {
        let boxes = &context.data.sandboxes;
        registry::find_or_register(&context.db, boxes, host_cwd).await?
    };
    let dir = sandbox::lock::create_box_dir(&context.data.sandboxes, &id)?;
    Ok(Sandbox::new(id, host_cwd.clone(), dir))
}

/// Check that `sandbox` is still in the registry. Call it with the startup
/// lock held.
/// Returns:
///   Error if `airlock sandboxes rm` removed the sandbox after the lookup.
///   The directory of the removed sandbox goes then too.
// The removal needs free locks. A removal between the lookup and the
// lock, or the directory step, can leave an empty directory. It goes here.
pub async fn check_registered(context: &Context, sandbox: &Sandbox) -> anyhow::Result<()> {
    let registered = registry::get(&context.db, sandbox.id()).await?;
    // The registry has the canonical path. A project path that changed
    // since the lookup is not the registered project.
    let project = sandbox.project()?.to_entry_path()?;
    if registered.as_deref() != Some(project.as_os_str()) {
        let _ = sandbox.dir().remove_dir_all();
        anyhow::bail!(messages::start::SANDBOX_REMOVED_DURING_START);
    }
    Ok(())
}

/// Remove the sandbox of an older version in the project of `lock` after
/// a question, so that the new sandbox replaces it. Removes all of the
/// `.airlock` directory of the project. Does nothing for a sandbox that is
/// not new, or a project without an old sandbox.
/// Args:
///  - `lock`: The held sandbox locks
///  - `first`: The first start state of the sandbox
///  - `can_prompt`: A terminal is available for questions
///  - `yes`: `--yes`: remove without a question
///
/// Returns:
///   `Ok`, or the exit for an error or an aborted question.
pub fn recreate_legacy(
    lock: &SandboxLock,
    first: &FirstStart,
    can_prompt: bool,
    yes: bool,
) -> Result<(), Exit> {
    let host_cwd = lock.host_cwd();
    if !first.is_new() || !sandbox::lookup::has_legacy_sandbox(host_cwd) {
        return Ok(());
    }
    cli::log!(
        "{} {}",
        cli::red("✗"),
        messages::start::LEGACY_SANDBOX_UNSUPPORTED
    );
    ask_recreate(can_prompt, yes)?;
    // The old sandbox counts only in a real `.airlock` directory. The
    // remove does not follow symlinks in it.
    let airlock = host_cwd.join(".airlock").map_err(anyhow::Error::from)?;
    airlock
        .remove_dir_all()
        .map_err(|e| Exit::error(1, messages::sandbox::remove_failed(&airlock, e)))?;
    cli::log!(
        "  {} {}",
        cli::check(),
        messages::start::LEGACY_SANDBOX_REMOVED
    );
    Ok(())
}

/// Ask before the old project sandbox and `.airlock` go. The choices are
/// "Re-create" (default) and "Abort".
/// Returns:
///   `Ok` to continue. The exit for Abort or Esc, or an error if no
///   terminal is available and `yes` is not set.
fn ask_recreate(can_prompt: bool, yes: bool) -> Result<(), Exit> {
    if yes {
        return Ok(());
    }
    let no_prompt = || Exit::error(1, messages::start::LEGACY_SANDBOX_NO_PROMPT);
    if !can_prompt {
        return Err(no_prompt());
    }
    let choices = [
        messages::start::RECREATE_CHOICE,
        messages::cli::ABORT_CHOICE,
    ]
    .map(|label| Choice { label });
    let answer = Choose {
        title: messages::start::RECREATE_TITLE,
        notes: &[],
        choices: &choices,
        default: 0,
        report: true,
    }
    .ask();
    match answer {
        Ok(Some(0)) => Ok(()),
        // Abort and Esc end the run.
        Ok(_) => Err(Exit::aborted()),
        Err(PromptError::NotInteractive) => Err(no_prompt()),
        Err(e) => Err(e.into()),
    }
}
