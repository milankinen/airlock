//! The `airlock ls` command (alias `list`).
//!
//! Lists the sandboxes in the airlock data directory with their status,
//! last run, disk use and project.

use clap::Args;

use super::cmd_info::Details;
use crate::context::Context;
use crate::util::verified_path::VerifiedPath;
use crate::{cli, messages, sandbox};

/// CLI arguments for `airlock ls`.
#[derive(Args, Debug)]
pub struct LsArgs {}

/// Print the table of the registered sandboxes.
/// Returns:
///   Process exit code: 0 on success, 1 on error.
pub async fn main(_args: &LsArgs, context: &Context) -> i32 {
    match list(context).await {
        Ok(()) => 0,
        Err(e) => {
            cli::error!("{e:#}");
            1
        }
    }
}

/// Body of [`main`].
async fn list(context: &Context) -> anyhow::Result<()> {
    let sandboxes = sandbox::list(context).await?;
    if sandboxes.is_empty() {
        cli::log!(
            "{}",
            messages::cli::no_sandboxes_in(context.data.sandboxes.given().display())
        );
        return Ok(());
    }
    let mut rows = Vec::new();
    for sandbox in sandboxes {
        let details = Details::read(&sandbox);
        let mut project = details.project.clone();
        // A path through a symlink below the trusted roots does not count.
        let is_dir = sandbox.project().is_ok_and(VerifiedPath::is_dir);
        if !is_dir {
            project.push_str(messages::cli::PROJECT_MISSING_SUFFIX);
        }
        rows.push([
            details.id.clone(),
            details.status.text().to_string(),
            details
                .last_run
                .map_or_else(|| messages::cli::NEVER.to_string(), sandbox::time_ago),
            details
                .disk_used
                .map_or_else(String::new, cli::format_bytes),
            project,
        ]);
    }
    let header = messages::cli::SANDBOX_LIST_HEADER;
    let widths: Vec<usize> = (0..header.len() - 1)
        .map(|i| {
            rows.iter()
                .map(|row| row[i].chars().count())
                .chain([header[i].len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let print_row = |cells: [&str; 5]| {
        let [a, b, c, d, project] = cells;
        let [wa, wb, wc, wd] = [widths[0], widths[1], widths[2], widths[3]];
        println!("{a:<wa$}  {b:<wb$}  {c:<wc$}  {d:<wd$}  {project}");
    };
    print_row(header);
    for row in &rows {
        print_row(row.each_ref().map(String::as_str));
    }
    Ok(())
}
