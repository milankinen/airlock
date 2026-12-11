//! New values for the injected secrets of a running sandbox.
//!
//! The network of a sandbox injects the real values of some masked `[env]`
//! entries into HTTP requests. A client can give new real values while the
//! sandbox runs, for example after a token rotation on the host. The client
//! gets the value templates of these entries from the sandbox, and resolves
//! them on the host with its own vault and environment. The guest keeps
//! its surrogates, and the next request uses the new value.

use std::collections::BTreeMap;

use airlock_common::cli_capnp::cli_service;
use anyhow::Context as _;

use crate::messages;
use crate::vault::Vault;

/// Result of a reload of the injected secrets.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReloadReport {
    /// Secrets whose value changed.
    pub changed: Vec<String>,
    /// Secrets that have the same value as before.
    pub unchanged: Vec<String>,
    /// Optional secrets whose template reads an undefined variable now.
    /// The sandbox keeps their old value.
    pub undefined: Vec<String>,
}

/// Give the current host values of the injected secrets to the sandbox.
/// Args:
///  - `service`: CLI service of the running sandbox
///  - `vault`: Vault for `${NAME}` substitution. It can ask for its
///    passphrase
///
/// Returns:
///   What changed, or error if a required value does not resolve, if the
///   sandbox refuses a value, or if the call fails. On error, no value
///   changes.
pub async fn reload_secrets(
    service: &cli_service::Client,
    vault: &Vault,
) -> anyhow::Result<ReloadReport> {
    let response = service.injected_secrets_request().send().promise.await?;
    let mut values = BTreeMap::new();
    let mut undefined = Vec::new();
    for item in response.get()?.get_secrets()? {
        let name = item.get_name()?.to_str()?.to_string();
        let template = item.get_template()?.to_str()?;
        // The same substitution as at the sandbox start.
        let value = if item.get_optional() {
            vault.subst_defined(template)
        } else {
            vault.subst(template).map(Some)
        }
        .with_context(|| messages::project::env_error(&name, messages::project::ENV_VALUE_UNRESOLVED))?;
        match value {
            Some(value) => {
                values.insert(name, value);
            }
            None => undefined.push(name),
        }
    }

    let mut request = service.update_secrets_request();
    let len = u32::try_from(values.len())?;
    let mut list = request.get().init_secrets(len);
    for (i, (name, value)) in (0..).zip(&values) {
        let mut item = list.reborrow().get(i);
        item.set_name(name);
        item.set_value(value);
    }
    let response = request.send().promise.await?;
    let mut changed = Vec::new();
    for name in response.get()?.get_changed()? {
        changed.push(name?.to_str()?.to_string());
    }
    let unchanged = values
        .into_keys()
        .filter(|name| !changed.contains(name))
        .collect();
    Ok(ReloadReport {
        changed,
        unchanged,
        undefined,
    })
}
