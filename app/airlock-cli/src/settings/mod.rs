//! Application-wide user settings.
//!
//! Loads the user's settings from the airlock directory `~/.airlock`. The settings
//! file can be TOML, JSON or YAML. The CLI loads it once when it starts. If
//! the file does not exist, the defaults apply, so `airlock` works without
//! configuration.

pub(crate) mod keys;

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, bail};
pub use keys::KeyList;
use smart_config::{
    ByteSize, ConfigRepository, ConfigSchema, DescribeConfig, DeserializeConfig, Json,
};

use crate::config::de::format_error;
use crate::config::files::{EXTENSIONS, parse_file};
use crate::messages;
use crate::util::VerifiedPath;
use crate::vault::VaultStorageType;

/// All user settings. Add new fields here. The default of each field must
/// keep `airlock` usable without a settings file.
#[derive(Clone, Debug, DescribeConfig, DeserializeConfig)]
pub struct Settings {
    /// Vault configuration. It is in the `[vault]` table, so future vault
    /// settings (passphrase cache policy, custom storage path, ...) can go
    /// next to `storage`, not in the top-level namespace.
    #[config(nest)]
    pub vault: VaultSettings,
    /// Monitor TUI settings (buffer limits, terminal scrollback, key
    /// bindings). These are personal preferences, so they are not in the
    /// per-project `airlock.toml`.
    #[config(nest)]
    pub monitor: MonitorSettings,
    /// Security settings that make the sandbox less isolated if they
    /// change. The defaults are strict.
    #[config(nest)]
    pub security: SecuritySettings,
    /// User pack settings: where the user packs are, and which packs the
    /// setup wizard selects at the start.
    #[config(nest)]
    pub packs: PackSettings,
    /// Approval settings: how airlock asks the user to approve requests
    /// from the sandbox.
    #[config(nest)]
    pub approvals: ApprovalSettings,
    /// Sandbox terminal settings, for example file drops.
    #[config(nest)]
    pub terminal: TerminalSettings,
    /// Airlock data directory: the database, the sandboxes and the image
    /// cache. `~` expands to the home directory. The default is
    /// `airlock` in the user data directory of the platform.
    pub data_dir: Option<String>,
    /// VM backend that runs the sandbox VM:
    ///  * `apple-virt` (default on macOS): the Apple Virtualization
    ///    framework
    ///  * `cloud-hypervisor` (default on Linux): Cloud Hypervisor and
    ///    virtiofsd
    ///  * `libkrun`: libkrun
    ///
    /// All values parse on all hosts. The sandbox start fails if the host
    /// cannot run the backend.
    #[config(default_t = Vmm::HOST_DEFAULT)]
    pub vmm: Vmm,
}

/// VM backend that runs the sandbox VM (`vmm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Vmm {
    /// Apple Virtualization framework (macOS).
    AppleVirt,
    /// Cloud Hypervisor with virtiofsd (Linux).
    CloudHypervisor,
    /// libkrun.
    Libkrun,
}

impl Vmm {
    /// Default backend of the host: `apple-virt` on macOS, else
    /// `cloud-hypervisor`.
    pub const HOST_DEFAULT: Self = if cfg!(target_os = "macos") {
        Self::AppleVirt
    } else {
        Self::CloudHypervisor
    };

    /// Get the setting value of the backend, for example `apple-virt`.
    pub fn name(self) -> &'static str {
        match self {
            Self::AppleVirt => "apple-virt",
            Self::CloudHypervisor => "cloud-hypervisor",
            Self::Libkrun => "libkrun",
        }
    }
}

impl std::fmt::Display for Vmm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl smart_config::de::WellKnown for Vmm {
    type Deserializer =
        smart_config::de::Serde<{ smart_config::metadata::BasicTypes::STRING.raw() }>;
    const DE: Self::Deserializer = smart_config::de::Serde;
}

/// Settings under the `[security]` table.
#[derive(Clone, Debug, Default, DescribeConfig, DeserializeConfig)]
pub struct SecuritySettings {
    /// Allow directory mounts (also the project) that contain the home
    /// directory or the airlock data directory. Such a mount gives the
    /// sandbox all secrets in it, for example SSH keys and the vault. The
    /// default (false) refuses to start the sandbox.
    #[config(default)]
    pub insecure_mounts: bool,
}

/// Settings under the `[approvals]` table.
#[derive(Clone, Debug, Default, DescribeConfig, DeserializeConfig)]
pub struct ApprovalSettings {
    /// Where airlock asks the user to approve requests from the sandbox,
    /// for example temporary network access:
    ///  * `system` (default): a desktop notification, and a window or a
    ///    system dialog of the host. The monitor TUI asks when the host
    ///    cannot show them.
    ///  * `monitor`: only the monitor TUI. No desktop notification and no
    ///    window or dialog of the host show. With no monitor TUI open, the
    ///    request is denied.
    ///  * `none`: nowhere. No desktop notification, no window or dialog of
    ///    the host and no monitor TUI dialog show. All requests are denied.
    #[config(default)]
    pub dialogs: ApprovalDialogs,
}

/// Where airlock asks the user to approve requests
/// (`approvals.dialogs`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalDialogs {
    /// The host desktop first, then the monitor TUI.
    #[default]
    System,
    /// Only the monitor TUI. No notification, window or dialog of the host.
    Monitor,
    /// Nowhere: deny all requests. No notification or dialog shows.
    None,
}

impl smart_config::de::WellKnown for ApprovalDialogs {
    type Deserializer =
        smart_config::de::Serde<{ smart_config::metadata::BasicTypes::STRING.raw() }>;
    const DE: Self::Deserializer = smart_config::de::Serde;
}

/// Settings under the `[packs]` table.
#[derive(Clone, Debug, Default, DescribeConfig, DeserializeConfig)]
pub struct PackSettings {
    /// Directories of the user packs (`~name` in the `[packs]` table of a
    /// config). Each sub-directory is one pack. `~` expands to the home
    /// directory. If not set, airlock uses `~/.airlock/packs` when it
    /// exists.
    pub dirs: Option<Vec<String>>,
    /// Pack ids that the setup wizard selects at the start, for example
    /// `["claude", "~my-tools"]`.
    #[config(default)]
    pub defaults: Vec<String>,
}

impl PackSettings {
    /// Get the user pack directories.
    /// Args:
    ///  - `home`: Home directory of the user, for `~`
    ///
    /// Returns:
    ///   Each directory with a flag that is true if the user set it in
    ///   `dirs`. If `dirs` is not set, only the default `~/.airlock/packs`
    ///   with the flag false. Error if a directory is not absolute after
    ///   the `~` expansion, or if its path does not resolve.
    pub fn user_dirs(&self, home: &VerifiedPath) -> Result<Vec<(VerifiedPath, bool)>> {
        let Some(dirs) = &self.dirs else {
            // The user airlock directory can be a link into a dotfiles repo.
            let dir = home
                .join_follow(".airlock", None)?
                .join_follow("packs", None)?;
            return Ok(vec![(dir, false)]);
        };
        dirs.iter()
            .map(|dir| {
                let dir = crate::util::expand_tilde(dir, home);
                if !dir.starts_with('/') {
                    bail!(messages::settings::pack_dir_not_absolute(&dir));
                }
                Ok((VerifiedPath::new_follow(dir, None)?, true))
            })
            .collect()
    }
}

/// Settings under the `[terminal]` table.
#[derive(Clone, Debug, Default, DescribeConfig, DeserializeConfig)]
pub struct TerminalSettings {
    /// Files that the user drops or pastes into a sandbox terminal.
    #[config(nest)]
    pub file_drop: FileDropSettings,
}

/// Settings under the `[terminal.file_drop]` table. A file drop copies a
/// host file into the sandbox and gives the sandbox the path of the copy.
#[derive(Clone, Debug, DescribeConfig, DeserializeConfig)]
pub struct FileDropSettings {
    /// Absolute glob patterns of the host files that a drop can copy, for
    /// example `~/Downloads/*`. `~` expands to the home directory. The
    /// default (empty) turns file drops off.
    #[config(default)]
    pub allow: Vec<String>,
    /// Also copy files in hidden paths, for example `~/.config/app.toml`.
    /// The default (false) refuses a path with a component that starts with
    /// `.`, because such paths often contain secrets.
    #[config(default)]
    pub allow_hidden: bool,
    /// Largest file that a drop copies.
    #[config(default_t = FileDropSettings::MAX_FILE_SIZE)]
    pub max_file_size: ByteSize,
    /// Total size of the copies in one sandbox run, for all sessions.
    #[config(default_t = FileDropSettings::MAX_TOTAL_SIZE)]
    pub max_total_size: ByteSize,
    /// Number of copies in one sandbox run, for all sessions.
    #[config(default_t = FileDropSettings::MAX_FILES)]
    pub max_files: usize,
}

impl FileDropSettings {
    const MAX_FILE_SIZE: ByteSize = ByteSize(32 << 20);
    const MAX_TOTAL_SIZE: ByteSize = ByteSize(256 << 20);
    const MAX_FILES: usize = 256;
}

impl Default for FileDropSettings {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            allow_hidden: false,
            max_file_size: Self::MAX_FILE_SIZE,
            max_total_size: Self::MAX_TOTAL_SIZE,
            max_files: Self::MAX_FILES,
        }
    }
}

/// Settings under the `[vault]` table.
#[derive(Clone, Debug, Default, DescribeConfig, DeserializeConfig)]
pub struct VaultSettings {
    /// Backend that stores user secrets and registry credentials:
    ///  * `keyring` (default): the OS keychain (macOS Keychain or Linux
    ///    Secret Service)
    ///  * `encrypted-file`: a JSON file encrypted with a passphrase
    ///  * `file`: a plaintext file with mode 0600
    ///  * `disabled`: no vault.
    #[config(default)]
    pub storage: VaultStorageType,
}

/// Settings under the `[monitor]` table.
#[derive(Clone, Debug, DescribeConfig, DeserializeConfig)]
pub struct MonitorSettings {
    /// Buffer limits and scrollback for the TUI.
    #[config(nest)]
    pub buffers: MonitorBuffers,
    /// Key bindings for each action. Action names are the kebab-case names
    /// in `airlock_monitor::keys::SPEC`. Each value is one key string
    /// (`back = "q"`) or an array (`cancel = ["esc", "x"]`). Actions that
    /// are not set keep their defaults.
    #[config(default)]
    pub keys: BTreeMap<String, KeyList>,
}

impl MonitorSettings {
    /// Build the TUI settings: buffer limits, scrollback, and the key
    /// bindings over the defaults.
    /// Returns:
    ///   The TUI settings, or error if a key binding is not valid. The error
    ///   lists all problems, one on each line.
    pub fn tui_settings(&self) -> Result<airlock_monitor::TuiSettings, String> {
        Ok(airlock_monitor::TuiSettings {
            max_http_requests: self.buffers.http,
            max_tcp_connections: self.buffers.tcp,
            scrollback: self.buffers.scrollback,
            keys: keys::into_bindings(&self.keys)?,
        })
    }
}

/// Settings under the `[monitor.buffers]` table. The defaults are the values
/// that were hard-coded in `airlock-monitor` before.
#[derive(Clone, Debug, DescribeConfig, DeserializeConfig)]
pub struct MonitorBuffers {
    /// Maximum number of HTTP request entries in the monitor buffer. At the
    /// limit, the oldest entries are dropped.
    #[config(default_t = 100)]
    pub http: usize,
    /// Maximum number of TCP connection entries in the monitor buffer. At
    /// the limit, the oldest entries are dropped.
    #[config(default_t = 100)]
    pub tcp: usize,
    /// Number of scrollback rows in the embedded vt100 terminal of the
    /// sandbox tab. More rows use more memory and let the user scroll back
    /// farther in the sandbox session.
    #[config(default_t = 1000)]
    pub scrollback: u16,
}

impl Settings {
    /// Get the airlock directory of the user (`~/.airlock`). It can be a
    /// link into a dotfiles repo.
    pub fn dir() -> Result<VerifiedPath> {
        let home =
            VerifiedPath::home_dir().map_err(|_| anyhow!(messages::settings::HOME_DIR_MISSING))?;
        Ok(home.join_follow(".airlock", None)?)
    }

    /// Get the airlock data directory: `data_dir` with `~` expanded, or
    /// `airlock` in the user data directory of the platform. The user can
    /// move the data directory with a link.
    pub fn data_dir(&self) -> Result<VerifiedPath> {
        let home =
            VerifiedPath::home_dir().map_err(|_| anyhow!(messages::settings::HOME_DIR_MISSING))?;
        if let Some(dir) = &self.data_dir {
            let dir = crate::util::expand_tilde(dir, &home);
            if !dir.starts_with('/') {
                bail!(messages::settings::data_dir_not_absolute(&dir));
            }
            return Ok(VerifiedPath::new_follow(dir, None)?);
        }
        crate::cache::default_data_dir()
    }

    /// Get the display path of the TOML settings file. For error messages
    /// that tell the user to create or edit the file.
    pub fn expected_path() -> &'static str {
        "~/.airlock/settings.toml"
    }

    /// Load the settings from the user's airlock directory `~/.airlock`
    /// (see [`Self::load_from`]).
    pub fn load() -> Result<Self> {
        Self::load_from(&Self::dir()?)
    }

    /// Load the settings from the first `settings.*` file in the airlock
    /// directory `dir` (`~/.airlock`, see [`Self::dir`]).
    /// Returns:
    ///   The settings, or the defaults if no file exists. Error if the file
    ///   is malformed, so the user does not get defaults without notice.
    pub fn load_from(dir: &VerifiedPath) -> Result<Self> {
        // Same extension order (TOML, JSON, YAML) as the project config
        // loader. If there are multiple files, TOML wins. Thus a stray
        // `settings.json` cannot hide the user's primary `settings.toml`.
        for ext in EXTENSIONS {
            let name = format!("settings.{ext}");
            let path = dir.given().join(&name).display().to_string();
            // The settings can be a link into a dotfiles repo.
            let content = match dir
                .join_follow(&name, None)
                .and_then(|verified| verified.read_to_string())
            {
                Ok(content) => content,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(anyhow::Error::from(e)
                        .context(messages::settings::read_settings_file(&path)));
                }
            };
            let value = parse_file(&path, &content)?;
            return parse_settings(value)
                .with_context(|| messages::settings::load_settings_file(&path));
        }
        // No file: still parse an empty source with smart-config, so the
        // per-field `default_t` annotations apply. This is important for the
        // `[monitor.buffers]` defaults, which `derive(Default)` would make 0.
        parse_settings(serde_json::Value::Object(serde_json::Map::new()))
    }
}

/// Parse the settings from the parsed file (as a JSON object) with
/// smart-config. Uses the same pipeline as the project config loader.
/// Returns:
///   The settings, or a structured parse error for type mismatches.
fn parse_settings(value: serde_json::Value) -> Result<Settings> {
    let serde_json::Value::Object(map) = value else {
        bail!(messages::settings::SETTINGS_NOT_TABLE);
    };
    let schema = ConfigSchema::new(&Settings::DESCRIPTION, "");
    let source = Json::new("settings", map);
    let repo = ConfigRepository::new(&schema).with(source);
    let parser = repo.single::<Settings>()?;
    parser
        .parse()
        .map_err(|errors| anyhow!(format_error(messages::settings::INVALID_SETTINGS, errors)))
}

#[cfg(test)]
mod tests {
    //! Tests for the load of the user settings file.

    use super::*;
    use crate::test_cfg::oci::verified_dir;
    use crate::test_cfg::temp_dir;

    /// Test that the settings come from the first file in the order TOML,
    /// JSON, YAML, and that the defaults apply when there is no file.
    ///   1. Load from a missing directory and check the defaults
    ///   2. Add a YAML file and check that it loads
    ///   3. Add a JSON file and check that it wins over the YAML file
    ///   4. Add a TOML file and check that it wins, and that the fields it
    ///      does not set keep their defaults
    #[test]
    fn settings_load_from_first_file_by_format_or_defaults() {
        let dir = temp_dir();
        let missing = verified_dir(dir.path()).join("missing").unwrap();
        let s = Settings::load_from(&missing).unwrap();
        assert_eq!(s.vault.storage, VaultStorageType::Keyring);
        assert_eq!(s.monitor.buffers.http, 100);
        assert_eq!(s.monitor.buffers.scrollback, 1000);
        assert!(!s.security.insecure_mounts);
        assert_eq!(s.approvals.dialogs, ApprovalDialogs::System);
        assert_eq!(s.data_dir, None);
        assert_eq!(s.vmm, Vmm::HOST_DEFAULT);

        std::fs::write(
            dir.path().join("settings.yml"),
            "vault:\n  storage: disabled\n",
        )
        .unwrap();
        let s = Settings::load_from(&verified_dir(dir.path())).unwrap();
        assert_eq!(s.vault.storage, VaultStorageType::Disabled);

        std::fs::write(
            dir.path().join("settings.json"),
            r#"{"vault": {"storage": "keyring"}}"#,
        )
        .unwrap();
        let s = Settings::load_from(&verified_dir(dir.path())).unwrap();
        assert_eq!(s.vault.storage, VaultStorageType::Keyring);

        std::fs::write(
            dir.path().join("settings.toml"),
            "vault.storage = \"file\"\n\
             data_dir = \"~/airlock-data\"\n\
             vmm = \"libkrun\"\n\
             [monitor.buffers]\nhttp = 5\n\
             [security]\ninsecure_mounts = true\n\
             [approvals]\ndialogs = \"monitor\"\n",
        )
        .unwrap();
        let s = Settings::load_from(&verified_dir(dir.path())).unwrap();
        assert_eq!(s.vault.storage, VaultStorageType::File);
        assert_eq!(s.approvals.dialogs, ApprovalDialogs::Monitor);
        assert_eq!(s.vmm, Vmm::Libkrun);
        assert_eq!(s.monitor.buffers.http, 5);
        assert_eq!(s.monitor.buffers.tcp, 100);
        assert!(s.security.insecure_mounts);
        assert_eq!(s.data_dir.as_deref(), Some("~/airlock-data"));
    }

    /// Test that a settings file with bad syntax or a bad value fails the
    /// load, so that the user does not get the defaults without notice.
    ///   1. Write a file with bad TOML, then a file with an unknown value
    ///   2. Check that each load fails with the file name in the error
    #[test]
    fn malformed_or_invalid_settings_file_fails_load() {
        for content in [
            "not valid = toml =",
            "vault.storage = \"typo\"\n",
            "security.insecure_mounts = \"typo\"\n",
            "approvals.dialogs = \"typo\"\n",
            "vmm = \"typo\"\n",
        ] {
            let dir = temp_dir();
            std::fs::write(dir.path().join("settings.toml"), content).unwrap();
            let err = format!(
                "{:#}",
                Settings::load_from(&verified_dir(dir.path())).unwrap_err()
            );
            assert!(err.contains("settings.toml"), "{err}");
        }
    }

    /// Test that an old settings file with the removed
    /// `security.sandbox_type` key still loads. Older versions wrote this
    /// key, and the start must not fail for it.
    ///   1. Write a file with `security.sandbox_type` and one other key
    ///   2. Check that the load succeeds and the other key applies
    #[test]
    fn old_settings_with_sandbox_type_loads() {
        let dir = temp_dir();
        std::fs::write(
            dir.path().join("settings.toml"),
            "[security]\nsandbox_type = \"project-owned\"\ninsecure_mounts = true\n",
        )
        .unwrap();
        let s = Settings::load_from(&verified_dir(dir.path())).unwrap();
        assert!(s.security.insecure_mounts);
    }
}
