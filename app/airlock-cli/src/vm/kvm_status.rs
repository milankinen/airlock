//! KVM access check.
//!
//! Checks if the current user can use the KVM device and tells the reason
//! when not.

use crate::messages;
use crate::util::VerifiedPath;

/// Result of the KVM access check.
pub enum KvmStatus {
    /// `/dev/kvm` can be opened for read and write.
    Available,
    /// `/dev/kvm` does not exist.
    NotFound,
    /// The user has no permission to open `/dev/kvm`.
    NoPermission,
    /// `/dev/kvm` cannot be opened for a different reason.
    Unavailable(std::io::Error),
}

/// Check if the current user can use `/dev/kvm`.
pub fn kvm_status() -> KvmStatus {
    kvm_status_at("/dev/kvm")
}

/// Check if the current user can open the KVM device at `path`.
fn kvm_status_at(path: impl AsRef<std::ffi::OsStr>) -> KvmStatus {
    // On some systems the device is a symlink.
    let opened = VerifiedPath::new_follow(path.as_ref(), None).and_then(|path| {
        // Open instead of reading mode bits, so ACLs apply.
        path.open_with(std::fs::OpenOptions::new().read(true).write(true))
    });
    match opened {
        Ok(_) => KvmStatus::Available,
        Err(err) => match err.kind() {
            std::io::ErrorKind::NotFound => KvmStatus::NotFound,
            std::io::ErrorKind::PermissionDenied => KvmStatus::NoPermission,
            _ => KvmStatus::Unavailable(err),
        },
    }
}

/// Check that KVM is available.
/// Returns:
///   Error with the reason and a hint if the user cannot use KVM.
pub fn check_kvm() -> anyhow::Result<()> {
    match kvm_status() {
        KvmStatus::Available => Ok(()),
        KvmStatus::NotFound => {
            Err(anyhow::anyhow!(messages::vm::KVM_ENABLE_HINT).context(messages::vm::KVM_NOT_FOUND))
        }
        KvmStatus::NoPermission => Err(anyhow::anyhow!(messages::vm::KVM_PERMISSION_HINT)
            .context(messages::vm::KVM_NO_PERMISSION)),
        KvmStatus::Unavailable(err) => Err(anyhow::anyhow!(messages::vm::kvm_open_failed(err))),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::{KvmStatus, kvm_status_at};
    use crate::test_cfg::temp_dir;

    /// Test that the KVM status follows the result of opening the device, so
    /// the user gets the correct reason.
    ///   1. Check that a missing device gives "not found"
    ///   2. Create the device file and check that it gives "available"
    ///   3. Make the file read-only, then write-only, and check "no permission"
    ///   4. Check that a directory gives "unavailable"
    #[test]
    fn kvm_device_status_follows_what_opening_it_reports() {
        let dir = temp_dir();
        let path = dir.path().join("kvm");
        assert!(matches!(kvm_status_at(&path), KvmStatus::NotFound));

        std::fs::write(&path, b"").unwrap();
        assert!(matches!(kvm_status_at(&path), KvmStatus::Available));

        // Root can open any mode.
        if unsafe { libc::geteuid() } != 0 {
            for mode in [0o400, 0o200] {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
                assert!(matches!(kvm_status_at(&path), KvmStatus::NoPermission));
            }
        }

        // A directory cannot open read-write.
        assert!(matches!(
            kvm_status_at(dir.path()),
            KvmStatus::Unavailable(_)
        ));
    }
}
