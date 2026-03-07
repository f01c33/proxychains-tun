//! Helpers for `user_namespaces(7)`.
//!
//! All functions write to `/proc/self/…` and therefore require a working
//! procfs at `/proc` (guaranteed on any standard Linux system).

use std::{
    fs::File,
    io::{self, Write},
};

use nix::unistd::{Gid, Uid};
use tracing::debug;

/// Write a 1-to-1 UID mapping into the current user namespace.
///
/// May only be called once per user namespace.
///
/// # Errors
///
/// Returns an [`io::Error`] if the write to `/proc/self/uid_map` fails.
pub fn uid_map(inner: Uid, outer: Uid) -> Result<(), io::Error> {
    let mut f = File::create("/proc/self/uid_map")?;
    f.write_all(format!("\t{inner}\t{outer}\t1\n").as_bytes())?;
    debug!("mapped UID {inner} → {outer}");
    Ok(())
}

/// Write a 1-to-1 GID mapping into the current user namespace.
///
/// May only be called once per user namespace.
///
/// # Errors
///
/// Returns an [`io::Error`] if the write to `/proc/self/gid_map` fails.
pub fn gid_map(inner: Gid, outer: Gid) -> Result<(), io::Error> {
    let mut f = File::create("/proc/self/gid_map")?;
    f.write_all(format!("\t{inner}\t{outer}\t1\n").as_bytes())?;
    debug!("mapped GID {inner} → {outer}");
    Ok(())
}

/// Enable or disable `setgroups(2)` in the current user namespace.
///
/// Must be called before writing `gid_map` when unprivileged (kernel requirement).
///
/// # Errors
///
/// Returns an [`io::Error`] if the write to `/proc/self/setgroups` fails.
pub fn setgroups(allow: bool) -> Result<(), io::Error> {
    let value = if allow {
        b"allow\n" as &[u8]
    } else {
        b"deny\n"
    };
    let mut f = File::create("/proc/self/setgroups")?;
    f.write_all(value)?;
    debug!("setgroups(allow={allow})");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sched::CloneFlags;
    use nix::sys::wait::{waitpid, WaitStatus};

    /// T-34: uid_map and gid_map write correct mappings inside a user namespace.
    ///
    /// Spawns a child in a fresh user namespace, calls the helpers, then reads
    /// back `/proc/self/uid_map` to verify the mapping was written correctly.
    #[test]
    #[ignore = "requires unprivileged user namespaces (CLONE_NEWUSER); run with --ignored on a host that permits them"]
    fn test_uid_gid_mapping() {
        let outer_uid = Uid::current();
        let outer_gid = Gid::current();
        let mut stack = vec![0u8; 1024 * 1024];

        let child_pid = unsafe {
            nix::sched::clone(
                Box::new(move || {
                    // Write uid/gid maps via our helpers.
                    // setgroups must be denied before gid_map for unprivileged processes.
                    if setgroups(false).is_err() {
                        eprintln!("setgroups(false) failed");
                        return 1;
                    }
                    if uid_map(Uid::from_raw(0), outer_uid).is_err() {
                        eprintln!("uid_map failed");
                        return 1;
                    }
                    if gid_map(Gid::from_raw(0), outer_gid).is_err() {
                        eprintln!("gid_map failed");
                        return 1;
                    }

                    // Read back and verify the uid_map contains the mapping.
                    let content = std::fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
                    if content.is_empty() {
                        eprintln!("uid_map file is empty");
                        return 1;
                    }
                    // The mapping "inner outer count" should appear in the file.
                    let expected_outer = outer_uid.as_raw().to_string();
                    if !content.contains(&expected_outer) {
                        eprintln!("outer uid {expected_outer} not found in uid_map: {content:?}");
                        return 1;
                    }
                    0
                }),
                &mut stack,
                CloneFlags::CLONE_NEWUSER,
                Some(nix::libc::SIGCHLD),
            )
            .expect("clone(2) failed")
        };

        match waitpid(child_pid, None).unwrap() {
            WaitStatus::Exited(_, 0) => {}
            other => panic!("child failed: {other:?}"),
        }
    }
}
