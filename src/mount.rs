//! Helpers for `mount(2)` operations inside a new mount namespace.

use std::path::Path;

use nix::mount::{self, MsFlags};
use tracing::debug;

/// Make all mounts in the current namespace private so they do not propagate.
///
/// Should be called immediately after entering a new mount namespace.
///
/// # Errors
///
/// Returns an [`nix::errno::Errno`] if the `mount(2)` syscall fails.
pub fn init_namespace() -> Result<(), nix::errno::Errno> {
    mount::mount(
        Some(""),
        "/",
        Some(""),
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        Some(""),
    )?;
    debug!("mounted / with MS_PRIVATE");
    Ok(())
}

/// Mount `procfs` at `path`.
///
/// Required when the child enters a `CLONE_NEWPID` namespace so that
/// `/proc` reflects the new PID numbering.
///
/// # Errors
///
/// Returns an [`nix::errno::Errno`] if the `mount(2)` syscall fails.
#[allow(dead_code)]
pub fn procfs(path: &Path) -> Result<(), nix::errno::Errno> {
    mount::mount(Some("proc"), path, Some("proc"), MsFlags::empty(), Some(""))?;
    debug!("mounted procfs at {path:?}");
    Ok(())
}

/// Create a bind mount from `src` to `dst`.
///
/// # Errors
///
/// Returns an [`nix::errno::Errno`] if the `mount(2)` syscall fails.
pub fn bind(src: &Path, dst: &Path) -> Result<(), nix::errno::Errno> {
    mount::mount(Some(src), dst, Some(""), MsFlags::MS_BIND, Some(""))?;
    debug!("bind mounted {src:?} -> {dst:?}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sched::CloneFlags;
    use nix::sys::wait::{waitpid, WaitStatus};
    use nix::unistd::{Gid, Uid};

    /// T-31: verify that `init_namespace()` makes the root mount private.
    ///
    /// Runs inside a disposable user+mount namespace so the host is unaffected.
    #[test]
    #[ignore = "requires unprivileged user namespaces (CLONE_NEWUSER); run with --ignored on a host that permits them"]
    fn test_mount_namespace_private() {
        let uid = Uid::current();
        let gid = Gid::current();
        let mut stack = vec![0u8; 1024 * 1024];

        // Clone child into fresh user + mount namespace.
        let child_pid = unsafe {
            nix::sched::clone(
                Box::new(move || {
                    // Establish a 1-to-1 uid/gid mapping so the child is uid 0
                    // inside the new user namespace (required for mount syscalls).
                    if std::fs::write("/proc/self/setgroups", "deny\n").is_err()
                        || std::fs::write("/proc/self/uid_map", format!("0 {uid} 1\n")).is_err()
                        || std::fs::write("/proc/self/gid_map", format!("0 {gid} 1\n")).is_err()
                    {
                        return 1;
                    }

                    if init_namespace().is_err() {
                        eprintln!("init_namespace failed");
                        return 1;
                    }

                    // After MS_PRIVATE, the root mount must not have a "shared:" tag.
                    let info = match std::fs::read_to_string("/proc/self/mountinfo") {
                        Ok(s) => s,
                        Err(_) => return 1,
                    };
                    let root_still_shared = info.lines().any(|line| {
                        // mountinfo field 5 (0-indexed) is the mountpoint.
                        let cols: Vec<&str> = line.split_whitespace().collect();
                        cols.get(4) == Some(&"/") && line.contains("shared:")
                    });
                    if root_still_shared {
                        eprintln!("root mount is still shared after init_namespace");
                        return 1;
                    }
                    0
                }),
                &mut stack,
                CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS,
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
