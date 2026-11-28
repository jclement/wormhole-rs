//! Child processes for the Python interop tests, reaped *with their descendants*.
//!
//! `uvx` does not exec the tool it resolves: it stays as the parent of `twistd` or `python`.
//! Killing just the `uvx` child (what `Child::kill` does) orphaned those grandchildren, and a
//! night of interop runs left ~80 `twistd` relays behind (polish item P2). So every child
//! started here leads a new process group, and dropping the [`Reaper`] signals the whole
//! group: SIGTERM, a short grace period, then SIGKILL. Signals are sent with kill(1) rather
//! than a libc binding, so no unsafe code is needed.

#![allow(dead_code)]

use std::process::{Child, Command};
use std::time::{Duration, Instant};

/// How long the group gets to exit after SIGTERM before SIGKILL.
const GRACE: Duration = Duration::from_secs(3);

/// Makes `command`'s child lead its own process group (Unix), so [`Reaper`] can signal it
/// together with everything it starts.
pub fn own_group(command: &mut Command) -> &mut Command {
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(command, 0);
    command
}

/// Owns a child started with [`own_group`]; dropping it kills the child's whole group.
pub struct Reaper(pub Child);

impl Reaper {
    /// Spawns `command` in its own process group.
    pub fn spawn(command: &mut Command) -> std::io::Result<Reaper> {
        own_group(command).spawn().map(Reaper)
    }
}

impl Drop for Reaper {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            // The group id is the leader's pid. Signal the group even if the leader has
            // already exited: its descendants may still be running.
            let group = format!("-{}", self.0.id());
            let signal = |name: &str| {
                let _ = Command::new("kill")
                    .args([name, "--", &group])
                    .stderr(std::process::Stdio::null())
                    .status();
            };
            signal("-TERM");
            let deadline = Instant::now() + GRACE;
            while Instant::now() < deadline && group_alive(&group) {
                std::thread::sleep(Duration::from_millis(50));
            }
            signal("-KILL");
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Whether any process in the group is still alive (`kill -0` succeeds).
#[cfg(unix)]
fn group_alive(group: &str) -> bool {
    Command::new("kill")
        .args(["-0", "--", group])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}
