//! Tests only: write a stand-in executable and make sure it can be run.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Writes `body` to `path`, makes it executable, then runs it once with `warm_args`, its output discarded, before a
/// test relies on it.
///
/// The run is what makes the script safe to use:
/// - On Linux, a test running in parallel can fork while the write's file handle is still open. Its child holds that
///   handle until it execs, and until then running the script fails with "Text file busy" (ETXTBSY). The handle
///   refers to the file, not its name, so writing to another name and renaming does not avoid it; the run is retried
///   until the handle is gone.
/// - On macOS, a new executable is checked on its first run, which under a parallel test load can outlast a short
///   timeout in the test itself.
pub(crate) fn write_script(path: &Path, body: &str, warm_args: &[&str]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    warm(path, warm_args);
}

/// Runs `path` once with `args`, its output discarded, retrying while it is busy (see `write_script`).
pub(crate) fn warm(path: &Path, args: &[&str]) {
    let mut tries = 0;
    loop {
        match Command::new(path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) => {
                assert!(status.success(), "{} warm run: {status}", path.display());
                return;
            }
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 100 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("{}: {e}", path.display()),
        }
    }
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod tests {
    use super::*;

    /// A script still open for writing can't be run until the handle closes; `warm` waits for that rather than
    /// failing. The wait is the control: had the first run not been refused as busy, it would return at once.
    #[test]
    fn a_script_still_open_for_writing_is_run_once_the_handle_closes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("s");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let handle = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .unwrap();
        let busy = Command::new(&script).status().unwrap_err();
        assert_eq!(busy.kind(), std::io::ErrorKind::ExecutableFileBusy);
        let started = std::time::Instant::now();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(handle);
        });
        warm(&script, &[]);
        assert!(
            started.elapsed() >= Duration::from_millis(150),
            "{:?}",
            started.elapsed()
        );
        closer.join().unwrap();
    }
}
