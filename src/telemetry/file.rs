//! File telemetry via raw Linux inotify (through `nix::sys::inotify`'s safe
//! wrapper -- no filesystem-watcher crate). Watches a fixed set of
//! directories non-recursively; a new subdirectory appearing under a watched
//! directory is not automatically picked up (see README limitations).
//!
//! Linux inotify does not tell you *which process* touched a file -- that
//! needs fanotify with `FAN_REPORT_PID` (Linux 5.15+, needs `CAP_SYS_ADMIN`)
//! or an LSM/eBPF hook. `correlate_pid_by_open_fd` is a best-effort,
//! deliberately-labelled-racy substitute: at the moment we observe a file
//! event, scan every currently-running process's `/proc/[pid]/fd` for a
//! symlink that resolves to the touched path. A process that opened, wrote,
//! and closed the file entirely between inotify's edge and our scan will not
//! be caught -- which is exactly the kind of gap a from-scratch project
//! should say out loud rather than paper over.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify, WatchDescriptor};

use crate::events::{FileEvent, FileEventKind, HostEvent};

use super::{now, TelemetrySource};

pub struct FileSource {
    inotify: Inotify,
    watch_dirs: HashMap<WatchDescriptor, PathBuf>, // watch descriptor -> directory
}

impl FileSource {
    /// Watches every directory in `dirs` (non-recursively) for creates,
    /// completed writes (IN_CLOSE_WRITE, not every buffer flush), and
    /// deletes.
    pub fn new(dirs: &[PathBuf]) -> nix::Result<Self> {
        let inotify = Inotify::init(InitFlags::IN_NONBLOCK)?;
        let mut watch_dirs = HashMap::new();
        for dir in dirs {
            let wd = inotify.add_watch(
                dir,
                AddWatchFlags::IN_CREATE | AddWatchFlags::IN_CLOSE_WRITE | AddWatchFlags::IN_DELETE,
            )?;
            watch_dirs.insert(wd, dir.clone());
        }
        Ok(FileSource {
            inotify,
            watch_dirs,
        })
    }
}

impl TelemetrySource for FileSource {
    fn poll(&mut self) -> std::io::Result<Vec<HostEvent>> {
        let ts = now();
        let raw_events = match self.inotify.read_events() {
            Ok(events) => events,
            // IN_NONBLOCK with nothing queued -- not an error, just "nothing this tick"
            Err(nix::errno::Errno::EAGAIN) => return Ok(Vec::new()),
            Err(e) => return Err(std::io::Error::from(e)),
        };

        let mut events = Vec::new();
        for raw in raw_events {
            let Some(dir) = self.watch_dirs.get(&raw.wd) else {
                continue;
            };
            let Some(name) = raw.name else { continue };
            let path = dir.join(name);
            let pid = correlate_pid_by_open_fd(&path);

            let kind = if raw
                .mask
                .contains(nix::sys::inotify::AddWatchFlags::IN_CREATE)
            {
                Some(FileEventKind::Create)
            } else if raw
                .mask
                .contains(nix::sys::inotify::AddWatchFlags::IN_CLOSE_WRITE)
            {
                Some(FileEventKind::Write)
            } else if raw
                .mask
                .contains(nix::sys::inotify::AddWatchFlags::IN_DELETE)
            {
                Some(FileEventKind::Delete)
            } else {
                None
            };

            let event = FileEvent { ts, path, pid };
            match kind {
                Some(FileEventKind::Create) => events.push(HostEvent::FileCreate(event)),
                Some(FileEventKind::Write) => events.push(HostEvent::FileWrite(event)),
                Some(FileEventKind::Delete) => events.push(HostEvent::FileDelete(event)),
                None => {}
            }
        }
        Ok(events)
    }
}

/// Best-effort: does any live process currently have `path` open? Scans
/// `/proc/*/fd/*` symlinks. Racy by nature (see module docs) -- a hit is good
/// evidence, a miss is not proof of absence.
pub fn correlate_pid_by_open_fd(path: &Path) -> Option<i32> {
    let target = fs::canonicalize(path).ok()?;
    let proc_entries = fs::read_dir("/proc").ok()?;
    for entry in proc_entries.flatten() {
        let Some(pid_str) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<i32>() else {
            continue;
        };
        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(resolved) = fs::read_link(fd.path()) {
                if resolved == target {
                    return Some(pid);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;

    fn temp_dir() -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "fieldwarden-file-test-{}-{}",
            std::process::id(),
            unique()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn unique() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64
    }

    #[test]
    fn a_real_file_create_and_write_are_observed() {
        let dir = temp_dir();
        let mut src = FileSource::new(std::slice::from_ref(&dir)).unwrap();
        // inotify may need a moment to register before events land reliably
        std::thread::sleep(std::time::Duration::from_millis(20));

        let path = dir.join("plc_program.st");
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(b"(* hello *)\n").unwrap();
        } // drop closes the fd, triggering IN_CLOSE_WRITE

        std::thread::sleep(std::time::Duration::from_millis(50));
        let events = src.poll().unwrap();

        let saw_create = events
            .iter()
            .any(|e| matches!(e, HostEvent::FileCreate(f) if f.path == path));
        let saw_write = events
            .iter()
            .any(|e| matches!(e, HostEvent::FileWrite(f) if f.path == path));
        assert!(
            saw_create,
            "expected a FileCreate event for {path:?}, got {events:?}"
        );
        assert!(
            saw_write,
            "expected a FileWrite (IN_CLOSE_WRITE) event for {path:?}, got {events:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_real_file_delete_is_observed() {
        let dir = temp_dir();
        let path = dir.join("to_delete.txt");
        fs::write(&path, b"x").unwrap();

        let mut src = FileSource::new(std::slice::from_ref(&dir)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));

        fs::remove_file(&path).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let events = src.poll().unwrap();

        let saw_delete = events
            .iter()
            .any(|e| matches!(e, HostEvent::FileDelete(f) if f.path == path));
        assert!(
            saw_delete,
            "expected a FileDelete event for {path:?}, got {events:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pid_correlation_finds_a_process_with_the_file_genuinely_open() {
        let dir = temp_dir();
        let path = dir.join("held_open.txt");
        fs::write(&path, b"x").unwrap();

        // hold the file open in *this* process so its own pid shows up under
        // /proc/self/fd -- a real, not simulated, open file descriptor.
        let _handle = File::open(&path).unwrap();
        let found = correlate_pid_by_open_fd(&path);
        assert_eq!(found, Some(std::process::id() as i32));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pid_correlation_returns_none_for_a_file_nothing_has_open() {
        let dir = temp_dir();
        let path = dir.join("untouched.txt");
        fs::write(&path, b"x").unwrap();
        assert_eq!(correlate_pid_by_open_fd(&path), None);
        let _ = fs::remove_dir_all(&dir);
    }
}
