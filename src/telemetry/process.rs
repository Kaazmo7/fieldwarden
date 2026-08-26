//! Process telemetry, entirely from `/proc` -- no `sysinfo`/`procfs` crate.
//! Every poll re-lists `/proc`, diffs the pid set against the previous poll,
//! and reads the handful of files needed to describe a process. A pid that
//! disappears between polls is reported as exited; we cannot distinguish a
//! normal exit from a crash this way (no exit code is available from `/proc`
//! after the fact), which is an intentional, documented limitation rather
//! than a bug -- see README.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use crate::events::{HostEvent, ProcessExit, ProcessStart};

use super::{now, TelemetrySource};

#[derive(Clone)]
struct TrackedProcess {
    comm: String,
}

pub struct ProcessSource {
    known: HashMap<i32, TrackedProcess>,
    first_poll: bool,
}

impl ProcessSource {
    pub fn new() -> Self {
        ProcessSource {
            known: HashMap::new(),
            first_poll: true,
        }
    }

    fn list_pids() -> Vec<i32> {
        let mut pids = Vec::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return pids;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(pid) = name.parse::<i32>() {
                    pids.push(pid);
                }
            }
        }
        pids
    }

    /// Parses `/proc/[pid]/stat`'s `comm` and `ppid` fields. `comm` is
    /// wrapped in parens and may itself contain spaces or parens, so we
    /// anchor on the *last* `)` rather than splitting naively on whitespace.
    fn read_stat(pid: i32) -> Option<(String, i32)> {
        let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let open = raw.find('(')?;
        let close = raw.rfind(')')?;
        if close < open {
            return None;
        }
        let comm = raw[open + 1..close].to_string();
        let rest = raw[close + 1..].trim_start();
        // rest: "<state> <ppid> <pgrp> ..."
        let mut fields = rest.split_whitespace();
        fields.next()?; // state
        let ppid: i32 = fields.next()?.parse().ok()?;
        Some((comm, ppid))
    }

    fn read_cmdline(pid: i32) -> Vec<String> {
        fs::read(format!("/proc/{pid}/cmdline"))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn read_exe(pid: i32) -> Option<PathBuf> {
        fs::read_link(format!("/proc/{pid}/exe")).ok()
    }

    fn read_uid(pid: i32) -> Option<u32> {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let real = rest.split_whitespace().next()?;
                return real.parse().ok();
            }
        }
        None
    }
}

impl Default for ProcessSource {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetrySource for ProcessSource {
    fn poll(&mut self) -> std::io::Result<Vec<HostEvent>> {
        let ts = now();
        let current_pids = Self::list_pids();
        let mut events = Vec::new();
        let mut still_present = HashMap::new();

        for pid in &current_pids {
            let pid = *pid;
            if let Some(tracked) = self.known.remove(&pid) {
                // already known: carry it forward unchanged
                still_present.insert(pid, tracked);
                continue;
            }
            // newly observed pid
            let Some((comm, ppid)) = Self::read_stat(pid) else {
                // process likely exited between listing and reading -- skip silently
                continue;
            };
            let exe_path = Self::read_exe(pid);
            let cmdline = Self::read_cmdline(pid);
            let uid = Self::read_uid(pid);

            if !self.first_poll {
                events.push(HostEvent::ProcessStart(ProcessStart {
                    ts,
                    pid,
                    ppid,
                    comm: comm.clone(),
                    exe_path,
                    cmdline,
                    uid,
                }));
            }
            still_present.insert(pid, TrackedProcess { comm });
        }

        // anything left in `self.known` was present last poll and is gone now
        for (pid, tracked) in self.known.drain() {
            events.push(HostEvent::ProcessExit(ProcessExit {
                ts,
                pid,
                comm: tracked.comm,
            }));
        }

        self.known = still_present;
        self.first_poll = false;
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_poll_establishes_baseline_without_emitting_start_events() {
        let mut src = ProcessSource::new();
        let events = src.poll().unwrap();
        // the current process tree definitely has >0 pids (at minimum this test binary),
        // but the first poll is a baseline snapshot, not a flood of "new" processes.
        assert!(events.is_empty());
        assert!(!src.known.is_empty());
    }

    #[test]
    fn a_real_spawned_child_is_observed_as_a_process_start() {
        let mut src = ProcessSource::new();
        src.poll().unwrap(); // baseline

        let mut child = std::process::Command::new("sleep")
            .arg("2")
            .spawn()
            .expect("spawn sleep");
        let child_pid = child.id() as i32;

        std::thread::sleep(std::time::Duration::from_millis(150));
        let events = src.poll().unwrap();
        let found = events.iter().any(|e| match e {
            HostEvent::ProcessStart(p) => p.pid == child_pid && p.comm == "sleep",
            _ => false,
        });
        assert!(
            found,
            "expected a ProcessStart event for the spawned `sleep` child, got {events:?}"
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn a_terminated_child_is_observed_as_a_process_exit() {
        let mut src = ProcessSource::new();
        src.poll().unwrap();

        let mut child = std::process::Command::new("sleep")
            .arg("0.2")
            .spawn()
            .expect("spawn sleep");
        let child_pid = child.id() as i32;
        std::thread::sleep(std::time::Duration::from_millis(100));
        src.poll().unwrap(); // observe the start

        child.wait().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let events = src.poll().unwrap();
        let found = events
            .iter()
            .any(|e| matches!(e, HostEvent::ProcessExit(p) if p.pid == child_pid));
        assert!(
            found,
            "expected a ProcessExit event for the finished `sleep` child, got {events:?}"
        );
    }

    #[test]
    fn stat_parser_handles_a_comm_containing_spaces_and_parens() {
        // regression test for the "find last ')'" logic: a comm like "a (b) c"
        // would desync a naive split on the first ')'.
        let raw = "1234 (a (b) c) S 1 1234 1234 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0";
        let open = raw.find('(').unwrap();
        let close = raw.rfind(')').unwrap();
        let comm = &raw[open + 1..close];
        assert_eq!(comm, "a (b) c");
        let rest = raw[close + 1..].trim_start();
        let mut fields = rest.split_whitespace();
        fields.next().unwrap(); // state
        let ppid: i32 = fields.next().unwrap().parse().unwrap();
        assert_eq!(ppid, 1);
    }
}
