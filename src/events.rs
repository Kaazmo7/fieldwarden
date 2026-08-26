//! The normalized host telemetry model. Every telemetry source (process, file,
//! network) emits `HostEvent`s into one flat timeline; detectors only ever see
//! `HostEvent`s, never raw /proc text or inotify masks. Mirrors the
//! normalize-once architecture of NetSentry-IDS's `PacketRecord` and
//! ModbusGuard's `ModbusEvent`: independently unit-testable detectors, no
//! telemetry-source types leaking into detection logic.

use std::net::SocketAddr;
use std::path::PathBuf;

pub type Timestamp = f64; // seconds since UNIX_EPOCH, as f64 for sub-second resolution

#[derive(Debug, Clone, PartialEq)]
pub enum HostEvent {
    ProcessStart(ProcessStart),
    ProcessExit(ProcessExit),
    FileWrite(FileEvent),
    FileCreate(FileEvent),
    FileDelete(FileEvent),
    NetworkConnect(NetworkEvent),
}

impl HostEvent {
    pub fn ts(&self) -> Timestamp {
        match self {
            HostEvent::ProcessStart(e) => e.ts,
            HostEvent::ProcessExit(e) => e.ts,
            HostEvent::FileWrite(e) | HostEvent::FileCreate(e) | HostEvent::FileDelete(e) => e.ts,
            HostEvent::NetworkConnect(e) => e.ts,
        }
    }
}

/// A process was observed to exist that wasn't in the previous /proc poll.
/// `exe_path` and `uid` are best-effort: reading another user's
/// /proc/[pid]/exe or a process that has already exited between the poll's
/// directory listing and our read of it can both fail, and we surface that as
/// `None` rather than dropping the event -- a partially-observed process
/// start is still evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessStart {
    pub ts: Timestamp,
    pub pid: i32,
    pub ppid: i32,
    /// short process name from /proc/[pid]/stat's comm field (always available, kernel-truncated to 15 bytes)
    pub comm: String,
    /// resolved target of /proc/[pid]/exe, when readable
    pub exe_path: Option<PathBuf>,
    /// full argv from /proc/[pid]/cmdline, when readable
    pub cmdline: Vec<String>,
    pub uid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessExit {
    pub ts: Timestamp,
    pub pid: i32,
    /// comm of the exited process, carried over from when we first saw it start
    /// (by the time a process disappears from /proc there is nothing left to read)
    pub comm: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileEventKind {
    Create,
    Write,
    Delete,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FileEvent {
    pub ts: Timestamp,
    pub path: PathBuf,
    /// best-effort correlation: which currently-tracked pid had this path open
    /// via /proc/[pid]/fd at the moment we observed the event. Linux inotify
    /// does not attribute events to a pid natively (that needs fanotify with
    /// FAN_REPORT_PID, or an LSM/eBPF hook, both of which need elevated
    /// privileges); this is a racy but real best-effort reconstruction from
    /// telemetry we already collect. See README "Design notes / limitations".
    pub pid: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

/// A newly-observed (local, remote, proto) socket tuple. Only fired the first
/// time a tuple is seen across polls (edge-triggered), so a long-lived
/// connection doesn't re-alert on every poll interval.
#[derive(Debug, Clone, PartialEq)]
pub struct NetworkEvent {
    pub ts: Timestamp,
    pub pid: Option<i32>,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub proto: Proto,
}
