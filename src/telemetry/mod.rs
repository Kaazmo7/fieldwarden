//! Telemetry sources: the only code in FieldWarden that talks to the kernel.
//! Everything above this layer works exclusively in `HostEvent`s.
//!
//! `TelemetrySource` is the extension point for "make it general, specialize
//! later": today there's exactly one implementation per source
//! (`/proc`-polling for processes and network sockets, inotify for files),
//! all Linux-specific. A Windows host would need an `EtwProcessSource` (ETW
//! process-start/-stop providers) and an `EtwFileSource` (the FileIO ETW
//! provider, or a minifilter) behind the same trait; nothing above this
//! module would change. See README "Design notes / limitations".

pub mod file;
pub mod network;
pub mod process;

use crate::events::HostEvent;

/// A source of `HostEvent`s. `poll` is called in a loop by the engine driver
/// with a timeout so no single source can starve the others; it should do at
/// most one unit of work (one /proc scan, one inotify read) and return.
pub trait TelemetrySource {
    fn poll(&mut self) -> std::io::Result<Vec<HostEvent>>;
}

pub(crate) fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
