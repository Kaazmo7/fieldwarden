//! Response layer -- deliberately detect-only today.
//!
//! Every detector already computes a `ResponseRecommendation` (kill this pid,
//! quarantine this file, isolate the host) as part of its `Alert`. The
//! `Responder` trait is the seam an enforcing implementation plugs into; the
//! only implementation FieldWarden ships is `NoopResponder`, which logs what
//! *would* happen and takes no action on the host. See the README's
//! "Response roadmap" for exactly how `EnforcingResponder` is meant to fill
//! this trait in next: `KillProcess` via `nix::sys::signal::kill(pid,
//! SIGKILL)` (the same signal primitive the `demo` module already uses to
//! *simulate* an attacker's kill sweep for the `ics_kill_list` detector --
//! the mechanism exists in this codebase today, it's just not wired to
//! Alerts), `QuarantineFile` via a move into a root-owned 0700 directory plus
//! `chmod 000`, and `IsolateHost` via an `nftables` rule inserted through
//! `nft -f -`.
//!
//! Keeping this a trait (rather than a bool flag on the engine) means
//! `EnforcingResponder` can be added as a pure addition later -- no changes
//! to `Engine`, detectors, or the alert model required.

use crate::alerts::{Alert, ResponseRecommendation};

pub trait Responder {
    fn handle(&self, alert: &Alert);
}

/// The only `Responder` FieldWarden ships. Never touches the host: logs the
/// recommendation the way an enforcing responder would have acted on it, so
/// running `fieldwarden monitor` gives an honest preview of what an
/// `--mode enforce` (not yet implemented) would eventually do.
pub struct NoopResponder {
    pub verbose: bool,
}

impl Responder for NoopResponder {
    fn handle(&self, alert: &Alert) {
        if !self.verbose {
            return;
        }
        match &alert.recommended_response {
            ResponseRecommendation::None => {}
            ResponseRecommendation::KillProcess { pid } => {
                eprintln!(
                    "[response-roadmap] would SIGKILL pid {pid} -- not executed (detect-only mode)"
                );
            }
            ResponseRecommendation::QuarantineFile { path } => {
                eprintln!(
                    "[response-roadmap] would quarantine {} -- not executed (detect-only mode)",
                    path.display()
                );
            }
            ResponseRecommendation::IsolateHost => {
                eprintln!(
                    "[response-roadmap] would isolate host from network -- not executed (detect-only mode)"
                );
            }
        }
    }
}
