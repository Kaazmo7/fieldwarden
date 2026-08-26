//! Orchestrates telemetry -> detectors -> alerts -> responder, and owns the
//! alert-dedup layer: detectors re-derive their findings every time they're
//! re-run over the growing event log, so `Engine` remembers which
//! `(detector, technique, first_ts)` keys it has already surfaced and only
//! passes genuinely new ones to the responder. Same shape as ModbusGuard's
//! `InlineMonitor::_observe`.

use std::collections::HashSet;

use crate::alerts::Alert;
use crate::detectors::Detector;
use crate::events::HostEvent;
use crate::response::Responder;

pub struct Engine {
    detectors: Vec<Box<dyn Detector>>,
    responder: Box<dyn Responder>,
    events: Vec<HostEvent>,
    seen_alert_keys: HashSet<(&'static str, String, u64)>,
}

impl Engine {
    pub fn new(detectors: Vec<Box<dyn Detector>>, responder: Box<dyn Responder>) -> Self {
        Engine {
            detectors,
            responder,
            events: Vec::new(),
            seen_alert_keys: HashSet::new(),
        }
    }

    /// Feed one telemetry event in, re-run every detector over the full log,
    /// and return only the alerts that are new since the last call.
    pub fn observe(&mut self, event: HostEvent) -> Vec<Alert> {
        self.events.push(event);
        let mut new_alerts = Vec::new();
        for detector in &self.detectors {
            for alert in detector.analyze(&self.events) {
                // ts is an f64; bit-pattern it for a hashable dedup key rather
                // than rounding, which would risk merging two genuinely
                // distinct bursts that happen to start close together.
                let key = (
                    alert.detector,
                    alert.technique.join(","),
                    alert.ts.to_bits(),
                );
                if self.seen_alert_keys.insert(key) {
                    new_alerts.push(alert);
                }
            }
        }
        for alert in &new_alerts {
            self.responder.handle(alert);
        }
        new_alerts
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    /// Re-runs every detector over the full event log and returns every
    /// alert raised so far, sorted by timestamp -- a presentation-layer
    /// replay for callers (like the `demo` command) that want "everything
    /// found" as one list, as opposed to `observe`'s "what's new since last
    /// call" streaming semantics. Does not touch the dedup state.
    pub fn all_alerts_so_far(&self) -> Vec<Alert> {
        let mut alerts: Vec<Alert> = self
            .detectors
            .iter()
            .flat_map(|d| d.analyze(&self.events))
            .collect();
        alerts.sort_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap());
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::kill_list::KillListDetector;
    use crate::events::ProcessExit;
    use crate::response::NoopResponder;

    fn exit(ts: f64, pid: i32, comm: &str) -> HostEvent {
        HostEvent::ProcessExit(ProcessExit {
            ts,
            pid,
            comm: comm.to_string(),
        })
    }

    #[test]
    fn an_alert_is_only_surfaced_once_even_as_the_log_grows() {
        let mut engine = Engine::new(
            vec![Box::new(KillListDetector)],
            Box::new(NoopResponder { verbose: false }),
        );
        let first = engine.observe(exit(10.0, 1, "hmi-runtime"));
        assert!(first.is_empty()); // only one protected exit so far, no burst yet

        let second = engine.observe(exit(10.2, 2, "historian-svc"));
        assert_eq!(
            second.len(),
            1,
            "the burst should now be detected exactly once"
        );

        // a third, unrelated event re-triggers detector.analyze() over the
        // whole log again -- the already-surfaced alert must not reappear.
        let third = engine.observe(exit(50.0, 3, "vim"));
        assert!(
            third.is_empty(),
            "the earlier alert must not be re-surfaced"
        );
    }
}
