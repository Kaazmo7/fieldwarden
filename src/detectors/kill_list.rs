//! ICS kill-list detector -- MITRE ATT&CK for ICS
//! [T0881](https://attack.mitre.org/techniques/T0881/) (Service Stop) with
//! [T0828](https://attack.mitre.org/techniques/T0828/) (Loss of Productivity
//! and Revenue) as the anticipated impact.
//!
//! Modeled directly on EKANS/Snake ransomware (2020), which walks a
//! hard-coded kill-list of process names -- including ICS platforms like GE
//! Proficy and Honeywell HMIWeb -- and terminates every match immediately
//! before encrypting the host. A single OT-tagged process exiting is normal
//! (services restart, operators close tools); *two or more* exiting within a
//! tight window is the signature of something walking a list, not routine
//! process churn.

use serde_json::json;

use crate::alerts::{Alert, ResponseRecommendation, Severity};
use crate::events::HostEvent;

use super::config::OT_TAGGED_PROCESSES;
use super::{cluster_by_gap, Detector};

/// exits within this many seconds of each other are treated as one sweep
const BURST_WINDOW_SECS: f64 = 3.0;
/// minimum distinct protected processes exiting in one burst to alert
const MIN_BURST_SIZE: usize = 2;

pub struct KillListDetector;

impl Detector for KillListDetector {
    fn name(&self) -> &'static str {
        "ics_kill_list"
    }

    fn analyze(&self, events: &[HostEvent]) -> Vec<Alert> {
        let mut exits: Vec<(f64, (i32, String))> = events
            .iter()
            .filter_map(|e| match e {
                HostEvent::ProcessExit(x) if OT_TAGGED_PROCESSES.contains(&x.comm.as_str()) => {
                    Some((x.ts, (x.pid, x.comm.clone())))
                }
                _ => None,
            })
            .collect();
        exits.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());

        let mut alerts = Vec::new();
        for cluster in cluster_by_gap(&exits, BURST_WINDOW_SECS) {
            if cluster.len() < MIN_BURST_SIZE {
                continue;
            }
            let first_ts = cluster[0].0;
            let names: Vec<&str> = cluster.iter().map(|(_, (_, name))| name.as_str()).collect();
            let pids: Vec<i32> = cluster.iter().map(|(_, (pid, _))| *pid).collect();

            alerts.push(Alert {
                ts: first_ts,
                severity: Severity::Critical,
                detector: self.name(),
                technique: vec!["T0881", "T0828"],
                message: format!(
                    "{} OT-tagged processes exited within {BURST_WINDOW_SECS}s of each other ({}) -- consistent with a kill-list sweep ahead of a wiper/ransomware payload",
                    cluster.len(),
                    names.join(", ")
                ),
                evidence: json!({ "pids": pids, "process_names": names, "window_secs": BURST_WINDOW_SECS }),
                recommended_response: ResponseRecommendation::IsolateHost,
            });
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::ProcessExit;

    fn exit(ts: f64, pid: i32, comm: &str) -> HostEvent {
        HostEvent::ProcessExit(ProcessExit {
            ts,
            pid,
            comm: comm.to_string(),
        })
    }

    #[test]
    fn a_synchronized_burst_of_protected_processes_is_flagged() {
        let events = vec![
            exit(10.0, 1, "hmi-runtime"),
            exit(10.4, 2, "historian-svc"),
            exit(11.0, 3, "scada-agent"),
        ];
        let alerts = KillListDetector.analyze(&events);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].technique, vec!["T0881", "T0828"]);
    }

    #[test]
    fn a_single_ordinary_exit_is_not_flagged() {
        let events = vec![exit(10.0, 1, "hmi-runtime")];
        assert!(KillListDetector.analyze(&events).is_empty());
    }

    #[test]
    fn exits_spread_far_apart_in_time_are_not_flagged() {
        let events = vec![exit(0.0, 1, "hmi-runtime"), exit(60.0, 2, "historian-svc")];
        assert!(KillListDetector.analyze(&events).is_empty());
    }

    #[test]
    fn non_protected_processes_exiting_together_are_not_flagged() {
        let events = vec![exit(10.0, 1, "vim"), exit(10.1, 2, "bash")];
        assert!(KillListDetector.analyze(&events).is_empty());
    }
}
