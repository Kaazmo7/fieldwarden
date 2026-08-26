//! Process lineage detector -- MITRE ATT&CK for ICS
//! [T0853](https://attack.mitre.org/techniques/T0853/) (Scripting) and
//! [T0807](https://attack.mitre.org/techniques/T0807/) (Command-Line
//! Interface).
//!
//! Engineering-suite and HMI software (see
//! [`config::OT_TAGGED_PROCESSES`]) has no legitimate reason to spawn a
//! shell or scripting interpreter during normal operation -- that lineage is
//! exactly what a code-injection or living-off-the-land foothold inside the
//! trusted process looks like. Builds a pid -> comm map from every
//! `ProcessStart` seen so far, then flags any `ProcessStart` whose *parent*
//! is OT-tagged and whose own comm is a shell/interpreter.

use std::collections::HashMap;

use serde_json::json;

use crate::alerts::{Alert, ResponseRecommendation, Severity};
use crate::events::HostEvent;

use super::config::{OT_TAGGED_PROCESSES, SHELL_INTERPRETERS};
use super::Detector;

pub struct LineageDetector;

impl Detector for LineageDetector {
    fn name(&self) -> &'static str {
        "ot_process_lineage"
    }

    fn analyze(&self, events: &[HostEvent]) -> Vec<Alert> {
        let mut comm_by_pid: HashMap<i32, &str> = HashMap::new();
        for event in events {
            if let HostEvent::ProcessStart(p) = event {
                comm_by_pid.insert(p.pid, p.comm.as_str());
            }
        }

        let mut alerts = Vec::new();
        for event in events {
            let HostEvent::ProcessStart(p) = event else {
                continue;
            };
            if !SHELL_INTERPRETERS.contains(&p.comm.as_str()) {
                continue;
            }
            let Some(parent_comm) = comm_by_pid.get(&p.ppid) else {
                continue;
            };
            if !OT_TAGGED_PROCESSES.contains(parent_comm) {
                continue;
            }

            alerts.push(Alert {
                ts: p.ts,
                severity: Severity::High,
                detector: self.name(),
                technique: vec!["T0853", "T0807"],
                message: format!(
                    "OT-tagged process '{}' (pid {}) spawned interpreter '{}' (pid {}) -- engineering/HMI software should never launch a shell during normal operation",
                    parent_comm, p.ppid, p.comm, p.pid
                ),
                evidence: json!({
                    "parent_pid": p.ppid,
                    "parent_comm": parent_comm,
                    "child_pid": p.pid,
                    "child_comm": p.comm,
                    "child_cmdline": p.cmdline,
                }),
                recommended_response: ResponseRecommendation::KillProcess { pid: p.pid },
            });
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::ProcessStart;

    fn start(ts: f64, pid: i32, ppid: i32, comm: &str) -> HostEvent {
        HostEvent::ProcessStart(ProcessStart {
            ts,
            pid,
            ppid,
            comm: comm.to_string(),
            exe_path: None,
            cmdline: vec![],
            uid: Some(0),
        })
    }

    #[test]
    fn ot_process_spawning_a_shell_is_flagged() {
        let events = vec![
            start(1.0, 100, 1, "hmi-runtime"),
            start(1.5, 200, 100, "sh"),
        ];
        let alerts = LineageDetector.analyze(&events);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].technique, vec!["T0853", "T0807"]);
    }

    #[test]
    fn a_shell_spawned_by_an_ordinary_process_is_not_flagged() {
        let events = vec![start(1.0, 100, 1, "bash"), start(1.5, 200, 100, "sh")];
        assert!(LineageDetector.analyze(&events).is_empty());
    }

    #[test]
    fn an_ot_process_spawning_another_ot_process_is_not_flagged() {
        let events = vec![
            start(1.0, 100, 1, "hmi-runtime"),
            start(1.5, 200, 100, "plc-config-tool"),
        ];
        assert!(LineageDetector.analyze(&events).is_empty());
    }
}
