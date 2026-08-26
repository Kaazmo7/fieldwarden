//! Network reconnaissance detector -- MITRE ATT&CK for ICS
//! [T0846](https://attack.mitre.org/techniques/T0846/) (Remote System
//! Discovery), specifically the T0846.001 (Port Scan) pattern documented for
//! INCONTROLLER/PIPEDREAM's built-in scanning modules, which enumerate OPC
//! UA, Modbus, and CODESYS devices from a compromised engineering
//! workstation rather than from external infrastructure.
//!
//! Groups `NetworkConnect` events by the pid that opened them (falling back
//! to the local address when pid attribution is unavailable) and flags a
//! single process touching many distinct destinations in a short window --
//! one engineer's HMI client talking to one PLC looks nothing like this.

use std::collections::{HashMap, HashSet};

use serde_json::json;

use crate::alerts::{Alert, ResponseRecommendation, Severity};
use crate::events::HostEvent;

use super::{cluster_by_gap, Detector};

const BURST_WINDOW_SECS: f64 = 3.0;
const MIN_DISTINCT_DESTINATIONS: usize = 6;

pub struct ReconDetector;

impl Detector for ReconDetector {
    fn name(&self) -> &'static str {
        "host_recon_scan"
    }

    fn analyze(&self, events: &[HostEvent]) -> Vec<Alert> {
        let mut by_actor: HashMap<String, Vec<(f64, std::net::SocketAddr)>> = HashMap::new();
        for event in events {
            let HostEvent::NetworkConnect(n) = event else {
                continue;
            };
            let actor = match n.pid {
                Some(pid) => format!("pid:{pid}"),
                None => format!("local:{}", n.local_addr),
            };
            by_actor
                .entry(actor)
                .or_default()
                .push((n.ts, n.remote_addr));
        }

        let mut alerts = Vec::new();
        for (actor, mut touches) in by_actor {
            touches.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
            for cluster in cluster_by_gap(&touches, BURST_WINDOW_SECS) {
                let distinct: HashSet<std::net::SocketAddr> =
                    cluster.iter().map(|(_, a)| *a).collect();
                if distinct.len() < MIN_DISTINCT_DESTINATIONS {
                    continue;
                }
                let first_ts = cluster[0].0;
                alerts.push(Alert {
                    ts: first_ts,
                    severity: Severity::High,
                    detector: self.name(),
                    technique: vec!["T0846"],
                    message: format!(
                        "{actor} connected to {} distinct destinations within {BURST_WINDOW_SECS}s -- consistent with automated network/device discovery, not routine operator traffic",
                        distinct.len()
                    ),
                    evidence: json!({
                        "actor": actor,
                        "distinct_destinations": distinct.len(),
                        "window_secs": BURST_WINDOW_SECS,
                        "sample_destinations": distinct.iter().take(6).map(|a| a.to_string()).collect::<Vec<_>>(),
                    }),
                    recommended_response: ResponseRecommendation::IsolateHost,
                });
            }
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{NetworkEvent, Proto};

    fn conn(ts: f64, pid: Option<i32>, port: u16) -> HostEvent {
        HostEvent::NetworkConnect(NetworkEvent {
            ts,
            pid,
            local_addr: "127.0.0.1:9999".parse().unwrap(),
            remote_addr: format!("127.0.0.1:{port}").parse().unwrap(),
            proto: Proto::Tcp,
        })
    }

    #[test]
    fn one_pid_hitting_many_distinct_ports_quickly_is_flagged() {
        let events: Vec<HostEvent> = (0..8)
            .map(|i| conn(i as f64 * 0.1, Some(42), 1000 + i))
            .collect();
        let alerts = ReconDetector.analyze(&events);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].technique, vec!["T0846"]);
    }

    #[test]
    fn a_handful_of_normal_connections_is_not_flagged() {
        let events: Vec<HostEvent> = (0..2).map(|i| conn(i as f64, Some(42), 502)).collect();
        assert!(ReconDetector.analyze(&events).is_empty());
    }

    #[test]
    fn distinct_pids_each_making_one_connection_do_not_combine_into_a_false_positive() {
        let events: Vec<HostEvent> = (0..8).map(|i| conn(i as f64 * 0.1, Some(i), 502)).collect();
        assert!(ReconDetector.analyze(&events).is_empty());
    }
}
