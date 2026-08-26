//! Mass file tampering detector -- MITRE ATT&CK for ICS
//! [T0809](https://attack.mitre.org/techniques/T0809/) (Data Destruction).
//!
//! A burst of writes/deletes touching many *distinct* files in a watched
//! project-files directory within a short window is the shape of a
//! wiper or ransomware payload (or a config-tampering sweep, in the spirit
//! of Industroyer2's wiper component) -- not the shape of an engineer
//! editing one file. Distinct-file-count is the signal, not raw event
//! count, so repeatedly saving the same file in an editor doesn't trip it.

use std::collections::HashSet;

use serde_json::json;

use crate::alerts::{Alert, ResponseRecommendation, Severity};
use crate::events::HostEvent;

use super::{cluster_by_gap, Detector};

const BURST_WINDOW_SECS: f64 = 5.0;
const MIN_DISTINCT_FILES: usize = 8;

pub struct FileTamperDetector;

impl Detector for FileTamperDetector {
    fn name(&self) -> &'static str {
        "mass_file_tamper"
    }

    fn analyze(&self, events: &[HostEvent]) -> Vec<Alert> {
        let mut touches: Vec<(f64, std::path::PathBuf)> = events
            .iter()
            .filter_map(|e| match e {
                HostEvent::FileWrite(f) | HostEvent::FileCreate(f) | HostEvent::FileDelete(f) => {
                    Some((f.ts, f.path.clone()))
                }
                _ => None,
            })
            .collect();
        touches.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());

        let mut alerts = Vec::new();
        for cluster in cluster_by_gap(&touches, BURST_WINDOW_SECS) {
            let distinct: HashSet<&std::path::PathBuf> = cluster.iter().map(|(_, p)| p).collect();
            if distinct.len() < MIN_DISTINCT_FILES {
                continue;
            }
            let first_ts = cluster[0].0;
            let common_dir = cluster[0]
                .1
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_default();

            alerts.push(Alert {
                ts: first_ts,
                severity: Severity::Critical,
                detector: self.name(),
                technique: vec!["T0809"],
                message: format!(
                    "{} distinct files touched within {BURST_WINDOW_SECS}s in {} -- consistent with a wiper or ransomware payload, not routine editing",
                    distinct.len(),
                    common_dir.display()
                ),
                evidence: json!({
                    "distinct_files": distinct.len(),
                    "total_touches": cluster.len(),
                    "window_secs": BURST_WINDOW_SECS,
                    "sample_paths": distinct.iter().take(5).map(|p| p.display().to_string()).collect::<Vec<_>>(),
                }),
                recommended_response: ResponseRecommendation::QuarantineFile { path: common_dir },
            });
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::FileEvent;
    use std::path::PathBuf;

    fn write(ts: f64, path: &str) -> HostEvent {
        HostEvent::FileWrite(FileEvent {
            ts,
            path: PathBuf::from(path),
            pid: None,
        })
    }

    #[test]
    fn a_burst_touching_many_distinct_files_is_flagged() {
        let events: Vec<HostEvent> = (0..10)
            .map(|i| write(i as f64 * 0.1, &format!("/data/project/file{i}.dat")))
            .collect();
        let alerts = FileTamperDetector.analyze(&events);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].technique, vec!["T0809"]);
    }

    #[test]
    fn repeatedly_saving_one_file_is_not_flagged() {
        let events: Vec<HostEvent> = (0..20)
            .map(|i| write(i as f64 * 0.1, "/data/project/notes.txt"))
            .collect();
        assert!(FileTamperDetector.analyze(&events).is_empty());
    }

    #[test]
    fn a_slow_trickle_of_distinct_files_outside_the_window_is_not_flagged() {
        // each file arrives well outside BURST_WINDOW_SECS of the previous
        // one, so cluster_by_gap should never merge them into one burst --
        // unlike the flagged test, where the whole burst lands inside one
        // window.
        let events: Vec<HostEvent> = (0..10)
            .map(|i| {
                write(
                    i as f64 * (BURST_WINDOW_SECS + 1.0),
                    &format!("/data/project/file{i}.dat"),
                )
            })
            .collect();
        assert!(FileTamperDetector.analyze(&events).is_empty());
    }
}
