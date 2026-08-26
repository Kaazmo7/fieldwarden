//! Masquerading detector -- MITRE ATT&CK for ICS
//! [T0849](https://attack.mitre.org/techniques/T0849/) (Masquerading).
//!
//! When a process's short name (`comm`) matches an entry in
//! [`config::TRUSTED_BINARIES`], this detector reads the *actual* file at
//! that process's resolved `/proc/[pid]/exe` target and compares its SHA-256
//! against the known-good hash. A name match with a hash mismatch is exactly
//! the TRITON/TRISIS and EKANS pattern: drop a malicious binary under a name
//! an operator already trusts (`trilog.exe`, `update.exe`) rather than
//! trying to look trustworthy on its own. A name match we can't read the
//! file for (permission denied, already exited) is not alerted on --
//! inconclusive evidence isn't evidence.

use std::fs;

use serde_json::json;

use crate::alerts::{Alert, ResponseRecommendation, Severity};
use crate::events::HostEvent;

use super::config::{sha256_hex, TRUSTED_BINARIES};
use super::Detector;

pub struct MasqueradeDetector;

impl Detector for MasqueradeDetector {
    fn name(&self) -> &'static str {
        "masquerade"
    }

    fn analyze(&self, events: &[HostEvent]) -> Vec<Alert> {
        let mut alerts = Vec::new();
        for event in events {
            let HostEvent::ProcessStart(p) = event else {
                continue;
            };
            let Some(trusted) = TRUSTED_BINARIES.iter().find(|t| t.name == p.comm) else {
                continue;
            };
            let Some(exe_path) = &p.exe_path else {
                continue;
            };
            let Ok(actual_bytes) = fs::read(exe_path) else {
                continue; // can't confirm or deny -- don't guess
            };
            let actual_hash = sha256_hex(&actual_bytes);
            let expected_hash = trusted.expected_sha256_hex();
            if actual_hash == expected_hash {
                continue; // genuinely the trusted binary
            }

            alerts.push(Alert {
                ts: p.ts,
                severity: Severity::Critical,
                detector: self.name(),
                technique: vec!["T0849"],
                message: format!(
                    "process '{}' (pid {}) is running under a trusted name but its binary does not match the known-good hash -- {}",
                    p.comm, p.pid, trusted.note
                ),
                evidence: json!({
                    "pid": p.pid,
                    "comm": p.comm,
                    "exe_path": exe_path.display().to_string(),
                    "expected_sha256": expected_hash,
                    "actual_sha256": actual_hash,
                    "cmdline": p.cmdline,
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
    use std::io::Write;

    fn write_temp_exe(content: &[u8]) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "fieldwarden-test-{}-{}",
            std::process::id(),
            rand_suffix()
        ));
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(content).unwrap();
        path
    }

    fn rand_suffix() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64
    }

    #[test]
    fn genuine_trusted_binary_does_not_alert() {
        let good = TRUSTED_BINARIES
            .iter()
            .find(|t| t.name == "trilog.exe")
            .unwrap();
        let path = write_temp_exe(good.legitimate_content);
        let event = HostEvent::ProcessStart(ProcessStart {
            ts: 1.0,
            pid: 111,
            ppid: 1,
            comm: "trilog.exe".to_string(),
            exe_path: Some(path.clone()),
            cmdline: vec![],
            uid: Some(0),
        });
        let alerts = MasqueradeDetector.analyze(&[event]);
        assert!(
            alerts.is_empty(),
            "a genuinely legitimate trilog.exe must not alert"
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn impostor_binary_under_a_trusted_name_is_flagged() {
        let path = write_temp_exe(b"#!/bin/sh\necho pwned\n");
        let event = HostEvent::ProcessStart(ProcessStart {
            ts: 2.0,
            pid: 222,
            ppid: 1,
            comm: "trilog.exe".to_string(),
            exe_path: Some(path.clone()),
            cmdline: vec!["trilog.exe".to_string()],
            uid: Some(0),
        });
        let alerts = MasqueradeDetector.analyze(&[event]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].technique, vec!["T0849"]);
        assert_eq!(alerts[0].severity, Severity::Critical);
        match &alerts[0].recommended_response {
            ResponseRecommendation::KillProcess { pid } => assert_eq!(*pid, 222),
            other => panic!("expected KillProcess recommendation, got {other:?}"),
        }
        let _ = fs::remove_file(path);
    }

    #[test]
    fn an_unrelated_process_name_is_ignored() {
        let event = HostEvent::ProcessStart(ProcessStart {
            ts: 3.0,
            pid: 333,
            ppid: 1,
            comm: "vim".to_string(),
            exe_path: Some("/usr/bin/vim".into()),
            cmdline: vec![],
            uid: Some(1000),
        });
        assert!(MasqueradeDetector.analyze(&[event]).is_empty());
    }
}
