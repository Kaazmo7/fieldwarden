//! Full-stack end-to-end test: runs the exact same `demo::run()` the CLI's
//! `fieldwarden demo` command runs -- real `/proc` polling, real inotify,
//! real sockets, real spawned processes -- and asserts every one of the 5
//! detectors fires with its documented MITRE ATT&CK for ICS technique, and
//! that the legitimate baseline step does not itself cause an alert. Same
//! "the demo and the tests share one real code path" idea as
//! ModbusGuard's/NetSentry-IDS's end-to-end suites.

use fieldwarden::demo;

#[test]
fn the_full_demo_trips_exactly_the_five_documented_detectors() {
    let result = demo::run().expect("demo run should complete without I/O errors");

    let detectors_fired: std::collections::HashSet<&str> =
        result.alerts.iter().map(|a| a.detector).collect();

    for expected in [
        "masquerade",
        "ot_process_lineage",
        "ics_kill_list",
        "mass_file_tamper",
        "host_recon_scan",
    ] {
        assert!(
            detectors_fired.contains(expected),
            "expected detector '{expected}' to fire during the demo; detectors that did fire: {detectors_fired:?}"
        );
    }

    assert_eq!(
        result.alerts.len(),
        5,
        "expected exactly one alert per detector (no false positives from the legitimate baseline, \
         no duplicate/merged alerts from adjacent attack steps), got {:#?}",
        result.alerts
    );

    let all_techniques: std::collections::HashSet<&str> = result
        .alerts
        .iter()
        .flat_map(|a| a.technique.iter().copied())
        .collect();
    for expected_technique in [
        "T0849", "T0853", "T0807", "T0881", "T0828", "T0809", "T0846",
    ] {
        assert!(
            all_techniques.contains(expected_technique),
            "expected MITRE ATT&CK for ICS technique {expected_technique} to appear somewhere in the alert set"
        );
    }

    assert!(
        result.event_count > 20,
        "expected a substantial real event log, got {}",
        result.event_count
    );

    // demo::run() cleans up its own temp directory before returning control
    // to main.rs's exit path, but the struct also reports the path it used;
    // confirm main.rs's cleanup contract by checking it's gone here too once
    // this test's own copy of the result is dropped -- demo::run() itself
    // does not delete demo_root (main.rs's caller does), so we do it here.
    let _ = std::fs::remove_dir_all(&result.demo_root);
}
