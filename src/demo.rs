//! Self-contained attack demo: spins up the real telemetry sources against a
//! throwaway temp directory, then drives a real (not synthetic) sequence of
//! process spawns, file writes, and socket connections that reproduce each
//! detector's trigger condition on genuine `/proc` and inotify data. Same
//! philosophy as NetSentry-IDS's `testkit.py` and ModbusGuard's
//! `scenario.py`: the demo and the tests exercise the same real code paths,
//! nothing is mocked.

use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::alerts::Alert;
use crate::detectors::config::TRUSTED_BINARIES;
use crate::detectors::file_tamper::FileTamperDetector;
use crate::detectors::kill_list::KillListDetector;
use crate::detectors::lineage::LineageDetector;
use crate::detectors::masquerade::MasqueradeDetector;
use crate::detectors::recon::ReconDetector;
use crate::detectors::Detector;
use crate::engine::Engine;
use crate::response::NoopResponder;
use crate::telemetry::file::FileSource;
use crate::telemetry::network::NetworkSource;
use crate::telemetry::process::ProcessSource;
use crate::telemetry::TelemetrySource;

pub struct DemoResult {
    pub alerts: Vec<Alert>,
    pub event_count: usize,
    pub demo_root: PathBuf,
}

fn all_detectors() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(MasqueradeDetector),
        Box::new(LineageDetector),
        Box::new(KillListDetector),
        Box::new(FileTamperDetector),
        Box::new(ReconDetector),
    ]
}

fn poll_all(
    engine: &mut Engine,
    proc_src: &mut ProcessSource,
    file_src: &mut FileSource,
    net_src: &mut NetworkSource,
) -> std::io::Result<()> {
    for e in proc_src.poll()? {
        engine.observe(e);
    }
    for e in file_src.poll()? {
        engine.observe(e);
    }
    for e in net_src.poll()? {
        engine.observe(e);
    }
    Ok(())
}

fn make_executable(path: &Path, content: &[u8]) -> std::io::Result<()> {
    fs::write(path, content)?;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)?;
    Ok(())
}

/// Step 1: a genuinely legitimate `trilog.exe` runs once. This should never
/// alert -- it's here so the demo (and its integration test) prove a
/// negative, not just a positive.
fn legitimate_baseline(bin_dir: &Path) -> std::io::Result<()> {
    let trilog = TRUSTED_BINARIES
        .iter()
        .find(|t| t.name == "trilog.exe")
        .unwrap();
    let path = bin_dir.join("trilog.exe");
    make_executable(&path, trilog.legitimate_content)?;
    let mut child = std::process::Command::new(&path).spawn()?;
    child.wait()?;
    Ok(())
}

/// Step 2 (masquerade / T0849): a binary with completely different content
/// -- `/bin/sleep`'s real bytes -- runs under the trusted name `trilog.exe`.
/// Uses `sleep` rather than an instantly-exiting binary like `/bin/true`
/// specifically so the impostor process is still alive when the caller
/// polls for it: `ProcessSource` (like real `/proc` itself) can only
/// observe a process that exists at poll time.
fn masquerade_attack(bin_dir: &Path) -> std::io::Result<std::process::Child> {
    let impostor_bytes = fs::read("/bin/sleep")?;
    let path = bin_dir.join("trilog.exe");
    make_executable(&path, &impostor_bytes)?;
    let child = std::process::Command::new(&path).arg("0.3").spawn()?;
    Ok(child)
}

/// Step 3 (lineage / T0853, T0807): a process named `data-logger` -- the
/// real `/bin/sh` interpreter, run under that filename so `comm` reflects
/// the name it was invoked as -- spawns a `sh` child. Genuine parent/child
/// process tree, not a synthesized event. Deliberately *not* one of the
/// [`TRUSTED_BINARIES`] names, so this step exercises the lineage detector
/// alone rather than also tripping the masquerade detector on the same
/// event (both firing on one real attack is realistic defense-in-depth, but
/// muddies a demo meant to show each detector's trigger condition clearly).
fn lineage_attack(bin_dir: &Path) -> std::io::Result<std::process::Child> {
    let sh_bytes = fs::read("/bin/sh")?;
    let path = bin_dir.join("data-logger");
    make_executable(&path, &sh_bytes)?;
    let child = std::process::Command::new(&path)
        .arg("-c")
        .arg("sh -c 'sleep 0.6'")
        .spawn()?;
    Ok(child)
}

/// Step 4a (kill-list setup): spawn three OT-tagged processes (none of them
/// [`TRUSTED_BINARIES`] names, for the same reason as the lineage step)
/// that just `sleep`. Returns the live `Child` handles so the caller can
/// poll while they're still running -- observing the *start* of a process
/// requires it to still exist at poll time, same constraint `ProcessSource`
/// documents.
fn spawn_kill_list_targets(bin_dir: &Path) -> std::io::Result<Vec<std::process::Child>> {
    let sleep_bytes = fs::read("/bin/sleep")?;
    let mut children = Vec::new();
    for name in ["historian-svc", "scada-agent", "alarm-manager"] {
        let path = bin_dir.join(name);
        make_executable(&path, &sleep_bytes)?;
        children.push(std::process::Command::new(&path).arg("5").spawn()?);
    }
    Ok(children)
}

/// Step 4b (kill-list / T0881, T0828): SIGTERM every target in a tight
/// burst -- the EKANS pattern of walking a kill-list right before the real
/// payload runs. Call only after the caller has already polled once with
/// the targets alive, so their `ProcessStart` events exist to be followed
/// by closely-spaced `ProcessExit`s.
fn kill_targets(children: Vec<std::process::Child>) {
    for mut child in children {
        let pid = nix::unistd::Pid::from_raw(child.id() as i32);
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
        let _ = child.wait();
    }
}

/// Step 5 (mass file tamper / T0809): 12 distinct files created and
/// immediately overwritten in the watched project directory inside one
/// short burst.
fn file_tamper_attack(project_dir: &Path) -> std::io::Result<()> {
    for i in 0..12 {
        let path = project_dir.join(format!("plc_program_{i}.st"));
        fs::write(&path, b"(* overwritten *)\n")?;
    }
    Ok(())
}

/// Step 6 (recon / T0846): this process itself opens real TCP connections to
/// 8 distinct loopback listeners in quick succession -- the INCONTROLLER/
/// PIPEDREAM device-scanning pattern, run against real sockets instead of
/// simulated ones. Returns the listeners and the still-open client streams
/// so the caller can poll `/proc/net/tcp` while the connections are still
/// live -- a `TcpStream` dropped immediately after `connect()` can already
/// be gone from the table by the time the next poll runs.
fn recon_attack() -> std::io::Result<(Vec<TcpListener>, Vec<TcpStream>)> {
    let mut listeners = Vec::new();
    for _ in 0..8 {
        listeners.push(TcpListener::bind("127.0.0.1:0")?);
    }
    let mut streams = Vec::new();
    for listener in &listeners {
        let port = listener.local_addr()?.port();
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = stream.write_all(b"probe\n");
            streams.push(stream);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok((listeners, streams))
}

pub fn run() -> std::io::Result<DemoResult> {
    let demo_root = std::env::temp_dir().join(format!("fieldwarden-demo-{}", std::process::id()));
    let bin_dir = demo_root.join("bin");
    let project_dir = demo_root.join("project");
    fs::create_dir_all(&bin_dir)?;
    fs::create_dir_all(&project_dir)?;

    let mut proc_src = ProcessSource::new();
    let mut file_src = FileSource::new(std::slice::from_ref(&project_dir))
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut net_src = NetworkSource::new();
    let mut engine = Engine::new(all_detectors(), Box::new(NoopResponder { verbose: false }));

    // baseline: absorb the pre-existing process tree without alerting on it
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?;

    eprintln!("-- legitimate baseline: a genuine trilog.exe runs once --");
    legitimate_baseline(&bin_dir)?;
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?;

    eprintln!("-- attack: masquerade, an impostor binary named trilog.exe --");
    let mut masquerade_child = masquerade_attack(&bin_dir)?;
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?; // observes the impostor while it's still "sleeping"
    let _ = masquerade_child.wait();
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?;

    eprintln!("-- attack: OT process lineage, data-logger spawns a shell --");
    let mut lineage_child = lineage_attack(&bin_dir)?;
    std::thread::sleep(Duration::from_millis(150));
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?; // observes both the parent and the child while both are alive
    let _ = lineage_child.wait();
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?;

    // give the kill-list burst-clustering window (3s) room to not merge with
    // data-logger's exit from the step above -- these are meant to read as
    // two separate incidents, not one four-process cluster.
    std::thread::sleep(Duration::from_millis(3200));

    eprintln!("-- attack: ICS kill-list sweep --");
    let kill_list_children = spawn_kill_list_targets(&bin_dir)?;
    std::thread::sleep(Duration::from_millis(100));
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?; // observes the 3 ProcessStarts while they're all still running
    kill_targets(kill_list_children);
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?; // observes the 3 near-simultaneous ProcessExits

    eprintln!("-- attack: mass file tampering in the project directory --");
    file_tamper_attack(&project_dir)?;
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?;

    eprintln!("-- attack: network reconnaissance / device scanning --");
    let (recon_listeners, recon_streams) = recon_attack()?;
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?; // observes all 8 connections while they're still open
    drop(recon_streams);
    drop(recon_listeners);

    // final settle poll
    std::thread::sleep(Duration::from_millis(100));
    poll_all(&mut engine, &mut proc_src, &mut file_src, &mut net_src)?;

    // `Engine::observe` streamed alerts in as "what's new" per call; for the
    // demo's printed table we want "everything raised", so replay once more.
    let alerts = engine.all_alerts_so_far();
    let event_count = engine.event_count();
    Ok(DemoResult {
        alerts,
        event_count,
        demo_root,
    })
}
