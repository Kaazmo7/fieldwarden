//! CLI entrypoint.
//!
//!     fieldwarden demo                     # self-contained end-to-end attack demo
//!     fieldwarden monitor --watch-dir DIR  # live agent against this real host

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};

use fieldwarden::demo;
use fieldwarden::detectors::config as detector_config;
use fieldwarden::detectors::file_tamper::FileTamperDetector;
use fieldwarden::detectors::kill_list::KillListDetector;
use fieldwarden::detectors::lineage::LineageDetector;
use fieldwarden::detectors::masquerade::MasqueradeDetector;
use fieldwarden::detectors::recon::ReconDetector;
use fieldwarden::detectors::Detector;
use fieldwarden::engine::Engine;
use fieldwarden::output;
use fieldwarden::response::NoopResponder;
use fieldwarden::telemetry::file::FileSource;
use fieldwarden::telemetry::network::NetworkSource;
use fieldwarden::telemetry::process::ProcessSource;
use fieldwarden::telemetry::TelemetrySource;

#[derive(Parser)]
#[command(
    name = "fieldwarden",
    about = "A host-based endpoint detection agent for OT/ICS environments."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the self-contained demo: spawns real processes and files that
    /// reproduce every detector's trigger condition, then prints what fired.
    Demo {
        #[arg(long)]
        json: bool,
    },
    /// Run the live agent against this real host.
    Monitor {
        /// Directory to watch for file-tamper telemetry (created if missing).
        #[arg(long, default_value = "/tmp/fieldwarden-watch")]
        watch_dir: PathBuf,
        #[arg(long, default_value_t = 200)]
        interval_ms: u64,
        #[arg(long)]
        json: bool,
    },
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

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Demo { json } => run_demo(json),
        Command::Monitor {
            watch_dir,
            interval_ms,
            json,
        } => run_monitor(watch_dir, interval_ms, json),
    }
}

fn run_demo(json: bool) -> std::process::ExitCode {
    let result = match demo::run() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("demo failed: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    if json {
        for alert in &result.alerts {
            println!("{}", alert.to_json());
        }
    } else {
        output::print_table(&result.alerts, result.event_count);
        eprintln!(
            "\n{} alert(s) from {} observed host event(s). Demo artifacts under {}.",
            result.alerts.len(),
            result.event_count,
            result.demo_root.display()
        );
        eprintln!(
            "(known trusted binaries this run checked against: {})",
            detector_config::TRUSTED_BINARIES
                .iter()
                .map(|b| b.name)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    let _ = std::fs::remove_dir_all(&result.demo_root);
    if result.alerts.is_empty() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

fn run_monitor(watch_dir: PathBuf, interval_ms: u64, json: bool) -> std::process::ExitCode {
    if let Err(e) = std::fs::create_dir_all(&watch_dir) {
        eprintln!("could not create watch dir {}: {e}", watch_dir.display());
        return std::process::ExitCode::FAILURE;
    }

    let mut proc_src = ProcessSource::new();
    let mut file_src = match FileSource::new(std::slice::from_ref(&watch_dir)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("could not watch {}: {e}", watch_dir.display());
            return std::process::ExitCode::FAILURE;
        }
    };
    let mut net_src = NetworkSource::new();
    let mut engine = Engine::new(all_detectors(), Box::new(NoopResponder { verbose: true }));

    eprintln!(
        "FieldWarden monitor running (detect-only) -- watching {} for file events, polling process/network every {interval_ms}ms. Ctrl+C to stop.",
        watch_dir.display()
    );

    loop {
        for source_events in [proc_src.poll(), file_src.poll(), net_src.poll()] {
            let events = match source_events {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("telemetry read error: {e}");
                    continue;
                }
            };
            for event in events {
                for alert in engine.observe(event) {
                    if json {
                        println!("{}", alert.to_json());
                    } else {
                        println!("{}", alert.one_line());
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(interval_ms));
    }
}
