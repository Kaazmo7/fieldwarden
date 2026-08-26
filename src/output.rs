//! Terminal alert table -- hand-rolled ANSI, no table/tui crate. Mirrors the
//! look of NetSentry-IDS's and ModbusGuard's Rich-rendered tables closely
//! enough to sit next to them in a README, without pulling in a Python-style
//! rendering dependency for a Rust project.

use crate::alerts::{Alert, Severity};

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";

fn severity_color(sev: Severity) -> &'static str {
    match sev {
        Severity::Low => "\x1b[2m",         // dim
        Severity::Medium => "\x1b[33m",     // yellow
        Severity::High => "\x1b[31m",       // red
        Severity::Critical => "\x1b[1;31m", // bold red
    }
}

fn visible_len(s: &str) -> usize {
    s.chars().count()
}

fn pad(s: &str, width: usize) -> String {
    let len = visible_len(s);
    if len >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - len))
    }
}

pub fn print_table(alerts: &[Alert], event_count: usize) {
    let title = format!(
        "FieldWarden -- {} alert(s) across {} observed host event(s)",
        alerts.len(),
        event_count
    );
    println!("{BOLD}{title}{RESET}\n");

    if alerts.is_empty() {
        println!("{DIM}(no alerts){RESET}");
        return;
    }

    let sev_w = 8;
    let det_w = alerts
        .iter()
        .map(|a| visible_len(a.detector))
        .max()
        .unwrap_or(8)
        .max(8);
    let tech_w = alerts
        .iter()
        .map(|a| a.technique.join(",").len())
        .max()
        .unwrap_or(14)
        .max(14);
    let msg_w = 70;

    let header = format!(
        "{} {} {} {}",
        pad("SEVERITY", sev_w),
        pad("DETECTOR", det_w),
        pad("ATT&CK ICS", tech_w),
        pad("MESSAGE", msg_w),
    );
    println!("{BOLD}{header}{RESET}");
    println!("{}", "-".repeat(visible_len(&header)));

    for alert in alerts {
        let color = severity_color(alert.severity);
        let sev_cell = format!(
            "{color}{}{RESET}",
            pad(&alert.severity.as_str().to_uppercase(), sev_w)
        );
        let det_cell = pad(alert.detector, det_w);
        let tech_cell = pad(&alert.technique.join(","), tech_w);
        let msg = if alert.message.len() > msg_w {
            format!("{}...", &alert.message[..msg_w.saturating_sub(3)])
        } else {
            alert.message.clone()
        };
        println!("{sev_cell} {det_cell} {tech_cell} {msg}");
    }
    println!();

    let mut by_technique: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for alert in alerts {
        for t in &alert.technique {
            *by_technique.entry(t).or_insert(0) += 1;
        }
    }
    let techniques: Vec<String> = by_technique
        .iter()
        .map(|(t, c)| format!("{t}x{c}"))
        .collect();
    println!(
        "{DIM}MITRE ATT&CK for ICS techniques observed: {}{RESET}",
        techniques.join(", ")
    );
}
