# FieldWarden

[![CI](https://github.com/Kaazmo7/fieldwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaazmo7/fieldwarden/actions/workflows/ci.yml)

A host-based endpoint detection agent for OT/ICS environments. Five
detectors, each modeled on a real, publicly documented ICS intrusion
(TRITON/TRISIS, EKANS/Snake ransomware, INCONTROLLER/PIPEDREAM), running
over process, file, and network telemetry read straight from `/proc` and
inotify -- no `sysinfo`/`procfs` crate, no EDR framework. Detect-only today,
with the response layer already architected for the enforcing mode that
comes next.

```
$ fieldwarden demo
```

![FieldWarden catching a masquerading binary, an OT process spawning a shell, an ICS kill-list sweep, mass file tampering, and network reconnaissance -- all against real host telemetry](docs/demo-alerts.svg)

## Why this exists

Real EDR agents don't run on PLCs -- a safety controller can't host a
security agent, and most fielded ICS devices barely run a full OS at all.
What an OT-EDR actually protects is the Windows/Linux engineering
workstations, HMIs, and historians that talk to those controllers: the exact
machines TRITON, EKANS, and INCONTROLLER all landed on first. This project
builds that agent from first principles -- its own `/proc` polling, its own
inotify wiring, its own detection logic -- against **general host
telemetry**, deliberately not Windows-specific, so the same event model and
detector trait can grow a Windows ETW-based telemetry source later without
touching a single detector. See "Design notes" below for exactly where that
seam is.

## What it detects

| Detector | MITRE ATT&CK for ICS | Modeled on | Method |
|---|---|---|---|
| `masquerade` | [T0849](https://attack.mitre.org/techniques/T0849/) Masquerading | TRITON/TRISIS (2017) disguised itself as `trilog.exe`; EKANS (2020) disguised itself as `update.exe` | a process running under a trusted name whose binary's SHA-256 doesn't match the known-good hash |
| `ot_process_lineage` | [T0853](https://attack.mitre.org/techniques/T0853/) Scripting / [T0807](https://attack.mitre.org/techniques/T0807/) Command-Line Interface | living-off-the-land footholds inside trusted ICS software | an OT-tagged process (HMI/engineering software) spawning a shell or scripting interpreter |
| `ics_kill_list` | [T0881](https://attack.mitre.org/techniques/T0881/) Service Stop / [T0828](https://attack.mitre.org/techniques/T0828/) Loss of Productivity and Revenue | EKANS/Snake ransomware's hard-coded kill-list of GE/Honeywell ICS process names, walked immediately before encryption | two or more OT-tagged processes exiting within a tight burst window |
| `mass_file_tamper` | [T0809](https://attack.mitre.org/techniques/T0809/) Data Destruction | wiper/ransomware payloads and Industroyer2's wiper component | a burst of writes/deletes touching many distinct files in a watched project directory |
| `host_recon_scan` | [T0846](https://attack.mitre.org/techniques/T0846/) Remote System Discovery | INCONTROLLER/PIPEDREAM's built-in OPC UA / Modbus / CODESYS device-scanning modules | one process connecting to many distinct destinations in a short window |

Every alert carries a `recommended_response` (kill this pid, quarantine this
file, isolate the host) -- see "Response roadmap" below for why none of them
are executed yet.

## Architecture

```
  /proc (poll)         inotify              /proc/net/{tcp,udp} (poll)
       │                  │                          │
       ▼                  ▼                          ▼
 ProcessSource        FileSource               NetworkSource
       │                  │                          │
       └──────────────────┼──────────────────────────┘
                           ▼
                       HostEvent            (normalized, source-agnostic)
                           │
                           ▼
                        Engine ──▶ 5x Detector (masquerade, lineage,
                           │            kill-list, file-tamper, recon)
                           ▼
                      list[Alert]   (severity, MITRE ATT&CK for ICS
                           │         technique, evidence, recommended_response)
                           ▼
                        Responder
                    (NoopResponder: logs the
                     recommendation, acts on nothing)
```

Every telemetry source emits the same flat `HostEvent` enum
([`src/events.rs`](src/events.rs)); detectors ([`src/detectors/`](src/detectors/))
only ever see `HostEvent`s, never raw `/proc` text or inotify masks --
independently unit-testable the same way NetSentry-IDS's `PacketRecord` and
ModbusGuard's `ModbusEvent` decouple detection logic from parsing.
`Engine::observe` ([`src/engine.rs`](src/engine.rs)) re-runs every detector
over the growing event log and dedupes against a `(detector, technique,
timestamp)` key, so a burst-style detector re-deriving the same finding on
every poll tick surfaces it exactly once.

**Host-agnostic by design, not by accident.** `TelemetrySource`
([`src/telemetry/mod.rs`](src/telemetry/mod.rs)) is a three-method trait with
exactly one implementation per source today, all Linux (`ProcessSource`
polls `/proc`, `FileSource` wraps inotify, `NetworkSource` polls
`/proc/net/tcp` and `/proc/net/udp`, ignoring listening and TIME_WAIT
sockets). A Windows deployment needs an
`EtwProcessSource` (the Process-Start/-Stop ETW providers) and an
`EtwFileSource` (the FileIO ETW provider or a minifilter) behind the same
trait -- nothing in `events.rs`, `detectors/`, or `engine.rs` would change.

## Response roadmap

FieldWarden ships **detect-only**. Every detector already computes a
`ResponseRecommendation` as part of its `Alert` --
[`src/response.rs`](src/response.rs)'s `Responder` trait is the seam an
enforcing implementation plugs into, and `NoopResponder`, the only
implementation shipped, logs what *would* happen and touches nothing on the
host. This is deliberate scope, not a missing feature: an `EnforcingResponder`
is a pure addition later, with no changes needed to `Engine`, detectors, or
the alert model. It would fill in as:

- `KillProcess` via `nix::sys::signal::kill(pid, SIGKILL)` -- the exact
  primitive [`demo.rs`](src/demo.rs) already uses to *simulate* the EKANS
  kill-sweep attack scenario; the mechanism exists in this codebase today,
  it's just not wired to `Alert`s yet.
- `QuarantineFile` via a move into a root-owned `0700` directory plus
  `chmod 000`.
- `IsolateHost` via an `nftables` rule inserted through `nft -f -`.

## Quickstart

```bash
cargo build --release

# self-contained demo: real /proc polling, real inotify, real sockets --
# spawns and kills real processes, writes real files, opens real
# connections that reproduce every detector's trigger condition
cargo run -- demo

# JSON output
cargo run -- demo --json

# live agent against this real host (Ctrl+C to stop)
cargo run -- monitor --watch-dir /path/to/project/files
```

`monitor` polls `/proc` and `/proc/net/{tcp,udp}` every 200ms by default
(`--interval-ms`) and watches `--watch-dir` (created if missing) for file
events via inotify. Exit code from `demo` is `1` if any alert fired, `0`
otherwise.

## Testing

32 tests (31 unit tests in `src/`, 1 end-to-end): fast unit tests per detector against synthetic `HostEvent`
sequences (including benign-traffic false-positive checks), real
integration tests per telemetry source that spawn actual child processes,
write actual files, and open actual sockets and assert `/proc`/inotify
genuinely observed them, and one full-stack end-to-end test
([`tests/demo_end_to_end.rs`](tests/demo_end_to_end.rs)) that runs the
exact same code path as `fieldwarden demo` and asserts all 5 detectors fire
with their documented MITRE ATT&CK for ICS technique IDs. Nothing is mocked.

```bash
cargo test
cargo clippy --all-targets   # clean
cargo fmt --check            # clean
```

Highlights: a regression test for `/proc/[pid]/stat`'s comm-field parser
against a process name containing spaces and parens (the naive "split on
first `)`" bug); a real loopback-socket test proving the network source's
edge-triggered dedup reports a long-lived connection once, not every poll;
and the masquerade detector's test suite includes a genuinely legitimate
`trilog.exe` run alongside the impostor, so "doesn't false-positive on the
real thing" is asserted, not assumed.

## Design notes / limitations

- **Poll-based, not event-driven, for process and network telemetry.**
  `/proc` has no equivalent of inotify for process lifecycle or socket
  changes short of netlink's process/socket connectors (root-only) or eBPF.
  A process or connection whose entire lifetime falls between two polls is
  invisible -- the same class of gap NetSentry-IDS's detectors document for
  heuristic thresholds, stated here rather than papered over.
- **inotify doesn't attribute file events to a pid.** That needs fanotify
  with `FAN_REPORT_PID` (Linux 5.15+, `CAP_SYS_ADMIN`) or an LSM/eBPF hook.
  `correlate_pid_by_open_fd` ([`src/telemetry/file.rs`](src/telemetry/file.rs))
  is a best-effort, explicitly-labeled-racy substitute: scan every process's
  open file descriptors at the moment of the event. A hit is good evidence;
  a miss is not proof of absence.
- **No exit codes.** A process disappearing from `/proc` between polls is
  reported as an exit either way -- a crash and a clean shutdown look the same.
- **File watching is non-recursive** over a fixed directory list passed at
  startup; a new subdirectory created under a watched directory is not
  automatically picked up.
- **IPv4 only** for the network source (`/proc/net/tcp`/`udp`, not the `6`
  variants) -- a natural, undone extension.
- **The trusted-binary allowlist is a static, in-code list** (four entries,
  two of them the real TRITON/EKANS masquerade names) rather than a live
  file-integrity database. A production deployment would back this with a
  real EDR-style allowlist service; this repo goes deep on the detection
  logic around one small list rather than wide on allowlist management.

## Project layout

```
src/
  events.rs              normalized HostEvent model (process/file/network)
  alerts.rs                Alert / Severity / ResponseRecommendation
  engine.rs                  telemetry -> detectors -> dedup -> responder
  response.rs                   Responder trait; NoopResponder (detect-only)
  output.rs                       hand-rolled ANSI terminal alert table
  demo.rs                            self-contained live attack simulation
  telemetry/
    process.rs              /proc polling, from scratch
    file.rs                   inotify wrapper + best-effort pid correlation
    network.rs                  /proc/net/{tcp,udp} parsing, from scratch
  detectors/
    config.rs                trusted-binary allowlist + OT-tagged process list
    masquerade.rs               T0849
    lineage.rs                    T0853 / T0807
    kill_list.rs                    T0881 / T0828
    file_tamper.rs                     T0809
    recon.rs                              T0846
tests/demo_end_to_end.rs   full-stack test (real telemetry, all 5 detectors)
docs/demo-alerts.svg         rendered terminal output for this README
```

## License

MIT
