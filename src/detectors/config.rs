//! Shared reference data for the OT-flavored detectors: the "trusted
//! software" allowlist the masquerade detector checks against, and the list
//! of process names treated as OT/engineering software for the lineage and
//! kill-list detectors. Two of the four trusted-binary names below --
//! `trilog.exe` and `update.exe` -- are not invented: they are the exact
//! filenames TRITON/TRISIS (2017, Schneider Electric Triconex safety
//! controllers) and EKANS/Snake ransomware (2020, GE/Honeywell ICS software)
//! disguised themselves as, per public incident analysis (see README
//! "What it detects" for citations). The other two are this repo's own
//! stand-ins for a generic engineering-suite tool and HMI runtime.

use sha2::{Digest, Sha256};

pub struct TrustedBinary {
    pub name: &'static str,
    /// the exact bytes of the legitimate binary. Compared by hash, not by
    /// name -- a file merely *named* `trilog.exe` proves nothing.
    pub legitimate_content: &'static [u8],
    pub note: &'static str,
}

impl TrustedBinary {
    pub fn expected_sha256_hex(&self) -> String {
        let digest = Sha256::digest(self.legitimate_content);
        hex_encode(&digest)
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub const TRUSTED_BINARIES: &[TrustedBinary] = &[
    TrustedBinary {
        name: "trilog.exe",
        legitimate_content: b"#!/bin/sh\necho 'trilog v3.3.6 -- Triconex safety-controller log viewer (legitimate)'\n",
        note: "the exact name TRITON/TRISIS (2017) disguised its payload as, on the Triconex engineering workstation",
    },
    TrustedBinary {
        name: "update.exe",
        legitimate_content: b"#!/bin/sh\necho 'Windows Update helper (legitimate)'\n",
        note: "the exact name EKANS/Snake ransomware (2020) disguised itself as before killing ICS-software processes",
    },
    TrustedBinary {
        name: "plc-config-tool",
        legitimate_content: b"#!/bin/sh\necho 'plc-config-tool v2.1 (legitimate)'\n",
        note: "this repo's stand-in for a generic PLC/engineering-suite configuration utility",
    },
    TrustedBinary {
        name: "hmi-runtime",
        legitimate_content: b"#!/bin/sh\necho 'hmi-runtime v4.0 (legitimate)'\n",
        note: "this repo's stand-in for an HMI runtime process",
    },
];

/// Process names treated as "OT/engineering software" for the lineage
/// detector (should never legitimately spawn a shell) and as "protected"
/// for the kill-list detector (should never all exit in a synchronized
/// burst). `plc-config-tool` and `hmi-runtime` double as trusted-binary
/// names too (see [`TRUSTED_BINARIES`]) -- a real deployment's engineering
/// tools plausibly want both checks, and the demo/test suite deliberately
/// exercises `historian-svc` / `scada-agent` / `alarm-manager` /
/// `data-logger` for the lineage and kill-list scenarios so each detector's
/// demo step stays legible on its own rather than double-firing.
pub const OT_TAGGED_PROCESSES: &[&str] = &[
    "plc-config-tool",
    "hmi-runtime",
    "historian-svc",
    "scada-agent",
    "alarm-manager",
    "data-logger",
];

/// Interpreters an OT-tagged process has no legitimate reason to spawn
/// during normal operation.
pub const SHELL_INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ash",
    "python3",
    "python",
    "perl",
    "powershell.exe",
    "cmd.exe",
];
