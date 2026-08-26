#!/usr/bin/env python3
"""Render docs/demo-alerts.svg -- a terminal-style snapshot of `fieldwarden
demo` catching all five attack scenarios against a live host.

Runs the real `fieldwarden demo` binary (ANSI colors are unconditional in
`src/output.rs`, so this works even though stdout isn't a tty here) and
converts its captured output into an SVG terminal card, matching the visual
style of NetSentry-IDS's and ModbusGuard's Rich-rendered demo captures even
though this is a plain ANSI-escape parser rather than Rich (there's no Rich
in a Rust project) -- same look, independent implementation.
"""
import html
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ANSI_RE = re.compile(r"\x1b\[([0-9;]*)m")

# maps our own output.rs's small ANSI vocabulary to hex colors
COLOR_MAP = {
    "0": None,  # reset
    "1": {"bold": True},
    "2": {"fg": "#8b93a8"},  # dim
    "31": {"fg": "#ff5c5c"},  # red
    "33": {"fg": "#e5c07b"},  # yellow
    "1;31": {"fg": "#ff5c5c", "bold": True},  # bold red
}

BG = "#0d1117"
CARD_BG = "#161b22"
FG_DEFAULT = "#c9d1d9"
FONT = "SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"


def parse_ansi_line(line):
    """Splits one line into (text, style_dict) segments."""
    segments = []
    pos = 0
    style = {}
    for m in ANSI_RE.finditer(line):
        if m.start() > pos:
            segments.append((line[pos : m.start()], dict(style)))
        code = m.group(1)
        if code in ("", "0"):
            style = {}
        else:
            style = dict(COLOR_MAP.get(code, {}))
        pos = m.end()
    if pos < len(line):
        segments.append((line[pos:], dict(style)))
    return segments


def main():
    result = subprocess.run(
        ["cargo", "run", "--quiet", "--", "demo"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,  # merge into one chronologically-ordered stream
        text=True,
    )
    raw = result.stdout
    lines = raw.splitlines()

    line_h = 20
    pad_top = 46
    pad_x = 18
    char_w = 8.4
    width = 1180
    height = pad_top + line_h * len(lines) + 20

    svg_lines = []
    for i, line in enumerate(lines):
        y = pad_top + i * line_h
        x = pad_x
        for text, style in parse_ansi_line(line):
            if not text:
                continue
            fg = style.get("fg", FG_DEFAULT)
            weight = "bold" if style.get("bold") else "normal"
            escaped = html.escape(text).replace(" ", " ")
            svg_lines.append(
                f'<text x="{x:.1f}" y="{y}" fill="{fg}" font-weight="{weight}" '
                f'font-family="{FONT}" font-size="13.5" xml:space="preserve">{escaped}</text>'
            )
            x += char_w * len(text)

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
  <rect width="{width}" height="{height}" rx="10" fill="{BG}"/>
  <rect x="0" y="0" width="{width}" height="34" rx="10" fill="{CARD_BG}"/>
  <rect x="0" y="18" width="{width}" height="16" fill="{CARD_BG}"/>
  <circle cx="20" cy="17" r="6" fill="#ff5f56"/>
  <circle cx="40" cy="17" r="6" fill="#ffbd2e"/>
  <circle cx="60" cy="17" r="6" fill="#27c93f"/>
  <text x="{width/2}" y="21" fill="#8b93a8" font-family="{FONT}" font-size="12" text-anchor="middle">fieldwarden demo</text>
{chr(10).join(svg_lines)}
</svg>
"""

    out = ROOT / "docs" / "demo-alerts.svg"
    out.parent.mkdir(exist_ok=True)
    out.write_text(svg)
    print(f"wrote {out} ({len(lines)} lines, exit code {result.returncode})")


if __name__ == "__main__":
    main()
