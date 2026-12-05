#!/usr/bin/env python3
# ============================================================================
# ansi2svg.py - turns coloured terminal output into a terminal-window SVG
#
#   netproto tcp | scripts/ansi2svg.py --title "netproto tcp" > docs/img/tcp.svg
#
# Understands the SGR codes netproto uses (bold, dim, 30-37 colours). The SVG
# is self-contained, so GitHub renders it inline in the README.
# ============================================================================
import argparse
import html
import re
import sys

PALETTE = {
    30: "#6e7681", 31: "#ff7b72", 32: "#7ee787", 33: "#e3b341",
    34: "#79c0ff", 35: "#d2a8ff", 36: "#56d4dd", 37: "#f0f6fc",
}
FG = "#c9d1d9"
BG = "#0d1117"
BAR = "#161b22"
SGR = re.compile(r"\x1b\[([0-9;]*)m")
OTHER_ESC = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

CHAR_W = 8.4
LINE_H = 19
PAD = 18
TOP = 44


def parse_line(line, state):
    """Split one line into (text, colour, bold, dim) runs, carrying state across lines."""
    runs = []
    pos = 0
    for m in SGR.finditer(line):
        if m.start() > pos:
            runs.append((line[pos:m.start()], *state))
        codes = [int(c) if c else 0 for c in m.group(1).split(";")]
        for c in codes:
            if c == 0:
                state = [None, False, False]
            elif c == 1:
                state[1] = True
            elif c == 2:
                state[2] = True
            elif 30 <= c <= 37:
                state[0] = c
        pos = m.end()
    if pos < len(line):
        runs.append((line[pos:], *state))
    # expand tabs to 8-column stops, counting only visible characters
    col, expanded = 0, []
    for text, *rest in runs:
        t = ""
        for ch in text:
            if ch == "\t":
                n = 8 - col % 8
                t += " " * n
                col += n
            else:
                t += ch
                col += 1
        expanded.append((t, *rest))
    return expanded, state


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--title", default="netproto")
    ap.add_argument("--width", type=int, default=0, help="columns (default: widest line)")
    args = ap.parse_args()

    raw = sys.stdin.read().replace("\r", "")
    raw = OTHER_ESC.sub(lambda m: m.group(0) if m.group(0).endswith("m") else "", raw)
    lines = raw.rstrip("\n").split("\n")

    state = [None, False, False]
    parsed = []
    cols = 0
    for ln in lines:
        runs, state = parse_line(ln, list(state))
        parsed.append(runs)
        cols = max(cols, sum(len(r[0]) for r in runs))
    cols = max(cols, args.width, 40)

    width = int(cols * CHAR_W + 2 * PAD)
    height = TOP + len(parsed) * LINE_H + PAD

    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        "<style>text{font-family:'JetBrains Mono','Fira Code','DejaVu Sans Mono',Menlo,Consolas,monospace;"
        "font-size:14px;white-space:pre}</style>",
        f'<rect width="{width}" height="{height}" rx="10" fill="{BG}"/>',
        f'<rect width="{width}" height="32" rx="10" fill="{BAR}"/>',
        f'<rect y="22" width="{width}" height="10" fill="{BAR}"/>',
        '<circle cx="20" cy="16" r="6" fill="#ff5f56"/>',
        '<circle cx="40" cy="16" r="6" fill="#ffbd2e"/>',
        '<circle cx="60" cy="16" r="6" fill="#27c93f"/>',
        f'<text x="{width / 2}" y="21" fill="#8b949e" text-anchor="middle" font-size="13">{html.escape(args.title)}</text>',
    ]
    for i, runs in enumerate(parsed):
        y = TOP + (i + 1) * LINE_H - 5
        if not runs:
            continue
        spans = []
        for text, colour, bold, dim in runs:
            if not text:
                continue
            attrs = [f'fill="{PALETTE.get(colour, FG)}"']
            if bold:
                attrs.append('font-weight="bold"')
            if dim:
                attrs.append('opacity="0.6"')
            spans.append(f"<tspan {' '.join(attrs)}>{html.escape(text)}</tspan>")
        out.append(f'<text x="{PAD}" y="{y}" xml:space="preserve">{"".join(spans)}</text>')
    out.append("</svg>")
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
