#!/usr/bin/env python3
"""Generate terminal-style SVG 'screenshots' for the README from real command output.

Each line is "(color) text"; colors map to a small palette. Output is a dark rounded
terminal card with traffic-light dots. SVG so it renders inline on GitHub."""
import html
from pathlib import Path

PALETTE = {
    "fg": "#d4d4d4", "dim": "#808080", "green": "#6a9955", "cyan": "#4ec9b0",
    "blue": "#569cd6", "yellow": "#d7ba7d", "prompt": "#4ec9b0",
}
CHARW, LH, PADX, TOP, FONT = 8.7, 22, 24, 52, 14


def svg(title, lines):
    width = int(max(len(t) for _, t in lines) * CHARW + PADX * 2)
    width = max(width, 560)
    height = TOP + LH * len(lines) + 20
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="{FONT}">',
        f'<rect width="{width}" height="{height}" rx="10" fill="#1e1e1e"/>',
        f'<rect width="{width}" height="36" rx="10" fill="#2d2d2d"/>',
        f'<rect y="26" width="{width}" height="10" fill="#2d2d2d"/>',
        '<circle cx="20" cy="18" r="6" fill="#ff5f56"/>',
        '<circle cx="40" cy="18" r="6" fill="#ffbd2e"/>',
        '<circle cx="60" cy="18" r="6" fill="#27c93f"/>',
        f'<text x="{width // 2}" y="22" fill="#9a9a9a" text-anchor="middle" font-size="12">{html.escape(title)}</text>',
    ]
    for i, (color, text) in enumerate(lines):
        y = TOP + i * LH
        fill = PALETTE.get(color, PALETTE["fg"])
        out.append(
            f'<text x="{PADX}" y="{y}" fill="{fill}" xml:space="preserve">{html.escape(text)}</text>'
        )
    out.append("</svg>")
    return "\n".join(out)


SHOTS = {
    "interop.svg": (
        "nexus CLI 0.45.0  →  nectere-server",
        [
            ("prompt", "$ nexus auth login --url http://127.0.0.1:8799"),
            ("blue", "› Your one-time code: 9PRTKUNS"),
            ("dim", "  → Approve it at http://127.0.0.1:8799/device?code=9PRTKUNS"),
            ("dim", "  Waiting for approval…"),
            ("green", "✓ Signed in to local as you@localhost (owner)"),
            ("fg", ""),
            ("prompt", "$ nexus devices list"),
            ("blue", "› No devices yet. Run `nexus devices pair` to pair this computer."),
        ],
    ),
    "login.svg": (
        "nectere CLI  →  nectere-server",
        [
            ("dim", "# terminal 1"),
            ("prompt", "$ ./nectere-server"),
            ("fg", "nectere-server listening on 127.0.0.1:8799, public http://127.0.0.1:8799"),
            ("fg", ""),
            ("dim", "# terminal 2"),
            ("prompt", "$ NEXUS_URL=http://127.0.0.1:8799 ./nectere login"),
            ("fg", "Open this to sign in:"),
            ("blue", "  http://127.0.0.1:8799/device?code=2MYNFNJF"),
            ("dim", "and enter code: 2MYNFNJF"),
            ("green", "signed in: you@localhost (tenant local)"),
        ],
    ),
}

if __name__ == "__main__":
    outdir = Path(__file__).resolve().parent.parent / "docs" / "images"
    outdir.mkdir(parents=True, exist_ok=True)
    for name, (title, lines) in SHOTS.items():
        (outdir / name).write_text(svg(title, lines))
        print("wrote", outdir / name)
