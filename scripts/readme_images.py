"""Regenerate the README images that come from real demo output.

Runs `agentreach demo` with a recording console, saves one terminal screenshot
per demo stage, and draws the before/after chart from remediation/comparison.json.
The logo and pipeline diagram (docs/img/logo.svg, docs/img/pipeline.svg) are
hand-drawn and not touched here.

    .venv/bin/python scripts/readme_images.py
"""
from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import MONOKAI

ROOT = Path(__file__).resolve().parents[1]
IMG = ROOT / "docs" / "img"

# demo stage number -> (file name, window title)
SHOTS = {
    2: ("terminal-analyze.svg", "agentreach analyze"),
    3: ("terminal-remediate.svg", "agentreach remediate"),
    5: ("terminal-detect.svg", "agentreach detect"),
}


def terminal_shots(out_dir: Path) -> Path:
    sys.path.insert(0, str(ROOT))
    import agentreach.cli as cli

    rec = Console(record=True, width=112, file=io.StringIO(), force_terminal=True, color_system="truecolor")
    cli.console = rec
    stage = {"n": 0}
    real_rule = rec.rule

    def flush():
        shot = SHOTS.get(stage["n"])
        text = rec.export_svg(title=shot[1] if shot else "", theme=MONOKAI, clear=True)
        if shot:
            (IMG / shot[0]).write_text(text)

    def rule(title="", *a, **kw):
        flush()
        stage["n"] += 1
        return real_rule(title, *a, **kw)

    rec.rule = rule
    cli.main.main(["demo", "-o", str(out_dir)], standalone_mode=False)
    flush()
    return out_dir / "remediation" / "comparison.json"


# ---- before/after chart: small multiples, one scale per metric (no dual axis) ----
SURFACE = "#191919"
TEXT = "#efefef"
TEXT_2 = "#9c9c9c"
GRID = "#3a3a3a"
BEFORE = "#eb6263"   # categorical red (dark step), always paired with a text label
AFTER = "#338ced"    # categorical blue (dark step)


def chart(comparison: Path) -> None:
    c = json.loads(comparison.read_text())
    b = c["before"]["credential_reach"]
    a = c["after_policy_and_boundary"]["credential_reach"]
    metrics = [
        ("Blast-radius score", b["score"], a["score"]),
        ("Sensitive actions", b["actions"], a["actions"]),
        ("Resources reachable", b["resources"], a["resources"]),
        ("Identities reachable", len(b["identities_reached"]), len(a["identities_reached"])),
    ]
    W, panel_h, top, left, bar_w = 880, 104, 92, 100, 680
    H = top + panel_h * len(metrics) + 40
    pct = round(100 * (1 - a["score"] / b["score"]))
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
        'font-family="Segoe UI, Helvetica, Arial, sans-serif">',
        f'<rect width="{W}" height="{H}" rx="14" fill="{SURFACE}"/>',
        f'<text x="32" y="42" font-size="21" font-weight="600" fill="{TEXT}">'
        f'Blast radius of the lab support agent: before vs after remediation</text>',
        f'<text x="32" y="66" font-size="14" fill="{TEXT_2}">Score {b["score"]} to {a["score"]} '
        f'({pct}% smaller). Each row has its own scale.</text>',
    ]
    for i, (name, before, after) in enumerate(metrics):
        y = top + i * panel_h + 8
        scale = bar_w / max(before, after)
        out.append(f'<text x="32" y="{y + 4}" font-size="15" font-weight="600" fill="{TEXT}">{name}</text>')
        y += 14
        out.append(f'<line x1="{left}" y1="{y}" x2="{left}" y2="{y + 66}" stroke="{GRID}" stroke-width="1"/>')
        for j, (label, val, color) in enumerate((("before", before, BEFORE), ("after", after, AFTER))):
            by = y + 6 + j * 32
            w = max(val * scale, 4)
            out.append(f'<text x="{left - 12}" y="{by + 17}" font-size="13" text-anchor="end" fill="{TEXT_2}">{label}</text>')
            out.append(f'<rect x="{left}" y="{by}" width="{w:.1f}" height="24" rx="4" fill="{color}"/>')
            out.append(f'<text x="{left + w + 10:.1f}" y="{by + 17}" font-size="14" font-weight="600" fill="{TEXT}">{val}</text>')
    out.append(f'<text x="32" y="{H - 16}" font-size="12" fill="{TEXT_2}">Source: agentreach demo, '
               'remediation/comparison.json (credential reach, policy and boundary applied)</text>')
    out.append("</svg>")
    (IMG / "before-after.svg").write_text("\n".join(out) + "\n")


if __name__ == "__main__":
    IMG.mkdir(parents=True, exist_ok=True)
    os.chdir(ROOT)  # relative out dir keeps machine paths out of the images
    chart(terminal_shots(Path("out") / "demo"))
    print("wrote", ", ".join(sorted(p.name for p in IMG.glob("*.svg"))))
