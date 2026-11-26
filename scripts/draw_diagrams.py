#!/usr/bin/env python3
"""Replay the sample timeline and draw the SVGs from REAL results. --check detects stale files."""
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import riskreg as rr  # noqa: E402

TIMELINE = [("day01", "2026-10-01"), ("day08", "2026-10-08"), ("day20", "2026-10-20"), ("day36", "2026-11-05")]
FILL = {"OPEN": "#fde68a", "OVERDUE": "#fca5a5", "ACCEPTED": "#bfdbfe", "CLOSED": "#bbf7d0", "VERIFY": "#e9d5ff"}


def replay():
    cfg = rr.load_config(ROOT / "config")
    exceptions = rr.load_yaml(ROOT / "config/exceptions.yaml")["exceptions"]
    reg, frames = rr.empty_register(), []
    for folder, as_of in TIMELINE:
        reg = rr.ingest(reg, rr.read_snapshot(ROOT / "data" / folder, as_of), cfg, exceptions, as_of)
        frames.append((folder, as_of, reg))
    return cfg, frames


def flight_recorder(frames):
    final = rr.ranked(frames[-1][2])
    height = 130 + len(final) * 130
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="1080" height="{height}" viewBox="0 0 1080 {height}" '
         'font-family="Segoe UI,Arial,sans-serif" font-size="13">',
         f'<rect width="1080" height="{height}" fill="#ffffff"/>',
         '<text x="20" y="30" font-size="19" font-weight="bold" fill="#111827">Risk flight recorder: evidence changes, the register reacts</text>']
    for i, (folder, as_of, _) in enumerate(frames):
        o.append(f'<text x="{250 + i * 205}" y="66" font-weight="bold" fill="#111827">{folder}  {as_of}</text>')
    for j, base in enumerate(final):
        y = 82 + j * 130
        o.append(f'<text x="20" y="{y + 30}" font-weight="bold" fill="#111827">{base["business_unit"]}</text>'
                 f'<text x="20" y="{y + 50}" fill="#475569">{base["id"]}</text>'
                 f'<text x="20" y="{y + 70}" fill="#475569">{escape(base["scenario"])}</text>')
        for i, (_, _, reg) in enumerate(frames):
            r, x = reg["risks"][base["id"]], 250 + i * 205
            state = "OVERDUE" if r["overdue"] else r["status"]
            o.append(f'<rect x="{x}" y="{y}" width="185" height="118" rx="6" fill="{FILL[state]}" stroke="#334155"/>'
                     f'<text x="{x + 10}" y="{y + 20}" font-weight="bold" fill="#111827">{state}</text>')
            score = "last score " if r["status"] == "CLOSED" else "residual "
            detail = [f'{score}{r["score"]["residual"]} {r["rating"]}', f'due {r["due"]}']
            for cloud in ("aws", "azure", "gcp"):
                states = [reg["findings"][k]["state"] for k in r["finding_keys"] if reg["findings"][k]["cloud"] == cloud]
                if states:
                    detail.append(f'{cloud}: {", ".join(states)}')
            for n, text in enumerate(detail):
                o.append(f'<text x="{x + 10}" y="{y + 40 + n * 16}" fill="#111827">{escape(text)}</text>')
            if i:
                o.append(f'<path d="M{x - 17} {y + 54} h12 m-5 -5 l5 5 l-5 5" stroke="#334155" fill="none"/>')
    o.append(f'<text x="20" y="{height - 18}" fill="#475569">Synthetic data. CLOSED needs positive evidence; '
             'a missing export (day20 Azure, day36 AWS and Azure) changes no finding.</text></svg>')
    return "\n".join(o) + "\n"


if __name__ == "__main__":
    cfg, frames = replay()
    outputs = {"flight-recorder.svg": flight_recorder(frames),
               "heatmap-day20.svg": rr.heatmap(frames[2][2], cfg["policy"])}
    stale = False
    for name, text in outputs.items():
        target = ROOT / "docs" / name
        if "--check" in sys.argv:
            stale |= not target.is_file() or target.read_text(encoding="utf-8") != text
        else:
            rr.write(target, text)
    print("diagrams are STALE" if stale else "diagrams are current" if "--check" in sys.argv else "diagrams written")
    sys.exit(int(stale))
