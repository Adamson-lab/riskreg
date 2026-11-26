#!/usr/bin/env python3
"""LAB ONLY. Writes a doctored COPY of a register, to show what verify can catch.

--rechain imitates a smarter attacker who also recomputes every hash.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import riskreg as rr  # noqa: E402

source = Path(".lab/register.json")
if not source.is_file():
    sys.exit("run Lab 1 first")
reg = json.loads(source.read_text(encoding="utf-8"))
worst = rr.ranked(reg)[0]
reg["risks"][worst["id"]]["status"] = "CLOSED"
if "--rechain" in sys.argv:
    events, reg["history"] = reg["history"], []
    events[-1]["detail"] = rr.state_hash(reg)
    for e in events:
        rr.append_event(reg, e["as_of"], e["risk"], e["event"], e["detail"])
rr.write(".lab/tampered.json", json.dumps(reg, indent=1, sort_keys=True) + "\n")
print(f"wrote .lab/tampered.json with {worst['id']} falsely CLOSED")
