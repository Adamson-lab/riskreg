#!/usr/bin/env python3
"""LAB: copy config/ to .lab/config and add a SAMPLE compensating control to one scope."""
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
if len(sys.argv) != 3:
    sys.exit("usage: python scripts/whatif.py SCOPE VALID_UNTIL")
scope, valid_until = sys.argv[1:]
out = Path(".lab/config")
out.mkdir(parents=True, exist_ok=True)
for source in (ROOT / "config").glob("*.yaml"):
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    if source.name == "scopes.yaml":
        if scope not in data["scopes"]:
            sys.exit(f"unknown scope '{scope}'")
        data["scopes"][scope]["compensating_controls"] = [
            {"name": "SAMPLE source-IP allowlist", "evidence": "SAMPLE-TICKET-1", "valid_until": valid_until}]
    (out / source.name).write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8", newline="\n")
print(f"wrote .lab/config with a sample control on {scope} until {valid_until}")
