#!/usr/bin/env python3
"""Run each README lab command that has an 'Expected (exit N)' block, in order, and compare.

It executes shell commands: only run it on a README you trust.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATTERN = re.compile(r"^```powershell\n([^\n]+)\n```\n\nExpected \(exit (\d)\):\n\n```text\n(.*?)\n```$", re.S | re.M)
cases = PATTERN.findall((ROOT / "README.md").read_text(encoding="utf-8"))
bad = 0
for command, code, expected in cases:
    actual = re.sub(r"^python ", lambda _: f'"{sys.executable}" ', command)
    run = subprocess.run(actual, shell=True, cwd=ROOT, text=True, encoding="utf-8",
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if run.returncode != int(code) or run.stdout.rstrip().splitlines() != expected.rstrip().splitlines():
        bad += 1
        print(f"MISMATCH: {command}\n--- got (exit {run.returncode})\n{run.stdout}")
print(f"{len(cases) - bad}/{len(cases)} README commands match")
sys.exit(1 if bad or not cases else 0)
