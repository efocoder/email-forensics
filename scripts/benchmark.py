#!/usr/bin/env python3
"""Run deterministic synthetic Rust performance cases; no email evidence is read."""
import platform
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
print(f"Environment: {platform.platform()} / {platform.processor() or 'unspecified CPU'}")
subprocess.run(["cargo", "bench", "--locked", "--bench", "performance"], cwd=root, check=True)
