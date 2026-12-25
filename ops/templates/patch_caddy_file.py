#!/usr/bin/env python3
"""Patch an existing Caddyfile with the rendered Simona routes block."""

import re
import sys
from pathlib import Path

if len(sys.argv) < 2:
    raise SystemExit("Usage: patch_caddy_file.py <caddyfile_path> [marker]")

path = Path(sys.argv[1])
marker = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else "\thandle {\n\t\troot * /var/www/html"
block = sys.stdin.read()
text = path.read_text(encoding="utf-8")

text = re.sub(r"\n?\t# BEGIN SIMONA[\s\S]*?# END SIMONA\n?", "\n", text)

if marker not in text:
    raise SystemExit(f"Insertion marker not found in {path}")

text = text.replace(marker, block + "\n\n" + marker, 1)
path.write_text(text, encoding="utf-8")
