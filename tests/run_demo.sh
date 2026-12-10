#!/usr/bin/env bash
# Renders the two fictional demo runs and checks statuses, posture and run comparison.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$(mktemp -d)"
mkdir -p "$OUT/r/2026-12-10-0900" "$OUT/r/2026-12-17-0900"
cp "$ROOT/assets/demo/sample_run1.json" "$OUT/r/2026-12-10-0900/dataset.json"
cp "$ROOT/assets/demo/sample_run2.json" "$OUT/r/2026-12-17-0900/dataset.json"
python3 "$ROOT/scripts/render.py" "$OUT/r/2026-12-10-0900/dataset.json" "$OUT/r/2026-12-10-0900" \
  --banner "DEMO" --today 2026-12-10 --executed-at 2026-12-10T12:00:00+00:00 > "$OUT/run1.txt"
python3 "$ROOT/scripts/render.py" "$OUT/r/2026-12-17-0900/dataset.json" "$OUT/r/2026-12-17-0900" \
  --banner "DEMO" --today 2026-12-17 --executed-at 2026-12-17T12:00:00+00:00 --lang pt > "$OUT/run2.txt"
python3 "$ROOT/tests/check_demo.py" "$OUT"
echo "output kept in $OUT"
