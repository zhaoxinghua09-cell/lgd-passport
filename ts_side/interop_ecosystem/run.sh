#!/bin/sh
# Our checkpoint and 36 consistency proofs, judged by the libraries the C2SP ecosystem runs on.
set -e
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
export NOTE_OUT="${NOTE_OUT:-$here/work}"
mkdir -p "$NOTE_OUT"
python3 "$root/emit_for_ecosystem.py" > "$NOTE_OUT/emitted.json"
cd "$here" && GOFLAGS=-mod=mod go run .
