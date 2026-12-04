#!/bin/sh
# Our log, in front of the witness daemon the public witnesses run; then their cosignature in front of us.
set -e
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
export NOTE_OUT="${NOTE_OUT:-$here/work}"
mkdir -p "$NOTE_OUT"
python3 "$root/emit_for_witness.py" > "$NOTE_OUT/emitted.json"
cd "$here" && GOFLAGS=-mod=mod go run . 2>&1 | grep -v '^E[0-9]'
python3 "$root/read_witness_cosign.py"
