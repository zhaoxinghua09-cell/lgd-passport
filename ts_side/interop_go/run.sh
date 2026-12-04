#!/bin/sh
# One command: our note out, Go's verdict back, Go's note in, our verdict back.
# Needs python with cryptography, and a Go toolchain that can reach proxy.golang.org once.
set -e
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
export NOTE_OUT="${NOTE_OUT:-$here/work}"
mkdir -p "$NOTE_OUT"
python3 "$root/emit_note_for_go.py" > "$NOTE_OUT/emitted.json"
(cd "$here" && GOFLAGS=-mod=mod go run . 2>&1 | tee "$NOTE_OUT/go_verdict.txt")
python3 "$root/read_go_note.py"
