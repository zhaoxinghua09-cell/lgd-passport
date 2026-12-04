#!/bin/sh
# Honest inclusion proofs presented with the wrong tree size, judged by transparency-dev/merkle.
set -e
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
export NOTE_OUT="${NOTE_OUT:-$here/work}"
mkdir -p "$NOTE_OUT"
python3 "$root/emit_size_cases.py" > /dev/null
cd "$here" && GOFLAGS=-mod=mod GOPROXY=https://proxy.golang.org,direct go run .
