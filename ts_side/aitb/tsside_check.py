"""AITB probe: the three ts_side files are the bytes that were published, and their self-tests pass.

Two separate claims, checked separately:
  files  — sha256 of each of the six files equals the value recorded when they were published
  issuer / checkpoint / witness — each self-test prints RESULT fails=0

The issuer self-test needs the profile reader, which is not on this machine; it is run here by
`tsside_issuer` only when TSSIDE_READER points at one, and reported as SKIPPED otherwise. A skip is
not a pass, and the preset counts it as such.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys

DIR = os.environ.get("TSSIDE_DIR", r"C:\Users\SZYL\Doubao\chats\2026-12-04\new-chat-102\ts_side")
EXPECT = {
    "ts_issuer.py": "6b382f48eebc6be926c2dc270956dba43c3e9a6a19bb1c73c782d9cc95ce16cc",
    "checkpoint.py": "86c8bf8e6ca8b980f50d69fc16615ddc7dc9a56b40474a3beb3c7b848c58a68e",
    "witness.py": "31379def49d259102d9ccb202e5fd2bad5757e3414f70fd425e003026901b628",
    "c2sp_spec.py": "3b14fd9bb3734a3c3a197ca24448beb52a2b234d340e69fd14adac53633f17a2",
    "batch_issue.py": "1ebaa65f67d26678f9711d57115ffc3bec00d41f680a674c1c63b3cf373125e0",
    "attest.py": "e4d555b6c94071ba9c01032662c7f44a22f98aa42f236a0170bb9bcea410a044",
    "size_binding.py": "fb13ca34b11d2ec2802ada18279cd9c7bf1d4d8970086e67d8cceb05c77677ce",
    "multi_ts.py": "03cea449a4cf693e4ac1e528ef7f696bd834f373ecfc808a728789a429d0dbad",
    "policy.py": "3d30a3832d6f859e9820591020bb74dde689c9b09ec45849db80ef63b8ca60f7",
    "cosign_forms.py": "8707f1e0a96a48f1407245a237e8aabd1a35ef7c8f0aed90ff39c5f3cc575c38",
    "C2SP_SPEC_20261205.txt": "04a594751110b749b2192c9d716822c8ede8d6ec28d4c031a8691447949e9fc4",
    "TS_SIDE_20261204.txt": "cc0ad428440eafbb931f5c27d9eae4f63b57a96f0138fe4501b3db94ae5b277d",
    "CHECKPOINT_20261205.txt": "e2184d5db840fd54a175e08cb78d6b73c64aca79e2804eeaf9b7d0484b6635e7",
    "WITNESS_20261205.txt": "a9dbe0176a19442a0dd4dbcd5133bdbd65d11b2a478edc1566dd4a613bc3ecc0",
}


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_files():
    bad = []
    for name, want in EXPECT.items():
        p = os.path.join(DIR, name)
        if not os.path.exists(p):
            bad.append(name + ":missing")
            continue
        got = sha(p)
        if got != want:
            bad.append("%s:%s" % (name, got[:16]))
    if bad:
        print("FILES BAD " + " ".join(bad))
        return 1
    print("FILES OK n=%d" % len(EXPECT))
    return 0


def cmd_selftest(which):
    script = {"issuer": "ts_issuer", "c2sp": "c2sp_spec", "cosign": "cosign_forms",
              "policy": "policy",
              "multi_ts": "multi_ts",
              "scale": "batch_issue", "size": "size_binding",
              "attest": "attest"}.get(which, which)
    args = [sys.executable, os.path.join(DIR, script + ".py")]
    if which == "checkpoint":
        args.append(os.path.join(os.environ.get("TEMP", "/tmp"), "ts_side_aitb"))
    out = subprocess.run(args, capture_output=True, text=True, cwd=DIR)
    tail = (out.stdout or out.stderr).strip().splitlines()[-1:] or [""]
    line = tail[0]
    if which == "issuer":
        reader = os.environ.get("TSSIDE_READER")
        if not reader:
            print("ISSUER SKIPPED no reader on this machine")
            return 2
        args = [sys.executable, os.path.join(DIR, "ts_issuer.py"), "selftest", reader,
                os.path.join(os.environ.get("TEMP", "/tmp"), "ts_side_aitb")]
        out = subprocess.run(args, capture_output=True, text=True, cwd=DIR)
        lines = [l for l in ((out.stdout or "") + "\n" + (out.stderr or "")).splitlines() if l.strip()]
        line = lines[-1] if lines else "no-output rc=%d" % out.returncode
    print("%s %s" % (which.upper(), line))
    return 0 if "fails=0" in line else 1


def cmd_reproduce():
    """The one command an outsider runs: every check in one report."""
    out = subprocess.run([sys.executable, os.path.join(DIR, "run_all.py")],
                         capture_output=True, text=True, cwd=DIR)
    text = (out.stdout or "") + (out.stderr or "")
    lines = [l for l in text.splitlines() if l.strip()]
    last = lines[-1] if lines else ""
    ok = "fail=0" in last and "pass=" in last
    print("REPRODUCE %s (%s)" % ("RESULT fails=0" if ok else "RESULT fails=1", last.strip()))
    return 0 if ok else 1


def cmd_go_note():
    """Cross-implementation check: our note judged by Go's signed-note code, and back.

    Skipping is not passing: without a Go toolchain this prints GONOTE SKIPPED and exits 2, which the
    gate records as SKIP rather than PASS.
    """
    if not shutil.which("go"):
        print("GONOTE SKIPPED no go toolchain on this machine")
        return 2
    work = os.path.join(os.environ.get("TEMP", "/tmp"), "ts_side_gonote")
    env = dict(os.environ, NOTE_OUT=work, PATH=os.environ.get("PATH", ""))
    out = subprocess.run(["bash", os.path.join(DIR, "interop_go", "run.sh")],
                         capture_output=True, text=True, cwd=DIR, env=env)
    text = (out.stdout or "") + (out.stderr or "")
    codes = [l for l in text.splitlines() if "RESULT fails=" in l]
    ok = len(codes) == 2 and all(l.rstrip().endswith("fails=0") for l in codes)
    print("GONOTE %s" % ("RESULT fails=0" if ok else "RESULT fails=1 " + " | ".join(codes)))
    return 0 if ok else 1


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "files"
    if what == "files":
        sys.exit(cmd_files())
    if what == "reproduce":
        sys.exit(cmd_reproduce())
    if what == "go_note":
        sys.exit(cmd_go_note())
    sys.exit(cmd_selftest(what))

