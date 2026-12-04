"""One command, every check, one report.

An outsider should not have to read eleven files to decide whether any of this works. This runs each
module as its own process, keeps its exit code and its final RESULT line, and writes a report whose
sha256 lines can be compared across machines.

Exit 0 only if every check that ran passed. A check that could not run (no Go toolchain, no reader) is
reported as SKIPPED and does not turn into a pass.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(HERE, "_reproduce_work")

# (name, argv tail, needs)  ----- needs: "python" | "go" | "reader"
CHECKS = [
    ("issuer",    ["ts_issuer.py", "selftest"], "python+reader"),
    ("checkpoint", ["checkpoint.py"], "python"),
    ("witness",   ["witness.py"], "python"),
    ("c2sp_spec", ["c2sp_spec.py"], "python"),
    ("cosign_forms", ["cosign_forms.py"], "python"),
    ("policy",    ["policy.py"], "python"),
    ("multi_ts",  ["multi_ts.py"], "python"),
    ("scale",     ["batch_issue.py"], "python"),
    ("size",      ["size_binding.py"], "python"),
    ("attest",    ["attest.py"], "python"),
    ("go_note",   ["interop_go/run.sh"], "go"),
    ("go_ecosystem", ["interop_ecosystem/run.sh"], "go"),
    ("go_witness", ["interop_witness/run.sh"], "go"),
    ("go_size",   ["interop_size/run.sh"], "go"),
]


def has_go():
    return shutil.which("go") is not None


def run(name, argv, needs, env):
    if needs == "go" and not has_go():
        return {"name": name, "status": "SKIPPED", "note": "no go toolchain", "code": None}
    if "reader" in needs:
        reader = env.get("TSSIDE_READER")
        if not reader or not os.path.exists(reader):
            return {"name": name, "status": "SKIPPED", "note": "no scitt-cose reader", "code": None}
        argv = argv + [reader, os.path.join(WORK, "issuer")]
    env = dict(env, NOTE_OUT=os.path.join(WORK, "go_" + name))
    os.makedirs(env["NOTE_OUT"], exist_ok=True)
    cmd = (["bash"] + argv) if argv[0].endswith(".sh") else ([sys.executable] + argv)
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=HERE, env=env)
    out = (p.stdout or "") + (p.stderr or "")
    lines = [l for l in out.splitlines() if l.strip()]
    result = next((l for l in reversed(lines) if "RESULT fails=" in l), lines[-1] if lines else "")
    with open(os.path.join(WORK, name + ".log"), "w") as f:
        f.write(out)
    return {"name": name, "status": "PASS" if p.returncode == 0 else "FAIL",
            "code": p.returncode, "result": result.strip(), "seconds": round(time.time() - t0, 2)}


def main():
    os.makedirs(WORK, exist_ok=True)
    env = dict(os.environ)
    env.setdefault("TSSIDE_DIR", HERE)
    local_reader = os.path.join(HERE, "scitt_cose_reader.py")
    if not env.get("TSSIDE_READER") and os.path.exists(local_reader):
        env["TSSIDE_READER"] = local_reader
    env["NOTE_OUT"] = os.path.join(WORK, "go")
    if not has_go():
        env.pop("GOPROXY", None)

    rows = []
    for name, argv, needs in CHECKS:
        sys.stdout.write("  %-14s " % name)
        sys.stdout.flush()
        r = run(name, argv, needs, env)
        rows.append(r)
        print("%-8s %s" % (r["status"], r.get("result") or r.get("note", "")))

    files = {}
    for f in sorted(os.listdir(HERE)):
        if f.endswith(".py") and os.path.isfile(os.path.join(HERE, f)):
            files[f] = hashlib.sha256(open(os.path.join(HERE, f), "rb").read()).hexdigest()

    passed = sum(1 for r in rows if r["status"] == "PASS")
    failed = sum(1 for r in rows if r["status"] == "FAIL")
    skipped = sum(1 for r in rows if r["status"] == "SKIPPED")
    report = {"when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "python": sys.version.split()[0], "platform": sys.platform,
              "passed": passed, "failed": failed, "skipped": skipped,
              "checks": rows, "files": files}
    path = os.path.join(HERE, "_reproduce_work", "report.json")
    with open(path, "w") as f:
        json.dump(report, f, indent=1, sort_keys=True)

    print("")
    print("  PASS %d  FAIL %d  SKIPPED %d" % (passed, failed, skipped))
    print("  report  %s  sha256 %s" % (os.path.relpath(path, HERE),
                                       hashlib.sha256(open(path, "rb").read()).hexdigest()[:16]))
    print("REPRODUCE RESULT pass=%d fail=%d skip=%d" % (passed, failed, skipped))
    return 0 if failed == 0 and passed > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
