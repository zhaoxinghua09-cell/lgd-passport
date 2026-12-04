"""AITB counter-image for tsside: change one byte and the byte check must go red.

Copies the six published files to a temp dir, flips one bit inside witness.py, points the same
checker at that copy, and requires the checker to name the file. If the checker still says OK, the
checker is measuring nothing.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.environ.get("TSSIDE_DIR", r"C:\Users\SZYL\Doubao\chats\2026-12-04\new-chat-102\ts_side")


def main():
    tmp = tempfile.mkdtemp(prefix="tsside_neg_")
    try:
        for name in os.listdir(SRC):
            if name in ("ts_issuer.py", "checkpoint.py", "witness.py",
                        "TS_SIDE_20261204.txt", "CHECKPOINT_20261205.txt", "WITNESS_20261205.txt"):
                shutil.copy2(os.path.join(SRC, name), tmp)
        target = os.path.join(tmp, "witness.py")
        with open(target, "rb") as f:
            data = bytearray(f.read())
        data[len(data) // 2] ^= 0x01          # one bit, in the middle of the file
        with open(target, "wb") as f:
            f.write(data)

        env = dict(os.environ, TSSIDE_DIR=tmp)
        out = subprocess.run([sys.executable, os.path.join(HERE, "tsside_check.py"), "files"],
                             capture_output=True, text=True, env=env)
        line = (out.stdout.strip().splitlines() or [""])[-1]
        if line.startswith("FILES BAD") and "witness.py" in line:
            print("NEG OK caught=witness.py")
            return 0
        print("NEG MISSED %s" % line)
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
