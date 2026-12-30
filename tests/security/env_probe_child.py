"""Probe child for the W1 environment proof.

Writes its *effective* environment to the path in argv[1]. Values are written
verbatim; this child is only ever launched with values that the launch policy
already allows (no credentials), and the test additionally checks for leaks.
"""
import json
import os
import sys


def main():
    target = sys.argv[1]
    payload = {
        "pid": os.getpid(),
        "executable": sys.executable,
        "env": dict(os.environ),
        "env_count": len(os.environ),
    }
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, sort_keys=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
