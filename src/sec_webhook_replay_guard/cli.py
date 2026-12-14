"""CLI for sec-webhook-replay-guard."""

from __future__ import annotations

import argparse
import json

from . import __version__
from .core import ReplayGuard


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-webhook-replay-guard", description="Demo webhook nonce replay blocking."
    )
    p.add_argument("--tolerance", type=int, default=300)
    p.add_argument(
        "--deliveries", default="evt-1,evt-1,evt-2", help="comma-separated nonces to simulate"
    )
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    guard = ReplayGuard(tolerance_seconds=args.tolerance)
    import time

    now = time.time()
    results = []
    for nonce in [x.strip() for x in args.deliveries.split(",") if x.strip()]:
        decision = guard.check(nonce, now, now=now)
        if decision.allowed:
            guard.record(nonce, now)
        results.append({"nonce": nonce, **decision.to_dict()})
    print(json.dumps(results, indent=2) if args.json else results)
    return 1 if any(not r["allowed"] for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
