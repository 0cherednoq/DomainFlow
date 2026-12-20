"""Read-only replacement preview. Never applies changes or grants approvals."""

import argparse
import asyncio
import json
import sys

from dns.exception import DNSException
from pydantic import ValidationError

from domainflow import DomainFlowError, ReplaceRequest

from .bootstrap import open_flow
from .settings import ConfigurationError, load_settings


async def preview(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old", required=True)
    parser.add_argument("--new", required=True)
    parser.add_argument("--target", help="IPv4 or IPv6 address. Omit to copy existing routes.")
    parser.add_argument("--host", action="append", help="Relative name, repeatable. @ is the apex.")
    args = parser.parse_args(argv)
    try:
        request = ReplaceRequest(
            old=args.old,
            new=args.new,
            target=args.target,
            hosts=tuple(args.host) if args.host else None,
        )
        settings = load_settings()
    except (ValidationError, ConfigurationError):
        sys.stderr.write("Invalid request or configuration. Check the example settings guide.\n")
        return 2

    try:
        async with open_flow(settings) as flow:
            plan = await flow.plan(request)
    except (DNSException, OSError):
        sys.stderr.write("Preview unavailable. Check DNS and network configuration.\n")
        return 1
    except DomainFlowError as error:
        sys.stderr.write(f"Preview unavailable ({error.code}).\n")
        return 1

    # Keep DNS values, confirmation tokens and account IDs out of ordinary logs.
    summary = {
        "sites": len(request.destinations),
        "zone_creation": any(step.group == "dns.ensure_zone" for step in plan.steps),
        "changes": sum(len(item.changes) for item in (plan.preserve, plan.publish) if item),
        "steps": len(plan.steps),
        "warnings": len(plan.warnings),
        "approvals": len(plan.confirmations),
        "blockers": len(plan.blockers),
    }
    sys.stdout.write(json.dumps(summary) + "\n")
    return 1 if plan.blockers else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(preview(sys.argv[1:])))
