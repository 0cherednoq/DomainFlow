"""Apply DNS changes. Edit old, new and target below before running this example."""

import argparse
import asyncio
import sys

from .bootstrap import open_flow
from .settings import load_settings


async def main() -> int:
    settings = load_settings()
    async with open_flow(settings) as flow:
        result = await flow.replace(
            old="old.test",
            new="new.test",
            target="203.0.113.10",
        )

    sys.stdout.write(f"{result.status}\n")
    return 0 if result.status == "succeeded" else 1


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    raise SystemExit(asyncio.run(main()))
