"""Prepare the Windows asyncio wakeup pair before pytest-socket isolates each test."""

import asyncio
import sys
from collections.abc import Callable, Iterator

import pytest

if sys.platform == "win32":
    _loop = pytest.StashKey[asyncio.AbstractEventLoop]()

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_runtest_protocol(item: pytest.Item) -> Iterator[None]:
        if item.get_closest_marker("asyncio") is None:
            yield
            return
        loop = asyncio.new_event_loop()
        item.config.stash[_loop] = loop
        try:
            yield
        finally:
            loop.close()

    def pytest_asyncio_loop_factories(
        item: pytest.Item,
    ) -> dict[str, Callable[[], asyncio.AbstractEventLoop]]:
        return {"windows": lambda: item.config.stash[_loop]}
