"""Pytest configuration for KRYPTRION test suite."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Callable

import pytest


def pytest_asyncio_loop_factories(
    config: pytest.Config,
    item: pytest.Item,
) -> dict[str, Callable[[], asyncio.AbstractEventLoop]]:
    """Use SelectorEventLoop on Windows for live psycopg persistence tests."""
    if sys.platform == "win32" and item.path.name == "test_live_persistence.py":
        return {"selector": asyncio.SelectorEventLoop}
    return {"default": asyncio.new_event_loop}
