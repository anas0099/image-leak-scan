from __future__ import annotations

import functools
import shutil
import subprocess

import pytest


@functools.cache
def docker_available() -> bool:
    docker = shutil.which("docker")
    if docker is None:
        return False
    try:
        proc = subprocess.run([docker, "info"], capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    docker_items = [item for item in items if item.get_closest_marker("docker")]
    if docker_items and not docker_available():
        skip = pytest.mark.skip(reason="Docker is not available")
        for item in docker_items:
            item.add_marker(skip)
