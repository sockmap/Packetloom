import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BINARIES = Path(os.environ.get("PACKETLOOM_BIN", ROOT / "build" / "msvc" / "Release"))


def run_tool(name, *arguments):
    return subprocess.run(
        [str(BINARIES / f"{name}.exe"), *map(str, arguments)],
        capture_output=True,
        encoding="utf-8",
        timeout=300,
    )


@pytest.fixture(scope="session")
def captures(tmp_path_factory):
    folder = tmp_path_factory.mktemp("captures")
    result = run_tool("packetloom-synth", folder)
    assert result.returncode == 0, result.stderr
    return folder


@pytest.fixture(scope="session")
def analyze():
    def run(path, *options):
        result = run_tool("packetloom", "analyze", path, "--json", "-", *options)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    return run


@pytest.fixture(scope="session")
def packets():
    def run(path):
        result = run_tool("packetloom", "packets", path)
        assert result.returncode == 0, result.stderr
        return [json.loads(line) for line in result.stdout.splitlines()]

    return run
