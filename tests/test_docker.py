"""Checks the built image: `docker build -t ztb-mcp:test .` then `uv run pytest -m docker`.

Offline: dummy credentials are enough, because the server logs in lazily on the first tool call.
"""

import os
import shutil
import subprocess

import pytest
from mcp import Client, StdioServerParameters

IMAGE = "ztb-mcp:test"

pytestmark = pytest.mark.docker


def _image_available() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


@pytest.fixture(autouse=True)
def _need_image():
    if not _image_available():
        if os.environ.get("ZTB_REQUIRE_DOCKER"):  # CI: a missing image is a failure, not a skip
            pytest.fail(f"docker or the {IMAGE} image is not available")
        pytest.skip(f"docker or the {IMAGE} image is not available")


async def test_image_serves_read_only_tools_over_stdio():
    params = StdioServerParameters(
        command="docker",
        args=[
            "run",
            "-i",
            "--rm",
            "-e",
            "ZTB_API_URL=https://ztb.invalid",
            "-e",
            "ZTB_API_KEY=test-key",
            IMAGE,
        ],
    )
    async with Client(params) as client:
        tools = (await client.list_tools()).tools
    assert len(tools) == 35
    assert all(t.name.startswith("ztb_") and t.annotations.read_only_hint for t in tools)


def test_image_runs_as_non_root_without_local_files():
    out = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "sh", IMAGE, "-c", "id -u; ls -A /app"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    uid, files = out[0], set(out[1:])
    assert uid != "0"
    assert files == {".venv"}  # no .env, swagger.json, protocols/, tests/ or source tree
