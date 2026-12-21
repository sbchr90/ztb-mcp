"""The version lives only in pyproject.toml; everything else must agree with it."""

import re
import tomllib
from pathlib import Path

from mcp import Client

import ztb_mcp
from ztb_mcp.server import build_server

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")


def test_version_is_semver_and_installed():
    assert SEMVER.match(PYPROJECT_VERSION)
    assert ztb_mcp.__version__ == PYPROJECT_VERSION  # stale? run `uv sync`


async def test_server_reports_package_version(settings, transport):
    async with Client(build_server(settings, http_transport=transport)) as client:
        assert client.server_info is not None
        assert client.server_info.version == PYPROJECT_VERSION


def test_changelog_has_unreleased_and_current_version():
    changelog = (ROOT / "CHANGELOG.md").read_text()
    headings = re.findall(r"^## \[([^\]]+)\]", changelog, flags=re.M)
    assert headings[0] == "Unreleased"
    assert PYPROJECT_VERSION in headings, f"CHANGELOG.md has no section for {PYPROJECT_VERSION}"
    assert f"[{PYPROJECT_VERSION}]: " in changelog, "missing compare/release link at the bottom"
