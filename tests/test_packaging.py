"""The sdist and wheel ship only the package, never local secrets or internal material.

uv_build packs the whole module directory and does not read .gitignore, so a stray `.env`, CA
certificate or swagger.json next to the code would be published by `uvx --from git+...` installs
and any upload. These tests build both archives (uv's built-in backend takes well under a second)
and check every member against an allowlist.
"""

import re
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from ztb_mcp import __version__

ROOT = Path(__file__).resolve().parent.parent
UV = shutil.which("uv")
pytestmark = pytest.mark.skipif(UV is None, reason="needs uv on PATH")

SDIST_TOP = {"PKG-INFO", "pyproject.toml", "pyproject.toml.orig", "README.md", "LICENSE"}
DIST_INFO = {"WHEEL", "entry_points.txt", "METADATA", "RECORD", "licenses/LICENSE"}
DECOYS = [
    ".env",
    ".env.local",
    "swagger.json",
    "zscaler-root-ca.pem",
    "client.key",
    "notes.md",
    "certs/ca.txt",
    "protocols/2026-01-01.md",
    ".claude/settings.local.json",
]


def build(project: Path, out: Path) -> tuple[list[str], list[str]]:
    subprocess.run(
        [UV, "build", "--sdist", "--wheel", "--out-dir", str(out), str(project)],
        check=True,
        capture_output=True,
        timeout=300,
    )
    (sdist,) = out.glob("*.tar.gz")
    (wheel,) = out.glob("*.whl")
    with tarfile.open(sdist) as tar:
        sdist_names = [m.name for m in tar.getmembers() if m.isfile()]
    with zipfile.ZipFile(wheel) as zf:
        wheel_names = [n for n in zf.namelist() if not n.endswith("/")]
    return sdist_names, wheel_names


def unexpected(sdist_names: list[str], wheel_names: list[str]) -> list[str]:
    prefix = f"ztb_mcp-{__version__}/"
    dist_info = f"ztb_mcp-{__version__}.dist-info/"
    bad = []
    for name in sdist_names:
        rel = name.removeprefix(prefix)
        if not (rel in SDIST_TOP or re.fullmatch(r"src/ztb_mcp/([a-z_]+/)*[a-z_]+\.py", rel)):
            bad.append(f"sdist: {name}")
    for name in wheel_names:
        ok = (
            re.fullmatch(r"ztb_mcp/([a-z_]+/)*[a-z_]+\.py", name) or name.removeprefix(dist_info) in DIST_INFO
        )
        if not ok:
            bad.append(f"wheel: {name}")
    return bad


def test_built_archives_contain_only_the_package(tmp_path):
    sdist, wheel = build(ROOT, tmp_path / "dist")
    assert unexpected(sdist, wheel) == []
    assert "ztb_mcp/server.py" in wheel and "ztb_mcp/tools/write/_guard.py" in wheel
    assert f"ztb_mcp-{__version__}/src/ztb_mcp/server.py" in sdist


def test_local_secrets_next_to_the_code_are_not_packed(tmp_path):
    # A copy of the project with decoys at the top level and inside the package directory.
    project = tmp_path / "project"
    project.mkdir()
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        shutil.copy(ROOT / name, project / name)
    shutil.copytree(ROOT / "src", project / "src", ignore=shutil.ignore_patterns("__pycache__"))
    for base in (project, project / "src" / "ztb_mcp", project / "src" / "ztb_mcp" / "tools"):
        for decoy in DECOYS:
            path = base / decoy
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("decoy\n")
    sdist, wheel = build(project, tmp_path / "dist")
    assert unexpected(sdist, wheel) == []
    decoy_names = {Path(d).name for d in DECOYS}
    assert not [n for n in sdist + wheel if Path(n).name in decoy_names]
