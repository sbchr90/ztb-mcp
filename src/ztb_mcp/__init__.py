"""MCP server for the Zscaler Zero Trust Branch (ZTB) API."""

from importlib.metadata import PackageNotFoundError, version

try:
    # Single source of truth: [project].version in pyproject.toml.
    __version__ = version("ztb-mcp")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "0.0.0+unknown"
