# Contributing to ztb-mcp

Thanks for helping. This is an MCP server for the Zscaler Zero Trust Branch (ZTB) API, read-only by default. Contributions are welcome as issues and pull requests.

## Ground rules

- **Read-only by default.** Read tools live in `src/ztb_mcp/tools/*.py`, call only `api_get*` and are annotated `READ_ONLY`. Write tools live only in `src/ztb_mcp/tools/write/`, are registered only when enabled with `--enable-write-tools`, and go through `_guard.execute()` (dry run, confirmation, audit). See the write tool rules in [CLAUDE.md](CLAUDE.md). Please open an issue to discuss a new write tool before writing it.
- **Security rules are non-negotiable.** Read the *Security rules* section of [CLAUDE.md](CLAUDE.md) before your first PR. In short:
  - Never commit secrets, `.env` files, the ZTB `swagger.json`, or real tenant data (customer, site and device names, IPs, IDs). Use placeholders such as `branch-1` or `10.0.0.1`.
  - Every API response goes through `shaping.redact()`. A new endpoint needs a check for sensitive fields.
  - Values placed in URL paths are URL-encoded or strictly validated.
  - Never wrap credential-producing endpoints as tools.
- **Security issues are not reported in public issues.** See [SECURITY.md](SECURITY.md).

## Development setup

You need [uv](https://docs.astral.sh/uv/) and Python 3.12 or newer. Docker (or Colima) is optional.

```sh
git clone https://github.com/sbchr90/ztb-mcp && cd ztb-mcp
uv sync                      # installs runtime and dev dependencies
cp .env.example .env         # only needed for live tests; .env is git-ignored
```

The README's [Development](README.md#development) section has the commands, the code layout and the steps for adding a tool. `CLAUDE.md` documents the architecture and the ZTB API quirks found so far.

## Making a change

1. **Branch** off `main`. `main` is protected, so all changes land through pull requests.
2. **Keep PRs focused**: one feature or fix per PR.
3. **Test.** Add or update mocked tests in `tests/test_tools_<area>.py`. They call the tool through the in-process MCP client, assert the exact upstream query parameters, and assert that sensitive values are absent from the output. Never save live API responses as fixtures; write synthetic ones modelled on the real field names.
4. **Check locally:**
   ```sh
   uv run ruff format . && uv run ruff check --fix .
   uv run pytest
   ```
   If you have a tenant, also run `uv run pytest -m live -s`. If you changed the `Dockerfile` or packaging, run `docker build -t ztb-mcp:test . && uv run pytest -m docker`.
5. **Update the changelog**: add a line under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md). See below.
6. **Open the PR** and fill in the template. CI must pass: lint, tests on Python 3.12 and 3.15, the Docker image, and the changelog check.
7. **Before merging**, a maintainer finishes the PR as a release (see [Releasing](#releasing-maintainers)). Contributors don't need to do this step.

Commit messages: an imperative summary line of at most 72 characters ("Add ztb_list_vlans tool"), then a short body explaining *why* when it isn't obvious.

## Versioning and the changelog

The project follows [Semantic Versioning](https://semver.org/). The version lives **only** in `pyproject.toml`. The package, `ztb-mcp --version` and the MCP `serverInfo` all read it from there, and `tests/test_version.py` checks that they agree.

For an MCP server, the "public API" is what agents and users depend on: tool names, parameters and output fields, environment variables, CLI flags, and the Docker entrypoint.

| Change | Bump | Examples |
|---|---|---|
| **Breaking** | MAJOR (MINOR while below 1.0) | Removing or renaming a tool, parameter or output field. Changing a parameter's type, or making it required. Changing a field's meaning or unit. Renaming an env var or CLI flag. Dropping a Python version. |
| **Feature** | MINOR | A new tool, a new optional parameter, a new output field, a new transport option. |
| **Fix** | PATCH | Bug fixes, better error messages, clearer tool descriptions, dependency updates, docs. |

**Changelog entries** follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/):
- Add your entry under `## [Unreleased]`, in the matching group: `### Added`, `### Changed`, `### Deprecated`, `### Removed`, `### Fixed` or `### Security`.
- Write for users, not for code review. Say what changed for someone running the server, and name tools in backticks.
- Mark breaking changes with **Breaking:** at the start of the line.
- Leave the version alone while you work. A maintainer bumps it as the last commit before merging (see below).
- Changes nobody using the server would notice (CI tweaks, refactors, test-only changes) may skip the changelog. Add the `skip-changelog` label to the PR. These PRs don't bump the version.

## Releasing (maintainers)

Every PR with a changelog entry is released when it merges. A version bump never gets its own PR. Once the PR is reviewed and CI is green, add one last commit to it:

1. **README:** check that it still matches the change, including the tool tables, tool counts, flags, the Status line and the Roadmap. Also check the repo's GitHub **About** description, which is a repo setting rather than a file (`gh repo edit --description`).
2. **Version:** decide the new version from the `Unreleased` entries, using the table above. Set `version` in `pyproject.toml`, then run `uv lock` so `uv.lock` matches.
3. **Changelog:** in `CHANGELOG.md`:
   - rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`;
   - add a new empty `## [Unreleased]` above it;
   - update the compare links at the bottom.
4. **Merge** once CI is green again. If another PR merged first, rebase and re-number: the version must be one bump above the version on `main`.
5. **Tag** the merge commit and publish the release, using that version's changelog section as the notes:
   ```sh
   git checkout main && git pull
   git tag -a vX.Y.Z -m "vX.Y.Z" && git push origin vX.Y.Z
   gh release create vX.Y.Z --title vX.Y.Z --notes "<that version's CHANGELOG section>"
   ```
