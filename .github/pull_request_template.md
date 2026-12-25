## What and why

<!-- What does this PR change, and why? Link any issue it closes. -->

## Type of change

- [ ] Fix (PATCH)
- [ ] Feature: new tool, optional parameter or output field (MINOR)
- [ ] Breaking: removes or renames a tool, parameter, output field, env var or CLI flag, or changes a field's meaning (MAJOR; MINOR while below 1.0)
- [ ] No user-visible change (CI, refactor, tests): add the `skip-changelog` label

## Checklist

- [ ] `uv run ruff format . && uv run ruff check .` and `uv run pytest` pass
- [ ] New or changed tools have mocked tests that assert the upstream query and that sensitive values are absent from the output
- [ ] New tools are read-only (`annotations=READ_ONLY`), and their docstrings say which tool supplies the IDs they need
- [ ] New write tools are in `tools/write/`, listed in the module's `TOOLS`, use a `_plan_*` function plus `execute()`, ask for confirmation unless low-impact, and have tests for dry run, decline and the exact request
- [ ] New endpoints were checked for sensitive fields, and `_SENSITIVE_KEY` was extended if needed
- [ ] `CHANGELOG.md` has an entry under `## [Unreleased]`, with **Breaking:** marked where it applies
- [ ] No secrets, `.env` values, `swagger.json` content or real tenant data (names, IPs, IDs) in code, tests, docs or commit messages
- [ ] README tool table and docs updated, if needed
- [ ] Maintainer, before merging: README and GitHub About description rechecked, version bumped in `pyproject.toml` and `uv.lock`, and `Unreleased` moved to a `## [X.Y.Z]` section (skip for `skip-changelog` PRs)
