# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

An MCP server (Python, stdio by default) exposing the Zscaler Zero Trust Branch (ZTB) REST API as curated tools: **read-only by default**, with opt-in write tools (`--enable-write-tools`, `src/ztb_mcp/tools/write/`). It is meant to stay upstream-compatible with github.com/zscaler/zscaler-mcp-server conventions: `ztb_<verb>_<resource>` tool names, read-only by default, tool annotations on every tool. `README.md` has the user-facing tool list and setup.

## Commands

```sh
uv sync                                    # install deps (incl. dev group)
uv run pytest                              # unit + in-process MCP tests (live tests excluded by default)
uv run pytest tests/test_tools_sites.py::test_list_sites_defaults_send_first_page   # single test
uv run pytest -m live -s                   # tests/test_live.py: every tool once against the real tenant (needs .env)
uv run ruff format . && uv run ruff check --fix .   # format BEFORE check: line length is 110
uv run ztb-mcp                             # run the server on stdio
uv run ztb-mcp --version                   # version comes from pyproject.toml only
uv run ztb-mcp --enable-write-tools triage # opt-in write tools: group or tool names, comma-separated (no "all")
uv run ztb-mcp --transport streamable-http --port 8000   # localhost only, no auth layer yet
uv run python scripts/check_auth.py        # live login + header probe (prints no secrets)
uv run python scripts/tool_protocol.py     # live I/O protocol of all tools -> protocols/<date>.md (git-ignored, real tenant data)
uv run python scripts/find_endpoint.py /api/v3/device -v  # search swagger.json: params + response fields
npx @modelcontextprotocol/inspector uv run --directory "$PWD" ztb-mcp   # interactive debugging
docker build -t ztb-mcp:test --secret id=zscaler_ca,src=certs/zscaler-root-ca.pem .   # stdio-only image (Colima)
uv run pytest -m docker                    # tests/test_docker.py: tools over stdio from ztb-mcp:test, non-root, no local files
```

Config comes from `.env` (see `.env.example`): `ZTB_API_URL`, `ZTB_API_KEY`, optional `ZTB_TIMEOUT`, `ZTB_VERIFY_TLS`, `ZTB_CA_BUNDLE`. `swagger.json` (the ZTB spec, 812 operations) is git-ignored and local only, so `find_endpoint.py` needs a local copy.

## Security rules (non-negotiable)

### Where secrets may live
- `ZTB_API_KEY` (and any future credential) lives **only** in the git-ignored `.env`, or in the server process's environment. It never goes in:
  - source code, tests, fixtures, scripts, docs, `CLAUDE.md` or `README.md`;
  - `.env.example`, which holds placeholders only;
  - commit messages, PR or issue text;
  - command-line arguments, which show up in `ps` and shell history.
- **Don't put secrets in MCP client configs.** `claude mcp add --env ...` and Codex's `~/.codex/config.toml` store values in plaintext files outside this repo. Register the server without env values (`claude mcp add ztb -- uv run --directory <repo> ztb-mcp`) and let it load `.env` itself.
- Never `cat`, print, or paste `.env` or token values, including into Claude's own context. To debug credentials, print only their shape (length, whitespace, quoting), as `scripts/check_auth.py` does for the token.
- New secret settings use `pydantic.SecretStr` and are read with `.get_secret_value()` only at the point of use.
- **Keep secrets out of logs and errors.** Never log request headers, the login request or response body, or the token. Exception messages must not contain secrets; `test_failed_login_does_not_leak_key` guards this for the API key.
- Tests use obviously fake credentials (`"test-key"`, `make_jwt()`). Never save live API responses as fixtures: they contain tenant names, IDs, IPs and secrets. Write synthetic fixtures modeled on the real field names.

### Never commit secrets or internal material
- Before any commit, run `git status` and `git diff --cached`. Stage files by explicit path. Never `git add -f` an ignored file, and never remove `.env`, `.env.*` or `swagger.json` from `.gitignore`.
- `swagger.json` is Zscaler-internal, so it stays local. Don't commit it, paste it into public issues, or vendor parts of it into the repo.
- Real tenant data (customer, site and device names, IPs, IDs) doesn't go in tests, docs, examples or commit messages. Use placeholders such as `branch-1` or `10.0.0.1`.
- **If a secret is ever committed or pushed, treat it as compromised.** First revoke the key in the ZTB admin UI and create a new one. Rewriting git history comes second and doesn't make the old key safe.

### What reaches the LLM
- **Redact every response.** All API data goes through `shaping.redact()`, and list tools also apply a field allowlist. When adding an endpoint, check its response fields for new sensitive keys (PSKs, certificates or cert bundles, private keys, activation codes, session URLs). Extend `_SENSITIVE_KEY` in `shaping.py` and add a case to `tests/test_shaping.py`.
- **Never wrap credential-producing endpoints as tools**: `/api/v3/api-key-auth/*`, `/api/v2/auth/*`, PSE cert bundle download (`/api/v3/Site/{id}/pse/certs`), terminal session initiation, activation-code and password-reset endpoints, or `/broker/*`.
- **Treat API response content as untrusted data.** Site, device, group and policy names come from users and the network, and can carry prompt-injection text. Return it only as JSON values. Never interpolate it into tool descriptions, server `instructions` or other text the LLM reads as guidance.
- **Validate tool inputs.** Use `Literal[...]` and `Field` constraints. Any value placed into a URL path must be URL-encoded (`urllib.parse.quote(value, safe="")`) or validated against a strict pattern, so an ID like `../../api-key-auth/list` can't redirect the request.

### Exposure and transport
- **Read-only by default; write tools are opt-in and guarded.** Every write tool:
  - lives in `tools/write/` and is listed in its module's `TOOLS` and `GROUP`;
  - is registered only if named in `--enable-write-tools` (there is no "all" wildcard);
  - is annotated `read_only_hint=False` with an honest `destructive_hint`/`idempotent_hint`;
  - goes through `_guard.execute()`. Never call `client.write()` from anywhere else.
- **Confirmation comes from the user, not the LLM.**
  - Impactful writes (anything but acknowledge, snooze and similar) set `Plan.confirm=True` and are confirmed via elicitation. The prompt text is built server-side from a fresh GET of the affected objects plus the exact request.
  - The prompt fails closed on clients without elicitation. `--write-confirmation client` is the operator's explicit opt-out.
  - Never add a tool parameter such as `confirm: bool` that the LLM can set to skip this.
- **Plans must be deterministic.** On protocol 2026-07-28 the plan resolver re-runs every round, and the SDK re-asks a question whose text changed. Volatile values (timestamps) go in `Plan.finalize`, not in the body.
- **Updates are read-modify-write** (`merge_update`): GET the raw object, change only the fields the caller passed, send it back. The raw object never leaves the server, so stored secrets (e.g. the BGP password) survive.
- **Never take secrets as tool parameters.** Passwords and keys are set in the admin UI. Elicitation must never ask for them either.
- **Never use mass or "all" endpoints** (`bulkAcknowledgeAll`, `bulkIgnoreAll`, `DELETE /api/v2/group-policies`, `DELETE /api/v3/Staticroute/config/{cluster_id}`, `nac-lite/delete/all`), deprecated endpoints, or machine-to-machine reports. `tests/test_write_framework.py` keeps a denylist; extend it when you find more.
- **Bulk inputs are capped** at `MAX_IDS` (100) and de-duplicated. Unknown IDs stop the call before anything is sent.
- **The client never auto-retries a POST/PATCH that may have reached ZTB** (only 429 and connection-not-made). PUT and DELETE may retry 502–504.
- **TLS:** verification stays on. A certificate error means a trust-store problem, not a reason for `verify=False`: use `truststore`, or `ZTB_CA_BUNDLE`. `ZTB_VERIFY_TLS=false` is for short local debugging only and never goes into committed config or docs.
- **streamable-http has no authentication layer yet.** It binds to `127.0.0.1` only. Never bind it to `0.0.0.0` or expose it through a tunnel, reverse proxy or container port mapping until MCP authorization and host/origin checks are in place.
- **Docker:** the image is stdio-only. No `EXPOSE`, never run it with `-p` or the HTTP transport. `.dockerignore` is an allowlist: don't turn it into a denylist, because `.env`, `swagger.json`, `protocols/` and `certs/` must never reach the build context. CA certificates enter the build only as a BuildKit secret (`--secret id=zscaler_ca`), never via `COPY` or `ARG`.
- **Dependencies:** add them only with `uv add` and commit `uv.lock`. Prefer well-known packages and review what a new dependency pulls in.

## MCP SDK is 2.x, not 1.x

`mcp>=2.4,<3`. Most online examples are 1.x and will not work:
- `FastMCP` is now `from mcp.server.mcpserver import MCPServer`. Host and port go to `run()`, not the constructor.
- Annotations use snake_case: `ToolAnnotations(read_only_hint=True, ...)`.
- Structured output depends on the return type. `TypedDict`, Pydantic models and `dict[str, Any]` produce `structured_content` plus an `outputSchema`. A **bare `dict` does not**.
- `ToolError` is in `mcp.server.mcpserver.exceptions`, and the lifespan state is `ctx.request_context.lifespan_context`.
- Tests use `mcp.Client(server)`, which connects to an `MCPServer` instance in-process.
- **Elicitation:** `ctx.elicit()` fails on protocol 2026-07-28 ("no back-channel"), the default between the in-process `Client` and the server. Ask the user through a resolver that returns `Elicit(message, Model)` (`mcp.server.mcpserver.resolve`); `_guard.confirmation_for` does this. Test both modes with `Client(..., mode="legacy")`.
- When unsure, read the installed source under `.venv/lib/python3.*/site-packages/mcp/`. Run Python from the project root: running it inside the `mcp` package dir makes `mcp/types` shadow the stdlib `types`.

## Architecture

Request flow (reads): tool function → `tools/_common.api_get()` → `ZTBClient.get()` → `shaping.*` → tool result.

Write flow (`tools/write/`, see the `_guard.py` docstring):
- A module-level `_plan_x(ctx, <tool args by name>) -> Plan` does the GETs and describes the request.
- The tool has two hidden parameters filled by SDK resolvers before the body runs: `plan: Annotated[Plan, Resolve(_plan_x)]` and `answer: options.confirmation_for(_plan_x)`, which asks the user via elicitation.
- The body is `return await execute(ctx, options, plan, answer, dry_run)`.
- Resolvers work on both protocol generations: a mid-call `elicitation/create`, or an input-required round trip on 2026-07-28+.
- Write modules must not use `from __future__ import annotations`, because the SDK reads the hidden parameters with `get_type_hints` and can't resolve closure names in strings. `test_enabling_a_group_registers_exactly_its_tools` checks that `plan`/`answer` never appear in the input schema.

- **`server.build_server(settings, http_transport=None)`** creates the `MCPServer`. Its lifespan opens one `ZTBClient` and yields `AppContext(client=...)`, which every tool shares. `http_transport` is the test seam: tests pass the respx-mocked transport (`tests/conftest.py` fixtures `settings`, `api`, `transport`; the `api` fixture pre-wires the login route as `api["login"]`).
- **`tools/`** has one module per ZTB area (sites, gateways, routing, telemetry, alarms, devices, policies, recommendations, connection), each with `register(mcp)` and listed in `tools/__init__.py: MODULES`. Tools are closures defined inside `register()`. They take `ctx: Context`, describe parameters with `Annotated[..., Field(description=...)]` and use `annotations=READ_ONLY`. The docstring is the tool description the LLM reads, so write it for tool selection, including which other tool supplies the IDs it needs.
- **`tools/_common.py`** holds what tools reuse instead of re-implementing:
  - Parameter types: `SiteId`, `OptSiteId`, `GatewayId`, `ClusterId`, `Page`, `Limit`, `UUID_PATTERN`. These validate input as well as describe it.
  - `seg()`: URL-encode every value placed in a path.
  - `api_get(..., hint=)`: turns `ZTBError` into `ToolError`, adding the hint on 400/404.
  - `api_get_optional()`: returns `None` for "not configured".
  - `gather()`: runs independent calls concurrently.
  - `cluster_sites()`: maps cluster_id to its site, since gateways only carry a `cluster_id`.
  - `require_one()`: for tools that take "ID or name".
- **Combined tools:** some tools answer one question from several endpoints, such as `ztb_get_routing_status`, `ztb_get_ha_status`, `ztb_get_tunnel_status`, `ztb_get_site` (settings + overview) and `ztb_get_group` (group + referencing policies). Policy tools resolve rule group IDs to names (`policies.group_names`). `ztb_get_gateway_metrics` covers all 14 `/api/argus/v1/*` endpoints and summarizes each series (`telemetry.summarize_series`) instead of returning raw points. Byte columns become `*_gib` plus `used_pct`, and `processes` is condensed by `summarize_processes`.
- **Parsing raw text:** IPsec `tun_status[].status` is strongSwan `swanctl --list-sas` text, parsed by `ipsec.parse_ipsec_status()` (SPIs dropped). It returns `None` for an unknown format, and the tool then falls back to `raw_status`. `include_raw=true` always adds it.
- **`client.ZTBClient`** logs in lazily (`POST /api/v3/api-key-auth/login`, `{"api_key": ...}` → `result.delegate_token`). It sends `authorization: Bearer <token>`; this was verified live, and the raw token without `Bearer` gets a 401. Tokens are JWTs valid for about 1 hour. The client refreshes 60 s before `exp` and re-logs in once on a 401. It retries 429/502–504 and transport errors, and raises `ZTBError` for HTTP errors **and** for `statusCode >= 400` inside a 200 envelope. `get()` returns the **whole body**, not `result`, because some endpoints put `count`/`total` beside `result`. Params set to `None` are dropped.
- **TLS:** `client.tls_verify()` defaults to `truststore` (the OS trust store). This is required because the dev machine runs Zscaler Client Connector SSL inspection, which re-signs certificates with a Zscaler root CA that certifi lacks. `ZTB_CA_BUNDLE` adds a CA on top of the default store (`ssl.create_default_context()` + `load_verify_locations`), for Docker/CI where the OS store lacks the Zscaler root (see Security rules). That path clears `ssl.VERIFY_X509_STRICT`: Python 3.13+ sets it by default, and it rejects the Zscaler Root CA ("Basic Constraints of CA cert not marked critical"). The Colima VM needs the CA too, or image pulls fail with x509 errors (README, Run with Docker).
- **`shaping.py`** applies to every response:
  - `redact()` recursively drops keys matching token, secret, password, api_key, activation_link/code, wireguard keys and similar. ZTB echoes `token`/`refresh_token`/`id_token`/`cluster_token` in envelopes, sites carry `secret_key`, and gateways carry `activation_link`.
  - List tools return `list_result(body, fields=<allowlist>, page, limit)`, which gives `{items, count, page, limit, has_more}`. It omits empty values and expects a **1-based** `page`. Pass `rows=`/`count=` for envelopes `extract_rows` doesn't know, such as alarms' `result.alarms` + `totalAlarmsCount`.
  - Get tools return `clean(record)`: redacted, with empty values removed recursively.

## ZTB API quirks (verify each new endpoint live)

The spec has no host and documents almost no parameter semantics. Before writing a tool, check the endpoint with `find_endpoint.py -v`, then probe it live and print only field names or redacted data, never full raw records.
- **Paging, as verified:**
  - Counted **from 0**: `Site`, `Gateway`, `alarm`, `v3/device`, `groups`, `compromised-device`. Page size is `limit`, except `size` for alarm and groups.
  - Offset-based: `appliance` (`offset`/`pageSize`) and `recommendations/*` (`offset`/`limit`, with `total` in the reply).
  - Every tool exposes a 1-based `page` and converts.
- **Enum values, live-verified and exposed as `Literal[...]`** (anything else returns HTTP 400):
  - Site `gatewayType`: `access` | `isolation`.
  - Alarm `tab`: `active` | `acknowledged`. Alarm `severity`: `critical` | `error` | `warning` | `informational`.
  - Compromised-device `tab`: only `Active`.
  - Device filter fields: the 9 in `devices.FilterField`. Group-by fields: the 16 display names from `/device/group-by/list`, some with spaces (`OS Name`), so they must go through `seg()`.
- **"Not configured" comes back three ways:** HTTP 404, HTTP 400 "No … found" (BGP status), or a 200 envelope with `statusCode: 204` (BGP and OSPF config). Use `api_get_optional()` and report `configured: false` rather than an error.
- **Counts:** the `count` fields of `group-membership/groups` and `device/group-by` disagree with the rows returned, so count locally.
- **Other endpoint quirks:**
  - `siteByID` returns every field twice, at the top level and in `result`.
  - `/Site/{id}/sublocations` returns `{sublocations: [...]}`, unlike the spec.
  - `clusterByName` needs both `cluster_name` and `site_name`; with only the name it returns an empty record (`cluster_id: 0`).
  - `/Gateway/interfaces` needs `gatewayId` or `siteID`.
  - Argus metrics reject ranges over 12 h. Steps are 1 min, or 10 min for QoS.
  - ZTB error messages often end in `\n` or are empty; the client trims them.
  - Bulk alarm and threat actions need `action_taken_user` and `action_taken_time`. The time **must** be `MM/DD/YYYY HH:MM` in UTC (Go layout `01/02/2006 15:04`). ISO 8601 or seconds get HTTP 400, and ZTB returns it as ISO UTC afterwards.
- Never expose machine-to-machine endpoints: `/broker/*`, gateway health heartbeats, cert and password-reset acks.
- In this tenant, site `createdAt`/`updatedAt` are zero dates (`0001-01-01`), so they are excluded from list output.

## Versioning, changelog and contributions

Other people contribute to this repo, so every change follows [CONTRIBUTING.md](CONTRIBUTING.md):
- **Branch and PR.** `main` is protected. Never commit to it directly: create a branch, push it and open a PR. CI must pass: `lint`, `test (3.12)`, `test (3.15)`, `docker` and `changelog`.
- **Changelog.** Every user-visible change adds a line under `## [Unreleased]` in `CHANGELOG.md`, in the right Keep a Changelog group (`Added`/`Changed`/`Deprecated`/`Removed`/`Fixed`/`Security`), written for users. Start breaking changes with **Breaking:**. Changes no user would notice (CI, refactors, tests only) get the `skip-changelog` PR label instead.
- **Version.** It lives only in `pyproject.toml` (`ztb_mcp.__version__`, `--version` and MCP `serverInfo` read it via `importlib.metadata`). Never hard-code it elsewhere. `tests/test_version.py` checks that the version, the server and `CHANGELOG.md` agree.
- **Every PR is released when it merges** (CONTRIBUTING.md, Releasing). Before the user merges a PR that has a changelog entry, add a last commit to it that:
  - checks and updates the README (tool tables and counts, flags, Status line, Roadmap);
  - checks the GitHub About description (`gh repo view --json description`), which no file tracks, and fixes it with `gh repo edit --description` if it no longer matches;
  - sets the next SemVer version in `pyproject.toml` and runs `uv lock`;
  - moves the `Unreleased` entries under `## [X.Y.Z] - YYYY-MM-DD`, with a new empty `Unreleased` above it and updated compare links.

  `skip-changelog` PRs don't bump the version. After the merge, offer to tag `vX.Y.Z` and publish the GitHub release. Never merge yourself.
- **SemVer for an MCP server:** the public API is tool names, parameters and output fields, env vars, CLI flags and the Docker entrypoint. Removing or renaming any of these, changing a type, unit or meaning, or making a parameter required is breaking. While below 1.0, breaking changes bump MINOR.

## Conventions

- Read tools (`tools/*.py`) must be read-only. `tests/test_server.py::test_all_tools_are_read_only` enforces the `ztb_` prefix and `read_only_hint` on the default server. `test_read_modules_never_write` checks statically that they never call `write()`.
- Write tool tests go in `tests/test_write_<group>.py`. Use `Client(build_server(..., write_tools=resolve("<group>")), elicitation_callback=...)`. Assert the exact method, path and body, and whether a prompt was shown. The shared rails (dry run, decline/cancel, fail-closed, both protocol modes, retries) are covered once in `tests/test_write_framework.py`.
- Tool tests go in `tests/test_tools_<area>.py`. They call the tool through `Client(build_server(...))`, assert the exact upstream query params, and assert that sensitive values are absent from `result.content[0].text`.
- Ruff ignores `SIM108` on purpose: use explicit if/else rather than ternaries.
- Log to stderr only. stdout is the MCP protocol channel on stdio.
