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
ZTB_LAB_SITE_ID=<uuid> uv run pytest -m live_write -s   # tests/test_live_writes.py: lab writes, ONLY with the user's approval
uv run ruff format . && uv run ruff check --fix .   # format BEFORE check: line length is 110
uv run ztb-mcp                             # run the server on stdio
uv run ztb-mcp --version                   # version comes from pyproject.toml only
uv run ztb-mcp --env-file ~/.config/ztb-mcp/ztb.env   # or ZTB_ENV_FILE; default ./.env. A path only, never a key
uvx --from git+https://github.com/sbchr90/ztb-mcp@vX.Y.Z ztb-mcp --version   # pinned install, no clone
uv build -o /tmp/dist && tar tzf /tmp/dist/*.tar.gz   # tests/test_packaging.py checks the archives' allowlist
uv run ztb-mcp --enable-write-tools triage # opt-in write tools: group or tool names, comma-separated (no "all")
uv run ztb-mcp --transport streamable-http --port 8000   # loopback only; needs ZTB_MCP_HTTP_TOKEN in .env
uv run python scripts/check_auth.py        # live login + header probe (prints no secrets)
uv run python scripts/tool_protocol.py     # live I/O protocol of all tools -> protocols/<date>.md (git-ignored, real tenant data)
uv run python scripts/find_endpoint.py /api/v3/device -v  # search swagger.json: params + response fields
npx @modelcontextprotocol/inspector uv run --directory "$PWD" ztb-mcp   # interactive debugging
docker build -t ztb-mcp:test --secret id=zscaler_ca,src=certs/zscaler-root-ca.pem .   # stdio-only image (Colima)
uv run pytest -m docker                    # tests/test_docker.py: tools over stdio from ztb-mcp:test, non-root, no local files
```

Config comes from `.env` (see `.env.example`): `ZTB_API_URL`, `ZTB_API_KEY`, optional `ZTB_TIMEOUT`, `ZTB_VERIFY_TLS`, `ZTB_CA_BUNDLE`. `config.load_settings()` picks the file: `--env-file`, else `ZTB_ENV_FILE`, else `./.env` (optional). A named file that is missing or unreadable is a `ConfigFileError` (path only in the message), never a silent fallback. `swagger.json` (the ZTB spec, 812 operations) is git-ignored and local only, so `find_endpoint.py` needs a local copy.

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
  - takes `dry_run` and `expected_plan_id` (registration fails otherwise);
  - goes through `_guard.execute()`. Never call `client.write()` from anywhere else: `test_only_the_guard_calls_client_write` checks this statically, and `test_write_tool_bodies_only_call_execute` checks that each tool body is that one call.
- **Confirmation comes from the user, not the LLM.**
  - Impactful writes (anything but acknowledge, snooze and similar) set `Plan.confirm=True` and are confirmed via elicitation. The prompt text is built server-side from a fresh GET of the affected objects plus the exact request.
  - The prompt fails closed on clients without elicitation. `--write-confirmation client` is the operator's explicit opt-out.
  - Never add a tool parameter such as `confirm: bool` that the LLM can set to skip this. `expected_plan_id` only adds a check; it never replaces the prompt.
  - After a "yes", the `approve` resolver rebuilds the plan from a fresh read, and `execute()` blocks if the `plan_id` changed. This is what protects legacy (mid-call) elicitation.
  - A confirmation is never truncated. One longer than `MAX_PROMPT_CHARS` becomes a blocker ("split it into smaller calls"). For bulk plans set `Plan.preview_fields`, so the prompt shows one compact line per target.
- **Plans must be deterministic.** On protocol 2026-07-28 the plan resolver re-runs every round, and the SDK re-asks a question whose text changed. Volatile values (timestamps) go in `Plan.finalize`, not in the body. `plan_id` hashes the tenant, tool, request (preview body), targets, `identity` (default: `current` minus volatile keys such as counters and `last_*` times), dependencies, steps and checks, never a timestamp. If a plan's `current` has other fields that change on their own, pass an explicit `identity`. Volatile *state* (policy hit counts, interface `status` telemetry) never goes in `current` at all: the confirmation is built from `current`, so a moving counter would re-ask every round. Put it in `Plan.observed`, which results return but neither the prompt nor `plan_id` uses.
- **Every plan is bound to a tenant:** plan functions set `tenant_ref=await tenant_of(ctx)`. A plan without one is blocked, and so is one built for a different tenant than the current login.
- **Blockers, not guesses.** Plans report `blockers`, required `checks` (e.g. `freshness_check`, `scope_checks`: an incomplete or conflicting site index fails them) and `no_change`. Any of these means zero writes, and nobody is asked to confirm.
- **Updates are read-modify-write** (`_merge.merge_update(raw, changes, contract, clear=...)`): GET the raw object, change only the fields the caller set, send it back.
  - `changes` is a `Patch` model (`extra="forbid"`). Omitted fields stay as they are, and `false`/`0` are kept. Clearing a field needs `clear_fields`; an explicit null is rejected.
  - Nested objects are merged deeply.
  - The `UpdateContract` lists the PUT fields and maps GET names to PUT names (e.g. rule `dst_zone_negate` -> `dst_zone_group_negate`). A field the caller doesn't change that is missing from the GET or masked (`****`) blocks the send.
  - Update plans set `show_body=False` and `diff=update.diff`: only the redacted diff reaches the LLM. The raw object never leaves the server, so stored secrets survive.
  - A stored secret that the PUT must carry back but the GET names differently (BGP: GET `psk`, PUT `password`; a PUT without it clears the password) is **not** part of the contract or the diff: the plan adds it only on the wire, in `Plan.finalize` (the preview shows a placeholder), and its verify reports whether it survived. In plan identity it appears only as an HMAC fingerprint with a per-process key.
- **Never take secrets as tool parameters.** Passwords and keys are set in the admin UI. Elicitation must never ask for them either.
- **Never use mass or "all" endpoints** (`bulkAcknowledgeAll`, `bulkIgnoreAll`, `DELETE /api/v2/groups`, `DELETE /api/v2/group-policies`, `DELETE /api/v2/group-policy-rules`, `DELETE /api/v3/Staticroute/config/{cluster_id}`, `nac-lite/delete/all`, imports, `removeunusedgroups`, `clearhitcount`), tenant-wide settings (`PUT /api/v3/settings`, `secure-dns`, `PUT /group-membership`), deprecated endpoints (`DELETE /api/v3/Bgp/{id}`, `POST /api/v3/Bgp/bgpstatus`), state changes with no safe read-back or undo (`cluster/restore`, `cluster/download`, per-gateway `Gateway/upgrade`, `sw_image_update`, `initiateFailOpen`, `PATCH Network/enforcement`, `Network/state-transition`, `DELETE Ospf/config`, `importexport`), or machine-to-machine endpoints (`bgpstatusall`, `POST vrrp/vrrpstatus`, `updateVrrpState`, `cluster/ipsec-status`, `execute-cmd`, `troubleshoot/publish`, `bulk-update-tenants-releases`, `gwimages/.../files`, `ClusterGateway/get`, `/api/v3/pub/`). Two denylists enforce this; extend both when you find more:
  - `src/ztb_mcp/denylist.py`, checked by the guard before every send, with method-aware patterns;
  - the static source scan in `tests/test_write_framework.py`.
- **Bulk inputs are capped** at `MAX_IDS` (100) and de-duplicated. Unknown IDs stop the call before anything is sent.
- **The client never auto-retries a write that may have reached ZTB** (only 429 and connection-not-made), unless the plan sets `safe_to_repeat=True`: an idempotent request such as triage `bulkIgnore` or a pure read-modify-write PUT. `client.write(..., safe_to_repeat=False)` is the default. Never set it for action endpoints (a PUT that triggers an upgrade or a resequence).
- **Lost responses are read back, never resent.** `ZTBError.sent` is False (never reached ZTB), True (ZTB answered) or None (it may have arrived). `outcome_unknown` is None or a 5xx. Then the guard runs `Plan.verify` and reports `verified`, "not applied" (phase `failed`) or `unknown`, with `operation_id` and `verify_with`. Give every new plan a `verify` read-back if you can, and a `verify_with` pointer otherwise. Build its result with `_support.readback(phase, **evidence)`, which adds `persisted` and `deployment: "not observable via the ZTB API"`. A `safe_to_repeat` request is first retried by the client (up to `MAX_ATTEMPTS`) and only then read back; tests of such tools assert that count.
- **Unknown tool arguments:** the SDK silently ignores arguments a tool doesn't have (`ArgModelBase` has no `extra="forbid"`). Write tools reject them: `WriteOptions.reject_unknown_arguments` compares the raw `ctx.request_context.params["arguments"]` with the tool's signature. Read tools still ignore them, which is a known limitation and harmless there.
- **Audit events** are one JSON line per write call on the `ztb_mcp.audit` logger: `ts`, `operation_id`, `tenant_ref`, `tool`, `method`, `path`, `targets`, `plan_id` and `phase`, never a body or API text. `server.configure_audit_logging()` gives that logger its own stderr handler, so `--log-level` can't silence it.
- **TLS:** verification stays on. A certificate error means a trust-store problem, not a reason for `verify=False`: use `truststore`, or `ZTB_CA_BUNDLE`. `ZTB_VERIFY_TLS=false` is for short local debugging only and never goes into committed config or docs.
- **streamable-http is loopback only, token-protected and Host/Origin-checked** (`http_auth.py`, tests in `tests/test_http_auth.py`).
  - Binds to `127.0.0.1` (`--host` accepts only `127.0.0.1`/`localhost`). Never add a way to bind `0.0.0.0` or another interface, and never expose it through a tunnel, reverse proxy or container port mapping: that is the user's decision and needs real MCP authorization (OAuth) first.
  - Every request needs `Authorization: Bearer <ZTB_MCP_HTTP_TOKEN>`: a `SecretStr` from `.env` or the environment, never a CLI flag, at least 32 printable characters. Without a valid token the server refuses to start; errors name only its shape. It goes through the SDK's auth path (`auth=AuthSettings(...)` + `StaticTokenVerifier`, `hmac.compare_digest`), with `resource_server_url=None`, so no OAuth metadata is served; `AccessToken.token` is a placeholder, never the token.
  - `TransportSecuritySettings` allows only Host `127.0.0.1:<port>`/`localhost:<port>` (else 421) and the same two `http://` Origins (else 403). Don't widen it with `:*` port wildcards, which the SDK's default uses.
  - Client docs register the token by env-var reference only (`${ZTB_MCP_HTTP_TOKEN}` in `.mcp.json` headers, Codex `bearer_token_env_var`), never as a literal header.
- **Docker:** the image is stdio-only. No `EXPOSE`, never run it with `-p` or the HTTP transport. `.dockerignore` is an allowlist: don't turn it into a denylist, because `.env`, `swagger.json`, `protocols/` and `certs/` must never reach the build context. CA certificates enter the build only as a BuildKit secret (`--secret id=zscaler_ca`), never via `COPY` or `ARG`.
- **Packaging:** uv_build packs the whole `src/ztb_mcp/` directory and ignores `.gitignore`. `[tool.uv.build-backend]` `source-exclude`/`wheel-exclude` drop secrets and internal material, and `tests/test_packaging.py` builds both archives (with decoys planted) against an allowlist: `*.py` under the package, plus `pyproject.toml`, README, LICENSE and metadata. A new non-Python package file needs that allowlist extended on purpose.
- **Prompts and resources** (`prompts.py`, `resources.py`) never call the ZTB API. Prompt text is built from tool names and the user's arguments after strict validation (`MCPError(INVALID_PARAMS)` with a message that doesn't echo the value), never from API data, and never tells the LLM to run a write tool unprompted. Resources are static, server-owned text (the tool map is generated from registered tool names and input schemas). Don't expose tenant data as resources or resource templates: they have no annotations and no confirmation; reads stay tools. A new ID parameter needs an entry in `resources.ID_SOURCES` (or `CHOSEN`), which `test_every_id_source_is_a_registered_read_tool` enforces.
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

Write flow (`tools/write/`, see the `_guard.py` docstring for the full order of checks):
- A module-level `_plan_x(ctx, <tool args by name>) -> Plan` does the GETs and describes the request. It sets `tenant_ref`, plus `blockers`, `checks`, `warnings`, `diff`, `no_change`, `safe_to_repeat`, `verify`/`verify_with` and `recovery` as they apply. For multi-step changes it sets `steps` (sent in order; a failure stops the rest and gives phase `partial` with `created_ids`).
- The tool has two hidden parameters filled by SDK resolvers before the body runs: `plan: Annotated[Plan, Resolve(_plan_x)]` and `answer: options.confirmation_for(_plan_x)`. The latter is two resolvers. `ask` shows the prompt; it is skipped for dry runs, low-impact writes and blocked plans. `approve` re-plans after a yes. `approve` takes the plan function's arguments by name, through a generated `__signature__`.
- The body is `return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)`.
- Results keep `status` (`applied`/`dry_run`/`cancelled`) and add `phase`. Dry run: preview, blocked or no_change map to `dry_run`. Live: blocked, no_change or cancelled map to `cancelled`; accepted, verified or partial map to `applied`. Failed and unknown raise a `ToolError`. `verified` needs a fresh read-back.
- Groups: `KNOWN_GROUPS` in `tools/write/__init__.py` lists the reserved names (`triage`, `configuration`, `groups`, `policies`, `routing`, `upgrades`, `recovery`, `diagnostics`). A group is registered only once its module has tools. All eight are implemented (`MODULES`); `upgrades` is EXPERIMENTAL (mock-tested only, never live); `recovery` (switchover) was lab-tested: ZTB swaps the roles within about a minute, so its read-back polls.
- `tools/write/_support.py` holds what several write modules share: `readback()`, `get_or_status()` (tells 404 and 406 apart from other errors), `constructed()` (a Patch with server-converted values for `merge_update`, e.g. `"any"` -> 0 or a DNS list -> string), and validators for IPs, host names and MACs.
- Write tools that take a tool-facing field name the PUT doesn't use (rule `src_zone_negate`, site `dns_servers`, slot `"any"`) translate it server-side and then call `merge_update` with the PUT names, so the `UpdateContract` stays the single GET->PUT mapping. GETs that lack PUT fields are completed explicitly (rule `type` from the parent policy, rule `site_id` from the site index, network `gateways` from the list row, site cluster-level fields from `clusterByName`) or the field is reported missing and blocks.
- Resolvers work on both protocol generations: a mid-call `elicitation/create`, or an input-required round trip on 2026-07-28+.
- Write modules must not use `from __future__ import annotations`, because the SDK reads the hidden parameters with `get_type_hints` and can't resolve closure names in strings. `test_enabling_a_group_registers_exactly_its_tools` checks that `plan`/`answer` never appear in the input schema.

- **`server.build_server(settings, http_transport=None)`** creates the `MCPServer` and registers tools, then prompts and resources. Its lifespan opens one `ZTBClient` and yields `AppContext(client=...)`, which every tool shares. `http_transport` is the test seam: tests pass the respx-mocked transport (`tests/conftest.py` fixtures `settings`, `api`, `transport`; the `api` fixture pre-wires the login route as `api["login"]`).
- **`tools/`** has one module per ZTB area (connection, sites, gateways, networks, routing, upgrades, health, telemetry, alarms, devices, policies, recommendations), each with `register(mcp)` and listed in `tools/__init__.py: MODULES`. Tools are closures defined inside `register()`. They take `ctx: Context`, describe parameters with `Annotated[..., Field(description=...)]` and use `annotations=READ_ONLY`. The docstring is the tool description the LLM reads, so write it for tool selection, including which other tool supplies the IDs it needs.
- **`tools/_common.py`** holds what tools reuse instead of re-implementing:
  - Parameter types: `SiteId`, `OptSiteId`, `GatewayId`, `ClusterId`, `Page`, `Limit`, `UUID_PATTERN`. These validate input as well as describe it.
  - `seg()`: URL-encode every value placed in a path.
  - `api_get(..., hint=)`: turns `ZTBError` into `ToolError`, adding the hint on 400/404.
  - `api_get_optional()`: returns `None` for "not configured".
  - `api_get_section()` + `section_report()`: for combined tools. A section never raises; it is `ok`, `empty`, `not_configured`, `unsupported` (404 "page not found", 405, 501) or `unavailable` (any other error, message in `errors`).
  - `fetch_all(ctx, path, params, key=, page_key=, size_key=, size=, max_pages=, rows_of=, until=)`: every page of a 0-based paged endpoint. It returns `Fetched(rows, complete, pages, reason)`, and `reason` is `repeated_page`, `conflicting_duplicate`, `count_mismatch` or `max_pages`. Never read just one page of an index.
  - `gather()`: runs independent calls concurrently. `memoized(ctx, key, factory)`: once per tool call.
  - `cluster_index()` / `cluster_sites()`: map cluster_id to its site from every page of `/api/v2/Site/`, since gateways only carry a `cluster_id`. A cluster under two sites is a conflict, left out of `sites`.
  - `require_one()`: for tools that take "ID or name".
- **Combined tools:** some tools answer one question from several endpoints, such as `ztb_get_routing_status`, `ztb_get_ha_status`, `ztb_get_tunnel_status`, `ztb_get_site` (settings + overview) and `ztb_get_group` (group + referencing policies). They report `availability` per section instead of failing as a whole. `ztb_get_ha_status` maps the cluster to its site and pages through `/api/v2/Gateway/?siteID=`; an unknown cluster is an error. It returns `meta` with `complete`, `retrieved_at` and `source_time` (the oldest `last_poll_updated`). `ztb_get_cluster` by ID goes site index → site overview (cluster name) → `clusterByName`, and verifies the returned `cluster_id`.
- **Policy group references** (`policies.resolve_group_names`): names come from the rule's own `*_name` fields first, then every page of `/api/v2/groups` (stopping once all are found), then at most 50 `GET /groups/{id}`. Rules keep the `"<name> (id N)"` strings and add typed `*_group_id` ints. ID 0 goes in `any`, an ID with no group found goes in `unresolved`, and the response has `complete`. Rule lists are ordered by the policy list's order (`policy_sequence`, `order`), then `sequence_number`. `ztb_get_gateway_metrics` covers all 14 `/api/argus/v1/*` endpoints and summarizes each series (`telemetry.summarize_series`) instead of returning raw points. Byte columns become `*_gib` plus `used_pct`, and `processes` is condensed by `summarize_processes`.
- **Parsing raw text:** IPsec `tun_status[].status` is strongSwan `swanctl --list-sas` text, parsed by `ipsec.parse_ipsec_status()` (SPIs dropped). It returns `None` for an unknown format, and the tool then falls back to `raw_status`. `include_raw=true` always adds it.
- **`client.ZTBClient`** derives `tenant_ref` at each login: `"t_" + sha256(host + "\0" + customer_id)[:16]`. It decodes the delegate JWT's `customer_id` claim without verification and never logs the claims. It falls back to a `customer_name` hash, shown in `tenant_ref_source`. It logs in lazily (`POST /api/v3/api-key-auth/login`, `{"api_key": ...}` → `result.delegate_token`). It sends `authorization: Bearer <token>`; this was verified live, and the raw token without `Bearer` gets a 401. Tokens are JWTs valid for about 1 hour. The client refreshes 60 s before `exp` and re-logs in once on a 401. It retries 429/502–504 and transport errors, and raises `ZTBError` for HTTP errors **and** for `statusCode >= 400` inside a 200 envelope. `get()` returns the **whole body**, not `result`, because some endpoints put `count`/`total` beside `result`. Params set to `None` are dropped.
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
  - Live-verified: `/api/v2/Site/` and `/api/v2/Gateway/?siteID=` honour page > 0, and their `result.count` is the (filtered) total. Gateway rows carry `gateway_id`, not `id`.
  - `/api/v2/groups` returns a bare `result` list with no count: page until a short page. It **ignores `site_id`**: the same rows come back with or without it, so don't pass it for lookups.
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
  - `clusterByName` needs both `cluster_name` and `site_name`; with only the name it returns an empty record (`cluster_id: 0`). There is no cluster-by-ID endpoint.
  - `GET /api/v2/Customer/config` returns HTTP 403 for API-key tokens, and it carries Elastic credentials anyway: don't use it. The tenant ID comes from the delegate JWT's `customer_id` claim.
  - Policy rules encode a wildcard as group ID 0: `dst_port_group_name` "All", `ts_group_name` "None", zone names "". `src_port_group_id` is 0 and has no name field. IDs are ints (the spec says string). Zone negation is `src_zone_negate`/`dst_zone_negate`; the PUT body calls it `*_zone_group_negate`.
  - `group-policies` rows are `{policy, policy_rules, hit_count, rks}`; the policy has no site_id and no sequence field. `GET /api/v2/group-policies?site_id=&format=nested` gives one slot per policy or module with a real `sequence_number` (user 1..k, then global, then system at 2147483645..7), and the flat list has the **same order** (live-verified), so the flat order is the evaluation order. A module appears in the flat list as its member policy (`is_module` true, type `user`). Use the nested `sequence_number` where a tool needs real numbers (placement, resequence, the set-based policy PUT). A rule's `sequence_number` is its slot in the **whole site's** order (user, global, system), not within its policy: a new user policy shifts every later rule by one, so never compare sequence numbers across writes, only order. A second rule in a policy gets a slot of its own, can land ahead of other policies, and the flat list then repeats the policy once per slot (lab-verified), so there is no rule-create tool. Rules have no enabled/disabled flag. Every policy in the tenant has exactly one rule.
  - `GET /group-policies/{id}` returns `rks` as `{green, orange, red, yellow}` booleans (the list rows have a string). `rks` are the Ransomware Kill Switch levels a policy is active at; a POST without one is HTTP 400 ("Atleast one RKS state is required"). The policy PUT is set-based (`src/dst_group_id_set`) and needs `rks`, so a metadata update rebuilds it from the policy plus its single rule, and **ZTB replaces the rule** (new `rule_id` and `created_at`, same match; lab-verified). A policy POST with source or destination group ID 0 answers HTTP 500, and an empty `dst_group_id_set` is 400 "dest_groups cant be empty": "any" there is the built-in system group `System-Allow-All-Group` (0.0.0.0/0), as in ZTB's global policies. `System-All-Networks-Group` is not "any" (its member is a placeholder text).
  - The rule GET (list and `/group-policy-rules/{id}`) has **no `type`** (the PUT needs the parent policy's type) and `site_id` may be `""`; IDs are ints and flags bools despite the spec.
  - `/group-policies/policychecker?site_id=&type=user` returns `{invalidations: [{name, type, reason: [str]}], num_groups, num_policies}` (no invalidations key for `type=dns`). Its texts are untrusted: return them as JSON values, labelled "server validation".
  - `GET /api/v2/groups/{id}` answers **HTTP 406 for most `owner: system` groups** (zones, interfaces); user groups answer 200. Use the paged list for types and names. `GET /groups/name/{name}` is 200 with `result` when the name exists and 404 when it doesn't. `member_attributes` is an object: network `{ip_prefix, ip_prefix_local}`, l4port `{port_group: ["tcp:443", "udp:1000-2000"]}`, mac `{macs, macs_local}` (lowercase, colons), domains `{fqdn}`. **Network and MAC writes must send both keys with the same list** (lab-verified): with only `ip_prefix`/`macs`, a POST answers 200 but stores an empty group, and a PATCH empties the group. Renaming a group is refused (HTTP 400 "renaming a group is not allowed"). The GET by ID lacks `policy_count`/`members_count` (the list rows have them).
  - NTP: `GET /api/v2/cluster/ntp-servers/{cluster_id}` uses the envelope key **`response`**, not `result`: `{response: {cluster_id, ntp_servers: "a,b"}}`. The write is `POST /api/v2/cluster/ntp-servers` with the same two fields.
  - Site `siteByID` returns `dns` as a **list** (`[""]` when empty), while `PUT /api/v2/Site/{id}` takes a **comma-separated string** (lab-verified, as is network `per_network_dns`). A site PUT leaves the clusters' NAT, hub and route-sharing values as they were. The site GET lacks `nat_enabled`, `connect_to_hub`, `share_bgp_route_over_vpn` and `share_ospf_route_over_vpn`; they are per cluster (`clusterByName` has them as bools).
  - `GET /api/v2/Network/get/{id}` lacks `gateway_id`; the list by **`?siteId=`** (rows in `result.rows`) has it as a UUID or comma-separated UUID string, which the PUT takes as `gateways`. Listed by `?cluster_id=`, the rows have **no** `gateway_id` (lab-verified). `POST Network/reserveIPByNetwork` only adds; no endpoint removes a reservation, `ip-reservations/{id}` reads back `null`, and the entry shows only in `/Network/assignments/{id}` (empty `assignment_type`): no reservation tool.
  - `GET /api/v3/pbr/interface-monitoring?gateway_id=` has **no envelope**: `{gateway_id, interfaces: [...] | null}`. Each interface's `status` is a JSON string of live telemetry (loss, latency, jitter, score).
  - ZTB has no staging, commit, revision or ETag: config writes apply immediately (`mode="immediate"`). Drift detection is emulated with `plan_id`.
  - `/Gateway/interfaces` needs `gatewayId` or `siteID`.
  - Argus metrics reject ranges over 12 h. Steps are 1 min, or 10 min for QoS.
  - ZTB error messages often end in `\n` or are empty; the client trims them.
  - Bulk alarm and threat actions need `action_taken_user` and `action_taken_time`. The time **must** be `MM/DD/YYYY HH:MM` in UTC (Go layout `01/02/2006 15:04`). ISO 8601 or seconds get HTTP 400, and ZTB returns it as ISO UTC afterwards.
  - **Networks** (`/api/v2/Network/`, the API's name for VLANs): list by `siteId` only; `cluster_id=` returns no rows, so filter clusters locally. `subnet` is the prefix length and `tag` the VLAN ID, both digit strings. In list rows `interface` holds interface **names** (`ge2,ge3` for multi-gateway, same order as `gateway_id`); in `GET /Network/get/{id}` it holds interface **IDs** and the gateway/site fields are missing, so take them from the list row. WAN/HA networks are in the list too (zones `WAN Zone`, `HA Zone`, `HA Data Zone`; WAN rows have a `wan_nexthop_ip`). POST needs `gateways` (one interface per gateway), `name` ≤ 16 chars, and a new network has enforcement on at once. `ip-range-validation` wants the prefix length as `subnet` and reports a network's own range as taken, so it can't check an update (overlaps are checked locally against the site's other networks). A PUT ignores `description` and `tag`, refuses an `ip_range` change ("IpRange can not be changed") and a narrower `subnet`, accepts a wider one (irreversible; the DHCP range stays as it was) and a `default_gateway` inside the range, and stores **any** `zone` string unchecked (`WAN Zone` and unknown names included), so the tool allows only LAN zones the site's LAN networks use.
  - **Static routes** (`/api/v3/Staticroute/`): the identifier is `id`; `static_route_id` is "". There is no GET by ID. POST returns no ID, accepts duplicates (same subnet + next hop) and stores invalid subnets as sent, so plans validate strictly and block duplicates. PUT needs the full body plus `id`: a partial body gives HTTP 400 "Invalid Subnet".
  - **BGP** (`/api/v3/Bgp/`): rows carry the password in **plaintext** as `psk` (redact() drops it; read tools show `authentication_configured`). `bgp_id` is client-chosen and may be ""; `id` is the synthetic `<bgp_id>-<cluster_id>`. POST is unique per `bgp_id` and returns no ID, so the create tool sends a deterministic uuid5. PUT matches by `bgp_id` (unknown: HTTP 500), **clears the password** unless `password` is sent, and **deletes the route filter** unless `route_filter_enabled` + `route_filter` are sent back. DELETE `/Bgp/config/{cluster_id}?bgp_id=` needs a non-empty `bgp_id`, so a peer with an empty one can't be changed or deleted through the API. `bgpstatus` is one status per cluster (HTTP 400 when it has no peers).
  - **OSPF** (`/api/v3/Ospf/`, lab-verified): a cluster has any number of rows (`GET Ospf/config/{cluster_id}` -> `{cluster_id, result: [rows]}`, or `statusCode: 204`). The body names `site_id`, not the cluster. `interface` is `{gateway_id: "ge1,ge2"}`, `network` a comma-separated CIDR list, `area` a number or dotted form. ZTB checks almost nothing (empty or host-bit networks, unknown interfaces, a second router ID per VRF and any `redistribute` text are stored) except an exactly equal network in another row, so plans validate strictly. POST returns no ID. PUT matches by `id`, resets every field it doesn't get (needs `site_id`), and stores `authentication_type` as null when authentication is off. `authentication_password` is the key in **plaintext**, and a PUT without it clears it (sent back via `finalize`, like BGP). `DELETE /api/v3/Ospf/{id}` removes one row (unknown ID: HTTP 500); only the lab test helper uses it. There is no OSPF status endpoint.
  - Field names containing `password` (`has_password`, `password_preserved`) are dropped by `redact()`: name boolean evidence fields without it (`authentication_configured`, `authentication_preserved`).
  - Gateway versions (`/Gateway/releases`, `running_version`) come in mixed formats: compare for equality only, never order them. Cluster upgrade and switchover answer `{statusCode, message, requestKey}` and have no status or cancel API.
  - Interface `if_stats.isp_speedtest_history` is a dict keyed by ISO timestamp. `trigger-speed-test` is limited to 4 per day per interface.
  - `POST /api/v2/dashboard/mssp/policies` (the only configuration history source) returns HTTP 403 for API keys, so there is no history tool.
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
- Write tool tests go in `tests/test_write_<group>.py`, using the helpers in `tests/_write.py` (`call`, `prompt`, `sent`, `other_writes`: a catch-all route that must stay uncalled) and the `no_retry_sleep` fixture. Use `Client(build_server(..., write_tools=resolve("<group>")), elicitation_callback=...)`. Assert the exact method, path and body, and whether a prompt was shown. The shared rails are covered once:
  - `tests/test_write_framework.py`: dry run, decline/cancel, fail-closed, both protocol modes, retries, audit, static checks;
  - `tests/test_write_guard.py`: plan IDs, blockers, drift, tenant binding, lost responses, steps. It calls `execute()` directly with a fake ctx for plans no tool builds yet;
  - `tests/test_write_merge.py`: `merge_update`.
- Tool tests go in `tests/test_tools_<area>.py`. They call the tool through `Client(build_server(...))`, assert the exact upstream query params, and assert that sensitive values are absent from `result.content[0].text`.
- Ruff ignores `SIM108` on purpose: use explicit if/else rather than ternaries.
- Log to stderr only. stdout is the MCP protocol channel on stdio.
