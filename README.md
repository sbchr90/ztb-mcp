# ztb-mcp

[![CI](https://github.com/sbchr90/ztb-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/sbchr90/ztb-mcp/actions/workflows/ci.yml)

A [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server for the **Zscaler Zero Trust Branch (ZTB)** API, read-only by default. It lets AI assistants such as Claude Code and Codex answer questions about a ZTB tenant: sites, gateways, HA and routing state, tunnels, telemetry, alarms, devices, segmentation policies and Policy Recommender output.

> **Status:** read-only by default. Started without flags, no tool can change your ZTB configuration. Opt-in [write tools](#write-tools-opt-in) for triage (alarms, compromised devices, Policy Recommender decisions), groups, segmentation policies and configuration (NTP, site and network DNS, DHCP, WAN link monitoring) can be enabled per group or per tool, and impactful changes ask you to confirm.

## What you can ask

- "Summarize my active alarms. Which site has the most critical ones?"
- "Is the HA pair at branch-1 healthy? Which gateway is master?"
- "How are the WAN link and ZIA tunnels on gw-1 doing over the last 6 hours?"
- "Which gateways are behind the latest software release?"
- "What groups is 10.0.0.1 in, and which policy rules apply to it?"
- "How many devices per OS do we have, and are any flagged as compromised?"
- "Summarize pending policy recommendations."

## Tools

There are 35 read tools, all annotated `readOnlyHint`, plus opt-in [write tools](#write-tools-opt-in). List tools return a compact summary in a common format (`items`, `count`, `page`, `limit`, `has_more`, plus `warnings` when the data is incomplete), and get tools return the full record. Tools that combine several endpoints report each part's `availability` (`ok`, `empty`, `not_configured`, `unsupported` or `unavailable`), so one failing endpoint doesn't fail the whole answer.

| Area | Tool | What it returns |
|---|---|---|
| **Connection** | `ztb_check_connection` | Logs in and reports which tenant the server is connected to, with a stable opaque `tenant_ref` |
| **Sites** | `ztb_list_sites` | Sites with gateway mode, status and clusters |
| | `ztb_get_site` | One site, by ID or name: settings plus each cluster's gateways, health, versions and VRRP/BGP state |
| | `ztb_list_site_sublocations` | ZIA sub-locations synced for a site |
| **Gateways** | `ztb_list_gateways` | Gateways with health color, operational and VRRP state, version, IPs, site and cluster |
| | `ztb_get_gateway` | One gateway in full, by ID or name |
| | `ztb_list_gateway_interfaces` | Interfaces with type, admin and operational state, IP, MAC, speed and byte counters |
| | `ztb_list_gateway_releases` | Available software releases, newest first |
| | `ztb_get_cluster` | Cluster configuration, by cluster ID or by cluster and site name: DHCP, DNS, NTP, NAT, WAN monitoring, ZIA tunnel type |
| | `ztb_list_appliances` | Hardware inventory: serial, model, assignment, sync status |
| **Routing & HA** | `ztb_get_routing_status` | BGP sessions and peers, site-to-site BGP, OSPF, site-to-site VPN hubs |
| | `ztb_get_ha_status` | VRRP status and settings, and every member gateway's ID, master/backup role, health and last poll time, with `meta` (complete, retrieved_at, source_time) |
| | `ztb_get_tunnel_status` | A site's DTLS tunnels to ZIA and IPsec tunnels per cluster, with the strongSwan status parsed into IKE/child SAs (state, timers, traffic) |
| **Telemetry** | `ztb_get_gateway_metrics` | CPU, memory, disk, filesystem, interface traffic, WAN quality, ZIA tunnel latency/loss, service status, QoS and more, summarized as latest/min/avg/max for up to 12 h. Memory and filesystem come in GiB with `used_pct`; services as up/down counts plus any that went down |
| **Alarms** | `ztb_list_alarms` | Alarms by site, severity and state, newest first |
| | `ztb_summarize_alarms` | Alarm counts by severity, service, site and gateway, plus the most frequent alarms |
| **Devices** | `ztb_list_devices` | Discovered devices: IP, MAC, category and type, vendor and model, status, network, protection |
| | `ztb_get_device` | One device in full: security attributes, IP allocation, base attributes, data sources |
| | `ztb_list_device_filter_values` | Valid values for device filters (categories, types, …) |
| | `ztb_summarize_devices` | Device counts grouped by OS, vendor, category, network, site, tag, … |
| | `ztb_list_compromised_devices` | Devices flagged as active threats |
| | `ztb_get_device_attributes` | Discovered attributes (mDNS) for a device IP |
| **Policies** | `ztb_list_group_policies` | Segmentation policies with their rules in order, group names and typed group IDs filled in |
| | `ztb_get_group_policy` | One policy in full (template, module ownership, ransomware kill state, every rule field) with hit counts |
| | `ztb_get_group_policy_rule` | One rule in full, group names resolved |
| | `ztb_list_group_policy_rules` | All rules as one list in evaluation order (policy order, then sequence) |
| | `ztb_list_groups` | Groups (devices, networks, domains, ports, zones, …) with members and policy counts |
| | `ztb_get_group` | One group plus the policies that reference it |
| | `ztb_find_groups_for_ip` | Every group an IP (and optionally a port) belongs to |
| | `ztb_list_policy_modules` | Reusable policy modules and the sites they apply to |
| **Recommendations** | `ztb_list_policy_recommendations`, `ztb_get_policy_recommendation` | Suggested deny policies with justification, confidence and status |
| | `ztb_list_group_recommendations`, `ztb_get_group_recommendation` | Suggested device and port groups |
| | `ztb_get_recommendation_metrics` | Recommender counts by status and pending membership changes |

In policy rules, each group reference shows as `"<name> (id N)"` next to the typed ID (`src_group_id` and so on). A wildcard (ZTB stores it as ID 0) is listed in the rule's `any`; an ID no group was found for is listed in `unresolved`, and the response's `complete` is then `false`. ZTB rules have no enabled/disabled flag. Policies are listed in evaluation order: user policies first, then global, then system ones (verified against the sequence numbers ZTB keeps per site).

## Requirements

- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- A ZTB tenant and an API key, created in the ZTB admin portal

## Setup

```sh
git clone <this-repo> ztb-mcp
cd ztb-mcp
uv sync
cp .env.example .env    # then edit .env
```

Put your tenant's API base URL and API key in `.env`:

```sh
ZTB_API_URL=https://<your-tenant>-api.goairgap.com
ZTB_API_KEY=<your API key>
```

Then check that the server can log in:

```sh
uv run python scripts/check_auth.py
```

It prints only the tenant name, the token's lifetime and HTTP status codes, never the key or the token.

### Configuration

| Variable | Default | Purpose |
|---|---|---|
| `ZTB_API_URL` | *(required)* | Base URL of the tenant API: scheme and host, no path |
| `ZTB_API_KEY` | *(required)* | API key, exchanged at startup for a short-lived (about 1 h) token |
| `ZTB_TIMEOUT` | `30` | HTTP timeout in seconds |
| `ZTB_VERIFY_TLS` | `true` | TLS certificate verification. Leave it on. |
| `ZTB_CA_BUNDLE` | *(unset)* | PEM file of extra CAs to trust in addition to the default trust store, e.g. a Zscaler root CA inside Docker or CI |

The server reads `.env` from its working directory. The client commands below start it with `uv run --directory <repo>`, so `.env` is found wherever the client runs.

**Behind Zscaler SSL inspection:** if your machine runs Zscaler Client Connector, TLS traffic is re-signed by a Zscaler root CA. The server uses the operating system's trust store (through [truststore](https://pypi.org/project/truststore/)), so this works on a managed Mac or PC without extra setup. Where that store lacks the CA, set `ZTB_CA_BUNDLE`.

## Connect a client

Replace `/path/to/ztb-mcp` with the absolute path of your clone. The API key stays in `.env`; don't pass it as `--env` or put it in client config files, because those store values in plain text.

**Claude Code**
```sh
claude mcp add ztb -- uv run --directory /path/to/ztb-mcp ztb-mcp
```
Start a new session and run `/mcp` to check that `ztb` is connected.

**Codex**
```sh
codex mcp add ztb -- uv run --directory /path/to/ztb-mcp ztb-mcp
```
or add this to `~/.codex/config.toml`:
```toml
[mcp_servers.ztb]
command = "uv"
args = ["run", "--directory", "/path/to/ztb-mcp", "ztb-mcp"]
```

**MCP Inspector** (a browser UI for calling tools by hand and seeing the raw protocol messages)
```sh
npx @modelcontextprotocol/inspector uv run --directory /path/to/ztb-mcp ztb-mcp
```

### Transports

```sh
uv run ztb-mcp                                       # stdio (default), used by the clients above
uv run ztb-mcp --transport streamable-http --port 8000
```

The HTTP transport has **no authentication yet** and binds to `127.0.0.1` by default. Don't expose it on other interfaces or through a tunnel.

## Write tools (opt-in)

Write tools are **off by default** and invisible to the agent until you enable them when starting the server. Name **groups** or single **tools**, comma-separated. There is deliberately no "all".

```sh
uv run ztb-mcp --enable-write-tools triage
uv run ztb-mcp --enable-write-tools triage,groups,policies
uv run ztb-mcp --enable-write-tools ztb_acknowledge_alarms,ztb_snooze_policy_recommendations
```

| Group | Tool | What it does | Asks you to confirm |
|---|---|---|---|
| `triage` | `ztb_acknowledge_alarms` | Move active alarms to the acknowledged list | no |
| | `ztb_ignore_alarms` | Dismiss alarms (removed from both lists) | yes |
| | `ztb_acknowledge_compromised_devices` | Acknowledge compromised-device threats | no |
| | `ztb_ignore_compromised_devices` | Dismiss compromised-device threats | yes |
| | `ztb_approve_policy_recommendations` | Push recommended deny policies to ZTB (enforced) | yes |
| | `ztb_reject_policy_recommendations` | Reject recommendations permanently | yes |
| | `ztb_snooze_policy_recommendations` | Postpone recommendations for 1–365 days | no |
| | `ztb_approve_group_recommendation` | Push a recommended allow group to ZTB | yes |
| | `ztb_reject_group_recommendation` | Dismiss a group recommendation permanently | yes |
| `groups` | `ztb_create_group` | Create a network, MAC or L4 port group (members validated, name must be free) | yes |
| | `ztb_update_group` | Add, remove or replace a user group's members (ZTB doesn't allow renaming); lists the policies it affects | yes |
| | `ztb_delete_group` | Delete a user group no policy references | yes |
| `policies` | `ztb_create_group_policy` | Create a site user policy (one rule) at the top, bottom, or before/after another policy, active at the Ransomware Kill Switch levels you pick (default green) | yes |
| | `ztb_update_group_policy` | Change a policy's name, description or logging flags; its rule is sent back unchanged (ZTB gives it a new rule ID) | yes |
| | `ztb_update_group_policy_rule` | Change a rule's action, groups, negation flags or logging | yes |
| | `ztb_reorder_group_policies` | Put a site's user policies in a new order | yes |
| | `ztb_delete_group_policy` | Delete a user policy and its rules | yes |
| `configuration` | `ztb_set_cluster_ntp_servers` | Replace a cluster's NTP server list | yes |
| | `ztb_update_site_settings` | Change a site's display name, DNS servers, DNS over HTTPS or DNS-proxy dynamic DNS | yes |
| | `ztb_update_dns_settings` | Set the DNS servers of a site or of one network (VLAN) | yes |
| | `ztb_update_network_dhcp` | Change a network's DHCP service or DHCP profile | yes |
| | `ztb_update_interface_monitoring` | Change a gateway interface's WAN monitoring probe and retries | yes |

Group and policy tools only touch objects you own: user groups of type network, MAC or L4 port, and site user policies that aren't part of a policy module, a template, the Policy Recommender or a shadow policy. Everything else is refused with a blocker. Policy tools take an explicit `"any"` for a wildcard group (source and destination have no default; there it means ZTB's built-in `System-Allow-All-Group`, as in ZTB's own policies), refuse an exact duplicate of an existing rule, and add two labelled extras to the preview: a **prediction (local)** of rules the new one would shadow or be shadowed by (groups compared by ID, not by members), and ZTB's own **server validation** (`policychecker`) of the site as it is now. Cluster-level DNS isn't offered: ZTB changes it only through the full cluster update, which also carries HA switchover and upgrade settings. Two more things are deliberately missing: adding a rule to an existing policy (ZTB evaluates each extra rule in its own slot of the site's order, so it can land ahead of other policies; create another policy instead) and DHCP reservations (ZTB can add them but not remove them, and doesn't read them back).

How they protect your tenant:
- **Confirmation by you, not the model.** Impactful tools show a confirmation prompt (MCP *elicitation*) before anything is sent. The server builds it from a fresh read of the affected objects, plus the exact request and its plan ID. If you decline, nothing changes and the tool tells the agent not to retry. After you confirm, the server reads the objects again and sends nothing if they changed while you were reading.
- **Never a cut-off prompt.** A confirmation lists every target. If it would be too long to review, the call is blocked and the agent is asked to split it into smaller calls.
- **Fails closed.** If your MCP client can't show confirmation prompts, these tools refuse to run. Claude Code and Codex support them. If yours doesn't, or its prompts don't work, start the server with `--write-confirmation client`. The server then relies on your client's own per-tool approval prompt, which shows only the tool arguments, not the server's preview. Don't combine that with auto-approving the tools.
- **Dry run and plan ID.** Every write tool takes `dry_run: true`, which returns the planned request, the current state and a `plan_id` without changing anything. Passing that `plan_id` back as `expected_plan_id` makes the real call refuse to run if anything in the plan changed: the target state, the request or the tenant. ZTB has no revisions or ETags, so this is a read-compare-write check with a short race window. It adds to your confirmation; it never replaces it.
- **Blocked, not guessed.** A plan with blockers (a failed or incomplete check, a different tenant than the plan was built for, a forbidden endpoint) or one that is already satisfied (`no_change`) sends nothing. Unknown tool arguments are rejected, so a misspelt field can't silently drop part of a change.
- **Only what you change.** Updates read the stored object, change only the fields you set and send everything else back as it was; the preview and the result show only the field-level `diff`. A field that is missing from ZTB's answer, masked, or (for site settings) different between the site's clusters blocks the update instead of being guessed.
- **Checked targets.** IDs are looked up first: an unknown ID stops the call before anything is sent. Each call accepts at most 100 IDs, and endpoints that act on "all" items are never used.
- **No blind retries.** A request that may have reached ZTB is never sent twice automatically unless repeating it is harmless (ignoring an already ignored alarm, or an update that sets complete values). If the response is lost, the tool reads the target back instead: it reports the change as `verified`, as not applied, or as unknown, with an `operation_id` and the read tool to check with.
- **Audit log.** Each write call logs one JSON line to stderr, whatever `--log-level` is set to: time, operation ID, tenant reference, tool, method, path, target IDs, plan ID and phase. It never contains the request body.

Every result keeps its `status` (`applied`, `dry_run` or `cancelled`) and adds a `phase` that says what happened: `preview`, `blocked`, `no_change`, `cancelled`, `accepted`, `verified` (a fresh read shows the change) or `partial`. It also carries `plan_id`, `operation_id`, `tenant_ref`, `targets`, and where available `warnings`, `diff`, `results`, `evidence` and `verify_with`. Values that change on their own, such as policy hit counts or live link telemetry, are returned as `observed` but kept out of the confirmation and the plan ID. ZTB applies configuration changes immediately (there is no staging or commit), so `mode` is `immediate`. After a change the tool reads the object back: `evidence.persisted` says whether ZTB stored the new values (for new objects, `evidence` also has the new ID), and `evidence.deployment` is always `not observable via the ZTB API`, because ZTB doesn't report when gateways have applied a change.

Group names reserved for later write tools: `routing`, `upgrades`, `recovery` and `diagnostics`. A group becomes usable only when it has tools.

With a client, add the flag to the server command, for example:
```sh
claude mcp add ztb -- uv run --directory /path/to/ztb-mcp ztb-mcp --enable-write-tools triage
```
With Docker, put it after the image name (`… ztb-mcp --enable-write-tools triage`).

Alarm and threat actions are recorded in ZTB as taken by `ztb-mcp`.

## Run with Docker

The image runs the server on **stdio only**: your MCP client starts the container and talks to it over stdin/stdout. Nothing listens on a port.

### 1. Install a container runtime (macOS)

[Colima](https://github.com/abiosoft/colima) is free and works with the standard `docker` CLI:

```sh
brew install colima docker docker-buildx
mkdir -p ~/.docker/cli-plugins
ln -sfn "$(brew --prefix)/opt/docker-buildx/bin/docker-buildx" ~/.docker/cli-plugins/docker-buildx
colima start
```

### 2. Behind Zscaler SSL inspection: export the root CA

Inside a Linux container, the OS trust store doesn't have the Zscaler root CA. Export it once from the macOS keychain into the git-ignored `certs/` folder:

```sh
mkdir -p certs
security find-certificate -c "Zscaler Root CA" -p /Library/Keychains/System.keychain > certs/zscaler-root-ca.pem
```

If `colima start` or `docker build` can't pull base images (`x509: certificate signed by unknown authority`), the Colima VM needs the CA too:

```sh
colima ssh -- sudo tee /usr/local/share/ca-certificates/zscaler-root-ca.crt < certs/zscaler-root-ca.pem >/dev/null
colima ssh -- sudo update-ca-certificates
colima restart
```

Without SSL inspection, skip this step and leave out the `--secret`, `-v` and `ZTB_CA_BUNDLE` parts below.

### 3. Build

```sh
docker build -t ztb-mcp --secret id=zscaler_ca,src=certs/zscaler-root-ca.pem .
```

The CA is passed as a build secret, used only for downloading packages and never stored in the image. `.dockerignore` is an allowlist, so `.env`, `swagger.json` and `protocols/` never reach the build. The image runs as a non-root user.

### 4. Connect a client

The container reads its settings from your `.env` through `--env-file`. The client config holds only the *path* to that file, never the key.

**Claude Code**
```sh
claude mcp add ztb -- docker run -i --rm \
  --env-file /path/to/ztb-mcp/.env \
  -v /path/to/ztb-mcp/certs/zscaler-root-ca.pem:/certs/ca.pem:ro -e ZTB_CA_BUNDLE=/certs/ca.pem \
  ztb-mcp
```

**Codex** (`~/.codex/config.toml`)
```toml
[mcp_servers.ztb]
command = "docker"
args = [
  "run", "-i", "--rm",
  "--env-file", "/path/to/ztb-mcp/.env",
  "-v", "/path/to/ztb-mcp/certs/zscaler-root-ca.pem:/certs/ca.pem:ro",
  "-e", "ZTB_CA_BUNDLE=/certs/ca.pem",
  "ztb-mcp",
]
```

Notes:
- `-i` is required and `-t` must not be used: a terminal (TTY) corrupts the stdio protocol.
- `ZTB_CA_BUNDLE` adds the CA to the container's default trust store, so the same command also works when traffic isn't inspected.
- Values passed with `--env-file` are visible to `docker inspect` while the container runs. Anyone who can do that can also read `.env`, so this doesn't widen access, but don't run the server on a shared Docker host.
- The HTTP transport isn't supported in the container. Don't add `-p` or `--transport streamable-http`: it has no authentication yet.

## Security

- **Read-only by default:** without `--enable-write-tools`, no tool can create, change or delete anything in ZTB. Write tools are opt-in, confirmed by you and logged; see [Write tools](#write-tools-opt-in).
- **Redaction:** tokens, keys, passwords, PSKs, activation links and WireGuard keys are removed from every response before it reaches the model, including the tokens ZTB echoes back in its responses.
- **Excluded endpoints:** login, API-key, terminal-session and certificate-download endpoints are deliberately not exposed as tools.
- **Input validation:** IDs are checked before they are placed in a request URL, so a crafted ID can't redirect a request to another endpoint.
- **Secrets stay local:** the API key lives only in the git-ignored `.env` and is never logged.

## Development

```sh
uv run pytest                                   # unit tests and in-process MCP tests (mocked ZTB API)
uv run pytest tests/test_tools_alarms.py -k summarize   # a subset
uv run pytest -m live -s                        # every read tool once against your real tenant (needs .env)
ZTB_LAB_SITE_ID=<uuid> uv run pytest -m live_write -s   # writes on a lab site: ztb-mcp-test-* objects + one NTP change, all undone
uv run python scripts/tool_protocol.py          # input/output protocol of every tool -> protocols/ (git-ignored)
uv run ruff format . && uv run ruff check --fix .
```

Layout:

```
src/ztb_mcp/
  server.py     builds the MCP server, CLI and transports
  config.py     settings from environment variables / .env
  client.py     ZTB API client: login, token refresh, retries, TLS, errors
  shaping.py    redaction, field trimming and the common list format
  tools/        one module per area (connection, sites, gateways, routing, telemetry, alarms,
                devices, policies, recommendations); _common.py has shared helpers
  denylist.py   requests no write tool may ever send (mass, settings, machine-to-machine)
  tools/write/  opt-in write tools (triage, groups, policies, configuration); _guard.py:
                gating, confirmation, plan IDs, blockers, dry run, read-back, audit;
                _merge.py: read-modify-write updates; _support.py: shared validators
tests/          respx-mocked tests per tool area and write group, plus test_live.py and
                test_live_writes.py (lab site only, deselected by default)
scripts/        check_auth.py (live login check), find_endpoint.py (search the API spec),
                tool_protocol.py (live input/output protocol of every tool)
```

To add a tool:
1. Find the endpoint with `uv run python scripts/find_endpoint.py <text> -v`. This needs a local copy of the ZTB API spec as `swagger.json` in the repo root; it isn't included in the repo.
2. Probe the endpoint against a tenant. The spec documents very little about parameter values, paging or response shapes, so check those live.
3. Add the tool to the matching module in `src/ztb_mcp/tools/`.
4. Add a mocked test in `tests/test_tools_<area>.py`.

`CLAUDE.md` lists the API quirks found so far and the project's conventions.

## Roadmap

- More write tool groups, using the same opt-in and confirmation model: routing and network config (VLANs, BGP peers, static routes), operational actions (HA switchover, upgrades, speed tests), and device inventory. Network read tools and a configuration snapshot/diff come with them.
- Workflow tools that answer a whole question in one call, e.g. a site health report.
- MCP prompts and resources.
- Authentication for the HTTP transport, and `uvx` packaging. (A local Docker image is done: see [Run with Docker](#run-with-docker).)

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow, the testing and security rules, and how versions and the [changelog](CHANGELOG.md) work. Please report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). This is an independent project, not an official Zscaler product.
