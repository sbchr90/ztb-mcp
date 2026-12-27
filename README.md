# ztb-mcp

[![CI](https://github.com/sbchr90/ztb-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/sbchr90/ztb-mcp/actions/workflows/ci.yml)

A [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server for the **Zscaler Zero Trust Branch (ZTB)** API, read-only by default. It lets AI assistants such as Claude Code and Codex answer questions about a ZTB tenant: sites, gateways, networks (VLANs), HA and routing state, static routes and BGP peers, tunnels, telemetry, alarms, devices, segmentation policies, upgrade readiness and Policy Recommender output.

> **Status:** read-only by default. Started without flags, no tool can change your ZTB configuration. Opt-in [write tools](#write-tools-opt-in) for triage (alarms, compromised devices, Policy Recommender decisions), groups, segmentation policies, configuration (NTP, site and network DNS, DHCP, WAN link monitoring, LAN interface admin state and MTU), routing (static routes, BGP peers, OSPF, networks/VLANs), diagnostics (ISP speed test), recovery (HA switchover) and devices (attributes and tags), plus EXPERIMENTAL cluster upgrades, can be enabled per group or per tool, and impactful changes ask you to confirm.

## What you can ask

- "Summarize my active alarms. Which site has the most critical ones?"
- "Is the HA pair at branch-1 healthy? Which gateway is master?"
- "How are the WAN link and ZIA tunnels on gw-1 doing over the last 6 hours?"
- "Which gateways are behind the latest software release?"
- "What groups is 10.0.0.1 in, and which policy rules apply to it?"
- "How many devices per OS do we have, and are any flagged as compromised?"
- "Summarize pending policy recommendations."
- "Give me a health report for branch-1."
- "Is cluster 7 ready to upgrade to the latest release?"
- "Would traffic from 10.0.0.1 to 10.0.0.2 on tcp/443 be allowed at branch-1?" (a local prediction)

## Tools

There are 47 read tools, all annotated `readOnlyHint`, plus opt-in [write tools](#write-tools-opt-in). List tools return a compact summary in a common format (`items`, `count`, `page`, `limit`, `has_more`, plus `warnings` when the data is incomplete), and get tools return the full record. Tools that combine several endpoints report each part's `availability` (`ok`, `empty`, `not_configured`, `unsupported` or `unavailable`), so one failing endpoint doesn't fail the whole answer.

| Area | Tool | What it returns |
|---|---|---|
| **Connection** | `ztb_check_connection` | Logs in and reports which tenant the server is connected to, with a stable opaque `tenant_ref` |
| **Sites** | `ztb_list_sites` | Sites with gateway mode, status and clusters |
| | `ztb_get_site` | One site, by ID or name: settings plus each cluster's gateways, health, versions and VRRP/BGP state |
| | `ztb_list_site_sublocations` | ZIA sub-locations synced for a site |
| **Gateways** | `ztb_list_gateways` | Gateways with health color, operational and VRRP state, version, IPs, site and cluster |
| | `ztb_get_gateway` | One gateway in full, by ID or name |
| | `ztb_list_gateway_interfaces` | Interfaces with ID, type, admin and operational state, IP, MAC, speed, byte counters and the last ISP speed test (`speed_test`) |
| | `ztb_list_gateway_releases` | Available software releases, newest first |
| | `ztb_get_cluster` | Cluster configuration, by cluster ID or by cluster and site name: DHCP, DNS, NTP, NAT, WAN monitoring, ZIA tunnel type |
| | `ztb_list_appliances` | Hardware inventory: serial, model, assignment, sync status |
| **Networks** | `ztb_list_networks` | A site's networks (VLANs, LAN/WAN/HA segments): VLAN ID, range and prefix length, gateway, zone, interface names, DHCP, enforcement state; filter by cluster |
| | `ztb_get_network` | One network in full, with its interface names and gateway IDs |
| **Routing & HA** | `ztb_get_routing_status` | BGP sessions and peers, site-to-site BGP, OSPF, site-to-site VPN hubs |
| | `ztb_get_ha_status` | VRRP status and settings, and every member gateway's ID, master/backup role, health and last poll time, with `meta` (complete, retrieved_at, source_time) |
| | `ztb_get_tunnel_status` | A site's DTLS tunnels to ZIA and IPsec tunnels per cluster, with the strongSwan status parsed into IKE/child SAs (state, timers, traffic) |
| | `ztb_list_static_routes` | A site's static routes (route `id`, subnet, next hop, interface, metric, enabled, sharing); filter by cluster |
| | `ztb_list_bgp_peers`, `ztb_get_bgp_peer` | A cluster's BGP peers with route filters (group names resolved), `authentication_configured` (never the password), `addressable`, and the cluster's session status |
| **Upgrades** | `ztb_get_upgrade_options` | Each member's running and pending version, on-gateway images and capabilities, and the releases; eligibility and intermediate releases are always `unknown` |
| | `ztb_check_upgrade_readiness` | Pass/fail/unknown checks for a target release (health, roles, freshness, pending upgrades, alarms, tunnels, BGP) and `overall` ready/blocked/unknown, plus whether the target image is already on each gateway (`target_image`) |
| | `ztb_get_upgrade_status` | Inferred upgrade phase (`verified`, `in_progress`, `failed`, `unknown`), including a failed download on a gateway, and each gateway's `target_image`: ZTB has no upgrade status API |
| **Health & config** | `ztb_get_site_health_report` | One report per site: site, gateways, HA, tunnels, routing, alarms and updates, each `ok`/`degraded`/`down`/`unknown`/`not_configured` with evidence, plus an overall rollup |
| | `ztb_get_configuration_snapshot` | A redacted snapshot of a cluster's configuration with a sha256 `content_hash` and per-section hashes, for change detection (not a backup) |
| | `ztb_get_configuration_diff` | Compare the configuration now with an earlier snapshot (structured diff) or its hash; `changed` is null when a section couldn't be read |
| | `ztb_predict_policy_decision` | A **local prediction** of which segmentation rule decides traffic between two IPs, or `indeterminate` with the reason: not ZTB's enforcement |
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

## Prompts and resources

Besides tools, the server offers MCP **prompts**: ready-made workflows you can start from your client (in Claude Code, type `/` and pick `mcp__ztb__...`). Each one walks the assistant through the read tools and asks for a structured report. They never run write tools; a change is only made if you ask for it, and impactful ones still ask you to confirm.

| Prompt | Arguments | What it does |
|---|---|---|
| `ztb_triage_site` | `site_id` | Health report, alarms, tunnels, HA, routing and compromised devices for one site, findings most severe first |
| `ztb_investigate_alarms` | `site_id`, `severity` (both optional) | Groups active alarms and looks for their likely causes in gateway metrics, tunnels, routing and devices |
| `ztb_review_upgrade_readiness` | `cluster_id`, `target_version` (optional) | Readiness checks, HA, routing, tunnels and alarms before an upgrade, plus a configuration baseline to diff afterwards |
| `ztb_explain_traffic_decision` | `site_id`, `src_ip`, `dst_ip`, `protocol`, `dst_port` | Which segmentation rule would decide the traffic and why, from `ztb_predict_policy_decision` |

Arguments are validated (UUIDs, integers, IP addresses, fixed values), and a prompt's text contains only tool names and your validated arguments, never data from ZTB.

**Resources** are reference texts the server owns; none of them reads your tenant:
- `ztb://guide/write-safety`: how write tools are enabled, dry runs, `expected_plan_id` and confirmation, and which write tools this server has enabled.
- `ztb://guide/tool-map`: for every ID parameter (`site_id`, `cluster_id`, `gateway_id`, ...), the tools that supply it and the registered tools that take it.

## Requirements

- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- A ZTB tenant and an API key, created in the ZTB admin portal

## Setup

To run a released version without cloning, see [Install with uvx](#install-with-uvx). For development, or to run from a clone:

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
| `ZTB_MCP_HTTP_TOKEN` | *(unset)* | Bearer token for the streamable-http transport, which won't start without one (at least 32 characters). Not used on stdio. See [Transports](#transports) |
| `ZTB_ENV_FILE` | *(unset)* | Path of the env file to read instead of `./.env` (same as `--env-file`) |

The server reads `.env` from its working directory. The client commands below start it with `uv run --directory <repo>`, so `.env` is found wherever the client runs. To read another file, pass `--env-file /absolute/path` (or set `ZTB_ENV_FILE`); the server then fails at startup if that file is missing or unreadable, instead of falling back to `./.env`. Variables set in the process environment still take precedence over the file. The flag takes a path only: never pass the API key itself on the command line.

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

### Install with uvx

[`uvx`](https://docs.astral.sh/uv/guides/tools/) runs the server straight from a release tag, without a clone or a virtual environment to manage. Pin the tag, so an update is always your decision. Replace `v0.8.0` with the [latest release](https://github.com/sbchr90/ztb-mcp/releases); `--env-file` needs v0.7.0 or later.

Under `uvx` the working directory is wherever the client starts the server, so keep the settings in a file of your own and point the server at it:

```sh
mkdir -p ~/.config/ztb-mcp
curl -fsSL https://raw.githubusercontent.com/sbchr90/ztb-mcp/v0.8.0/.env.example -o ~/.config/ztb-mcp/ztb.env
chmod 600 ~/.config/ztb-mcp/ztb.env    # then edit it: ZTB_API_URL and ZTB_API_KEY
uvx --from git+https://github.com/sbchr90/ztb-mcp@v0.8.0 ztb-mcp --version
```

**Claude Code** (use the absolute path; the config stores only the path, not the key)
```sh
claude mcp add ztb -- uvx --from git+https://github.com/sbchr90/ztb-mcp@v0.8.0 \
  ztb-mcp --env-file /Users/you/.config/ztb-mcp/ztb.env
```

**Codex** (`~/.codex/config.toml`)
```toml
[mcp_servers.ztb]
command = "uvx"
args = [
  "--from", "git+https://github.com/sbchr90/ztb-mcp@v0.8.0",
  "ztb-mcp", "--env-file", "/Users/you/.config/ztb-mcp/ztb.env",
]
```

Other flags such as `--enable-write-tools` go after `ztb-mcp` in the same way. The package contains only the `ztb_mcp` code, README, LICENSE and `pyproject.toml`; `tests/test_packaging.py` checks this on every build.

### Transports

```sh
uv run ztb-mcp                                       # stdio (default), used by the clients above
uv run ztb-mcp --transport streamable-http --port 8000
```

stdio is the recommended transport: only the client that started the server can talk to it. Use streamable-http only if your client needs it.

**streamable-http** listens on `127.0.0.1` only (`--host` accepts `127.0.0.1` or `localhost`, nothing else) and protects every request in two ways:
- **Bearer token.** Each request needs `Authorization: Bearer <token>` with the value of `ZTB_MCP_HTTP_TOKEN`. The server refuses to start without one, or with one shorter than 32 characters. A wrong or missing token gets HTTP 401 with no detail. Generate a token and add it to `.env`:
  ```sh
  echo "ZTB_MCP_HTTP_TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" >> .env
  ```
- **Host and Origin checks** against DNS rebinding: the `Host` header must be `127.0.0.1:<port>` or `localhost:<port>` (else HTTP 421), and a browser `Origin` must be `http://127.0.0.1:<port>` or `http://localhost:<port>` (else HTTP 403).

Don't expose the port on other interfaces, through a tunnel, a reverse proxy or a container port mapping.

To register the HTTP server without writing the token into a client config file, have the client read it from an environment variable. Export it in the shell you start the client from (this reads `.env` without printing the value):
```sh
export ZTB_MCP_HTTP_TOKEN="$(sed -n 's/^ZTB_MCP_HTTP_TOKEN=//p' /path/to/ztb-mcp/.env)"
```

- **Claude Code** expands `${VAR}` in the `headers` of a `.mcp.json` file ([docs](https://code.claude.com/docs/en/mcp)), so this file holds only the variable's name:
  ```json
  {
    "mcpServers": {
      "ztb-http": {
        "type": "http",
        "url": "http://127.0.0.1:8000/mcp",
        "headers": { "Authorization": "Bearer ${ZTB_MCP_HTTP_TOKEN}" }
      }
    }
  }
  ```
  Don't use `claude mcp add --header "Authorization: Bearer <token>"`: it stores the token in plain text.
- **Codex** reads a bearer token from a named environment variable:
  ```sh
  codex mcp add ztb-http --url http://127.0.0.1:8000/mcp --bearer-token-env-var ZTB_MCP_HTTP_TOKEN
  ```
  or in `~/.codex/config.toml`:
  ```toml
  [mcp_servers.ztb-http]
  url = "http://127.0.0.1:8000/mcp"
  bearer_token_env_var = "ZTB_MCP_HTTP_TOKEN"
  ```

## Write tools (opt-in)

Write tools are **off by default** and invisible to the agent until you enable them when starting the server. Name **groups** or single **tools**, comma-separated. There is deliberately no "all".

```sh
uv run ztb-mcp --enable-write-tools triage
uv run ztb-mcp --enable-write-tools triage,groups,policies
uv run ztb-mcp --enable-write-tools routing,diagnostics
uv run ztb-mcp --enable-write-tools devices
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
| | `ztb_update_gateway_interface` | Change the admin state (up/down) or MTU of one LAN interface; WAN, HA, management and bond-member interfaces refused, and so is taking down an interface that something uses (a network, its own IP, a static route or OSPF) | yes |
| `routing` | `ztb_create_static_route` | Add a site static route (strict CIDR, duplicate subnet + next hop refused, interface checked) | yes |
| | `ztb_update_static_route` | Change a route's subnet, next hop, interface, metric, enabled, sharing or description (routes with per-gateway next hops refused) | yes |
| | `ztb_delete_static_route` | Delete one static route | yes |
| | `ztb_create_bgp_peer` | Add a BGP peer to a cluster, optionally with a route filter of user network groups; no password (set it in the admin UI) | yes |
| | `ztb_update_bgp_peer` | Change a peer's neighbor, AS numbers, router IDs, timers, flags or route filter; the stored password and filter are kept, and the read-back checks the password survived | yes |
| | `ztb_delete_bgp_peer` | Delete one BGP peer | yes |
| | `ztb_create_network` | Create a LAN network (VLAN) on one LAN interface of every gateway of a cluster; VLAN and range validated by ZTB, enforcement on at once | yes |
| | `ztb_update_network` | Change a LAN network's name (unique within the site), display name, maximum devices, default gateway, zone, or widen its range | yes |
| | `ztb_delete_network` | Delete a LAN network (refused while a static route points into it; assigned devices are counted) | yes |
| | `ztb_create_ospf_config` | Add an OSPF configuration (OSPFv2, default VRF) to a cluster: an area on networks inside its LAN networks, on LAN interfaces of every gateway; no authentication key (set it in the admin UI) | yes |
| | `ztb_update_ospf_config` | Change an OSPF configuration's area, networks, interfaces, timers, cost, priority, bandwidth, MTU ignore, redistribution or enabled; the stored key is kept, and the read-back checks it survived | yes |
| `upgrades` | `ztb_start_cluster_upgrade` | **EXPERIMENTAL**, tried once on a lab cluster (the standby's download kept failing): start ZTB's upgrade of a whole cluster to a release, only if every readiness check passes | yes |
| `recovery` | `ztb_switchover_ha` | Swap master and backup of a healthy 2-member HA cluster, then wait up to about 50 s for the new roles | yes |
| `diagnostics` | `ztb_run_speed_test` | Run an ISP speed test on a WAN interface (saturates the link; ZTB allows 4 per day per interface) | yes |
| `devices` | `ztb_update_device_attributes` | Correct a device's manufacturer, model, category, type, operating system or domain (no clearing); lists the device groups and policies it can affect | yes |
| | `ztb_tag_devices` | Add user tags to up to 100 devices; lists the tag-matching device groups and their policies | yes |
| | `ztb_untag_devices` | Remove user tags from up to 100 devices | yes |

Group and policy tools only touch objects you own: user groups of type network, MAC or L4 port, and site user policies that aren't part of a policy module, a template, the Policy Recommender or a shadow policy. Everything else is refused with a blocker. Policy tools take an explicit `"any"` for a wildcard group (source and destination have no default; there it means ZTB's built-in `System-Allow-All-Group`, as in ZTB's own policies), refuse an exact duplicate of an existing rule, and add two labelled extras to the preview: a **prediction (local)** of rules the new one would shadow or be shadowed by (groups compared by ID, not by members), and ZTB's own **server validation** (`policychecker`) of the site as it is now. Cluster-level DNS isn't offered: ZTB changes it only through the full cluster update, which also carries HA switchover and upgrade settings. Two more things are deliberately missing: adding a rule to an existing policy (ZTB evaluates each extra rule in its own slot of the site's order, so it can land ahead of other policies; create another policy instead) and DHCP reservations (ZTB can add them but not remove them, and doesn't read them back).

Routing tools: BGP peers created here get a deterministic `bgp_id`; peers with an empty `bgp_id` (created elsewhere) can't be changed or deleted through the API and are refused. BGP create and update are refused on a site with more than one cluster, because ZTB's BGP request names the site, not the cluster. A BGP password is never a tool parameter; an update sends the stored one back server-side, never shows it, and reports `authentication_preserved`. Networks: a zone must already be used by a LAN network of the site, both for new networks and for zone changes, because ZTB stores any zone name unchecked. A range can only be widened (`prefix_length`): ZTB refuses to move a network address or narrow a range, so a widened range can only be undone by deleting and re-creating the network, and ZTB keeps the DHCP range as it was. Overlaps with the site's other networks are checked locally. The VLAN ID can't be changed. OSPF: a cluster can have several OSPF configurations, each with its own area, networks and interfaces; networks must lie inside a LAN network of the cluster and not overlap WAN/HA networks or another configuration, and ZTB's single router ID per VRF is enforced. Create and update are refused on sites with more than one cluster (ZTB's request names the site). The OSPF key is never a tool parameter; an update sends the stored one back server-side and reports `authentication_preserved`. There is deliberately no OSPF delete tool: ZTB can delete a single configuration, but that drops the routes OSPF learned at once and can't be undone here (the stored key can't be re-created through this server), so disable a configuration with `enabled: false` instead, or delete it in the admin UI. If ZTB drops the stored key during an update, the result has phase `partial` and a message to re-enter the key in the admin UI. The `upgrades` and `recovery` tools are **EXPERIMENTAL**: ZTB has no status, cancel or rollback API for them, so a started upgrade reports phase `accepted` and progress comes from `ztb_get_upgrade_status`, and a switchover is `verified` only if the roles have already swapped.

Device tools: tags are free text that ZTB stores trimmed and lowercased (no commas). A device's user tags are replaced as a whole, so the tools read every device first and send its full list. `name:value` tags such as `category:computers` are derived by ZTB from the device's attributes and change with them; they can't be set or removed as tags. Dynamic device groups select devices by tag or attribute, so the preview lists in `dependencies` the groups a change can move a device into or out of, the groups they are nested in, and the policies that use them; when ZTB recomputes membership isn't visible through the API. Attributes can only be set, never cleared: an empty value or a reset empties the attribute but leaves its old derived tag behind (and doesn't bring the discovered value back), so the tools never send one, and an attribute that was empty can't be emptied again. Setting an attribute probably marks it as set by a user, so discovery may stop updating it (suspected; the API doesn't show it). A device whose stored tags can't be sent back exactly (a comma in a tag, a tag that isn't trimmed and lowercase, or tags that aren't a list) is refused. ZTB can answer 200 with per-device errors: the read-back checks every device, so the result is `partial` with per-device `results`, or an error when nothing was applied. Quarantine, protection (enforcement), IP assignment, device delete and the asset CSV import are not offered.

Gateway interfaces: `ztb_update_gateway_interface` changes only `admin_state` and `if_mtu` (576-9000, a VLAN subinterface at most its parent's, a parent at least its subinterfaces') of an interface whose type is `lan`. It finds the networks the interface carries (directly, as `<parent>.<vlan>`, or through its subinterfaces) and refuses to take it down while it carries any, while it or a subinterface has an IP address of its own, or while a static route of the site or an OSPF configuration of the cluster names it (if any of these can't be read, it refuses too); a lower MTU on an interface that carries networks is a warning in the confirmation. ZTB answers HTTP 200 even for values it ignores; the tool reads the interface back and fails the call (phase `failed`, not resent) if the stored values didn't change; the gateway applies a stored change within about a minute. The description, the interface's role, IP settings and speed/duplex aren't offered (ZTB ignores the description; the others can cut a gateway off), and neither is deleting an interface.

Not offered: configuration history (ZTB's only source, the MSSP policy dashboard, answers HTTP 403 for API keys), per-gateway upgrades (they need HA sequencing a single request can't express), image download, staging or activation, version restore, cancelling an upgrade, fail-open, and network enforcement or isolation state changes.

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
- The HTTP transport isn't supported in the container. Don't add `-p` or `--transport streamable-http`: it must stay on the host's loopback interface.

## Security

- **Read-only by default:** without `--enable-write-tools`, no tool can create, change or delete anything in ZTB. Write tools are opt-in, confirmed by you and logged; see [Write tools](#write-tools-opt-in).
- **Redaction:** tokens, keys, passwords (including BGP passwords, which ZTB returns in plaintext), PSKs, activation links, WireGuard keys and software image download URLs are removed from every response before it reaches the model, including the tokens ZTB echoes back in its responses.
- **Excluded endpoints:** login, API-key, terminal-session and certificate-download endpoints are deliberately not exposed as tools.
- **Input validation:** IDs are checked before they are placed in a request URL, so a crafted ID can't redirect a request to another endpoint.
- **Secrets stay local:** the API key lives only in the git-ignored `.env` (or the file you name with `--env-file`) and is never logged. Client configs hold only that file's path.
- **HTTP transport:** loopback only, a required bearer token (compared in constant time, never logged) and Host/Origin checks against DNS rebinding; see [Transports](#transports).

## Development

```sh
uv run pytest                                   # unit tests and in-process MCP tests (mocked ZTB API)
uv run pytest tests/test_tools_alarms.py -k summarize   # a subset
uv run pytest -m live -s                        # every read tool once against your real tenant (needs .env)
ZTB_LAB_SITE_ID=<uuid> uv run pytest -m live_write -s   # writes on a lab site: ztb-mcp-test-* objects (group, policy, route, network, BGP peer) + one NTP change, all undone
uv run python scripts/tool_protocol.py          # input/output protocol of every tool -> protocols/ (git-ignored)
uv run ruff format . && uv run ruff check --fix .
```

Layout:

```
src/ztb_mcp/
  server.py     builds the MCP server, CLI and transports
  config.py     settings from environment variables / .env (or --env-file)
  prompts.py    MCP prompts: read-only workflows built from validated arguments
  resources.py  MCP resources: server-owned guides (write safety, which tool supplies which ID)
  client.py     ZTB API client: login, token refresh, retries, TLS, errors
  shaping.py    redaction, field trimming and the common list format
  tools/        one module per area (connection, sites, gateways, networks, routing, upgrades,
                health, telemetry, alarms, devices, policies, recommendations); _common.py has
                shared helpers
  denylist.py   requests no write tool may ever send (mass, settings, machine-to-machine)
  tools/write/  opt-in write tools (triage, groups, policies, configuration, routing, upgrades,
                recovery, diagnostics, devices); _guard.py:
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

- More write tools, using the same opt-in and confirmation model, once their contracts are verified live: templates and policy-module site assignment. Gateway-level upgrades and a configuration history wait for ZTB API support.
- A completed live run of the EXPERIMENTAL cluster upgrade tool (the first lab run stalled on ZTB's image download).
- MCP authorization (OAuth) for the HTTP transport. (A local Docker image and `uvx` installs from a release tag are done: see [Run with Docker](#run-with-docker) and [Install with uvx](#install-with-uvx).)

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow, the testing and security rules, and how versions and the [changelog](CHANGELOG.md) work. Please report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). This is an independent project, not an official Zscaler product.
