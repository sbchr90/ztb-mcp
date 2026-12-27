# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). See
[CONTRIBUTING.md](CONTRIBUTING.md#versioning-and-the-changelog) for what counts as a breaking change.

## [Unreleased]

## [0.8.0] - 2026-12-27

### Added
- Write tools `ztb_create_ospf_config` and `ztb_update_ospf_config` in the `routing` group: add an OSPF configuration (area, networks, LAN interfaces, timers, cost, redistribution) to a cluster and change it. Networks must lie inside the cluster's LAN networks, WAN/HA networks and overlaps are refused, the cluster keeps one router ID, and updates keep the stored OSPF key and check it survived (phase `partial` with a message to re-enter it if ZTB dropped it). Changing `interfaces` sets them on exactly the cluster's current gateways. No key can be set, and there is deliberately no delete tool (use `enabled: false`).
- `ztb_get_routing_status` shows `authentication_configured` for each OSPF configuration (the key itself is never returned).
- Write group `devices`: `ztb_update_device_attributes` corrects a device's manufacturer, model, category, type, operating system or domain, and `ztb_tag_devices` / `ztb_untag_devices` add or remove user tags on up to 100 devices. Each asks for confirmation and lists in `dependencies` the dynamic device groups the change can affect, the groups they are nested in, and the policies using them. Attributes can't be cleared, and derived `name:value` tags can't be edited as tags. Setting an attribute probably marks it as set by a user, so discovery may stop updating it (suspected; the API doesn't show it). A 200 with per-device errors is reported as `partial`, or as an error when nothing was applied.
- Write tool `ztb_update_gateway_interface` (group `configuration`): set a LAN interface's admin state (up/down) or MTU. WAN, HA, management and bond-member interfaces are refused, and so is taking down an interface that carries a network (VLAN), has an IP address of its own, or is named by a static route or an OSPF configuration (or when any of these can't be read); a lower MTU on such an interface is a warning in the confirmation. A value ZTB ignores (it answers HTTP 200 anyway) makes the call fail after the read-back. Deleting gateway interfaces and replacing a gateway's interface list are now on the write denylist.
- ZTB can answer OK to the OSPF, interface and device writes while storing nothing. These tools read the change back and fail with an error when it wasn't applied, instead of reporting success.
- `ztb_check_upgrade_readiness` and `ztb_get_upgrade_status` show whether the target release's image is already on each gateway (`members[].target_image`: `active`, `installed`, `downloading`, `failed`, `absent` or `unknown`; readiness also gives `target_image_present`), and the upgrade confirmation shows it per member.

### Changed
- `ztb_check_upgrade_readiness` (and so `ztb_start_cluster_upgrade`) no longer fails `bgp_established` for a cluster whose BGP session is down because every one of its BGP peers is disabled. If the peers can't be read in full, the check still fails.

### Fixed
- `ztb_get_upgrade_status` reported `in_progress` while a gateway's image download kept failing. A gateway in `operational_state` `download-failed` now makes the phase `failed`. ZTB retries such a download, so the phase can alternate with `in_progress`, and there is no API to cancel the upgrade.

### Security
- The write denylist also refuses device quarantine, enforcement and inventory requests: `PATCH /api/v3/device`, `POST /api/v3/device`, `DELETE /api/v3/device`, `PATCH /api/v2/devices/{id}`, `PUT /api/v2/groups/quarantine-mac`, `POST /api/v2/group-policies/device-protection/policies`, `PATCH /api/v3/settings/nsg/channels/{id}/devices`, NSG channel changes (`PUT`/`DELETE /api/v3/settings/nsg/channels/{id}`), gateway link telemetry posts (`POST /api/v3/pbr/interface-monitoring/status`), discovered-attribute writes (`POST`/`DELETE /api/v2/device-attributes`, `PUT`/`DELETE /api/v2/device-attributes/device_ip/{ip}`), gateway-reported threats and scans (`POST /api/v2/compromised-device/insert`, `POST /api/v2/scanned-devices`) and the asset CSV import. Repeated slashes in a path (`/api/v3//device`) no longer slip past it.

## [0.7.0] - 2026-12-27

### Added
- MCP prompts `ztb_triage_site`, `ztb_investigate_alarms`, `ztb_review_upgrade_readiness` and `ztb_explain_traffic_decision`: read-only workflows that guide the assistant through the read tools. Their arguments are validated, and their text holds only tool names and your arguments, never ZTB data.
- MCP resources `ztb://guide/write-safety` (dry runs, `expected_plan_id`, confirmation, and which write tools are enabled) and `ztb://guide/tool-map` (which tool supplies each ID parameter, generated from the registered tools).
- `--env-file PATH` flag and `ZTB_ENV_FILE` variable: read settings from a file of your choice instead of `./.env`, for example when a client starts the server with `uvx --from git+https://github.com/sbchr90/ztb-mcp@<tag>`. A named file that is missing or unreadable stops the server at startup. The README shows how to register a pinned `uvx` install in Claude Code and Codex without secrets in the client config.

### Changed
- **Breaking:** `--transport streamable-http` refuses to start unless `ZTB_MCP_HTTP_TOKEN` is set to a token of at least 32 characters. Clients must send it as `Authorization: Bearer <token>`; the README shows how to register Claude Code and Codex without writing the token into their config files. stdio is unchanged.
- **Breaking:** `--host` accepts only `127.0.0.1` (the default) or `localhost`. The HTTP transport can no longer be bound to other interfaces.
- `ztb_switchover_ha` is no longer EXPERIMENTAL: it was tested on a live HA cluster. ZTB swaps the roles within about a minute, so the tool now waits up to about 50 seconds for the new roles and reports `verified` (with `reads` in the evidence) instead of `accepted` straight away.

### Fixed
- The changelog date of 0.6.0 (it was released on 2026-12-27).

### Security
- The streamable-http transport now checks a bearer token on every request (`ZTB_MCP_HTTP_TOKEN`, compared in constant time) and answers HTTP 401 without it. It also only accepts the `Host` values `127.0.0.1:<port>` and `localhost:<port>` and browser `Origin`s on exactly those, which blocks DNS-rebinding attacks from web pages.
- Built packages (sdist and wheel) exclude `.env*` files, certificates and keys, `swagger.json`, `protocols/`, `certs/` and `.claude/` even when they sit inside the source tree, and a test checks both archives against an allowlist.

## [0.6.0] - 2026-12-27

### Added
- `ztb_update_network` can change a LAN network's default gateway (inside its range) and zone (a LAN zone the site already uses), and widen its range with `prefix_length`. ZTB can't narrow a range again or move the network address, so the confirmation says a widened range can only be undone by re-creating the network. Overlaps with the site's other networks are refused.

## [0.5.0] - 2026-12-26

### Added
- Read tools `ztb_list_networks` and `ztb_get_network`: a site's networks (VLANs, LAN/WAN/HA segments) with VLAN ID, range, prefix length, zone, interface names and gateway IDs, filterable by cluster.
- Read tools `ztb_list_static_routes`, `ztb_list_bgp_peers` and `ztb_get_bgp_peer`. BGP peers show route filters with group names and `authentication_configured`, never the password.
- Read tools `ztb_get_upgrade_options`, `ztb_check_upgrade_readiness` and `ztb_get_upgrade_status`: per-member versions and images, pass/fail/unknown readiness checks for a target release, and an inferred upgrade phase. Version eligibility is always reported as `unknown`.
- Read tool `ztb_get_site_health_report`: site, gateways, HA, tunnels, routing, alarms and updates in one report, each with a status and evidence, plus an overall rollup.
- Read tools `ztb_get_configuration_snapshot` and `ztb_get_configuration_diff`: a redacted, hashed snapshot of a cluster's configuration and a structured diff against an earlier snapshot or hash.
- Read tool `ztb_predict_policy_decision`: a local prediction of which segmentation rule decides traffic between two IPs, or `indeterminate` with the reason.
- Write group `routing`: `ztb_create_static_route`, `ztb_update_static_route`, `ztb_delete_static_route`, `ztb_create_bgp_peer`, `ztb_update_bgp_peer`, `ztb_delete_bgp_peer`, `ztb_create_network`, `ztb_update_network` and `ztb_delete_network`. Duplicate routes and invalid subnets are refused, BGP updates keep the stored password and route filter and check the password survived, and networks are LAN only.
- Write group `diagnostics`: `ztb_run_speed_test`, an ISP speed test on a WAN interface, refused while one is pending or after 4 in 24 hours.
- Write group `upgrades` (EXPERIMENTAL, not yet tested live): `ztb_start_cluster_upgrade`, refused unless every readiness check passes.
- Write group `recovery` (EXPERIMENTAL, not yet tested live): `ztb_switchover_ha`, for a healthy 2-member HA cluster.
- Write results of create tools that can find the new object report its ID in `created_ids`.

### Changed
- `ztb_list_gateway_interfaces` adds each interface's `id` and, for interfaces with speed test data, `speed_test` (last result, tests in the last 24 hours, pending).

### Security
- The write denylist also blocks cluster restore and image download, per-gateway upgrades, image staging, fail-open, network enforcement and state transitions, OSPF deletion, config import/export and the deprecated `DELETE /api/v3/Bgp/{id}`.
- Responses drop `url`, `image_url`, `download_url`, `signed_url` and `presigned_url` fields (software image links).

## [0.4.0] - 2026-12-26

### Added
- Write group `groups`: `ztb_create_group`, `ztb_update_group` (add, remove or replace members) and `ztb_delete_group`, for user network, MAC and L4 port groups. Members are validated per type, system, hidden, shadow and recommender groups are refused, and a group still referenced by a policy or nested in another group can't be deleted. Update previews list every referencing policy.
- Write group `policies`: `ztb_create_group_policy`, `ztb_update_group_policy` (name, description, logging), `ztb_update_group_policy_rule`, `ztb_reorder_group_policies` and `ztb_delete_group_policy`, for site user policies. Wildcards must be given as `"any"` (for source and destination: ZTB's built-in `System-Allow-All-Group`), new policies take Ransomware Kill Switch levels (`rks_states`, default green), group types are checked per slot, exact duplicate rules are refused, and previews add a local shadowing prediction (`prediction (local)`) and ZTB's policychecker output (`server validation`). A new policy's result reports its `policy_id` and actual position.
- Write group `configuration`: `ztb_set_cluster_ntp_servers`, `ztb_update_site_settings`, `ztb_update_dns_settings` (site or network), `ztb_update_network_dhcp` and `ztb_update_interface_monitoring`. Updates send back every field they don't change; a site update is refused when the site's clusters disagree on NAT, hub or route-sharing settings.
- Write results carry the read-back in `evidence`: `persisted`, and `deployment` (always "not observable via the ZTB API").
- Write results can carry `observed`: values that change on their own, such as hit counts, which are kept out of the confirmation prompt and the plan ID.

### Changed
- `ztb_list_group_policies` describes its order as the evaluation order (user, then global, then system policies), which is now verified against ZTB's per-site sequence numbers.
- Write tools refuse requests that address groups or policies by name, a template's bulk policy delete, and the tenant-wide private DNS setting.

## [0.3.0] - 2026-12-26

### Added
- `ztb_get_group_policy_rule`: one policy rule in full, with group names resolved.
- `ztb_get_cluster` takes a `cluster_id` as an alternative to `cluster_name` + `site_name`. The cluster's site is checked and returned as `site_id` and `site_name`.
- `ztb_check_connection` returns `tenant_ref`, a stable opaque tenant identifier, and `tenant_ref_source`.
- `ztb_get_ha_status` returns `meta`: `complete`, `retrieved_at`, and `source_time` (the oldest member poll time).
- Policy rules show the typed group IDs (`src_group_id`, `dst_group_id`, …) next to the `"<name> (id N)"` strings. They also list wildcards in `any` and unknown groups in `unresolved`, and responses say whether every name was found (`complete`).
- `ztb_list_group_policy_rules` returns `order` and each rule's `policy_sequence`.
- Combined tools (`ztb_get_routing_status`, `ztb_get_ha_status`, `ztb_get_tunnel_status`, `ztb_get_site`, `ztb_get_group`) report each part's `availability` (`ok`, `empty`, `not_configured`, `unsupported`, `unavailable`) and an `errors` map.
- `ztb_get_group` sets `members_truncated` when ZTB returns fewer members than it counts.
- Write tools:
  - a dry run returns a `plan_id`, and `expected_plan_id` refuses the real call if the plan changed since then;
  - results add `phase`, `plan_id`, `operation_id`, `tenant_ref`, `targets` and, where available, `warnings`, `diff`, `results` and `verify_with`. `status` keeps its three values;
  - every plan is bound to the tenant it was built for, and a call is blocked if the server is now logged in to another one;
  - after a lost response (timeout, 5xx), alarm actions read the alarms back and report `verified` or "not applied" instead of guessing. Nothing is resent.
- Write group names reserved for later tools: `configuration`, `groups`, `policies`, `routing`, `upgrades`, `recovery`, `diagnostics`.

### Changed
- **Breaking:** `ztb_get_ha_status` reads the cluster's site and pages through that site's gateways. An unknown `cluster_id` is now an error instead of an empty member list.
- A failing endpoint in a combined tool no longer fails the whole tool: the part is reported as `unavailable`, with the error in `errors`.
- `ztb_get_group_policy` returns the full policy and rule records: `template_id`, `rks`, `is_module`, `disable_log_throttling`, rule `updated_at`, `module_rule_id`, zone types, and negation flags that are off.
- **Breaking:** write tools reject arguments they don't have, instead of ignoring them.
- A write confirmation lists every target and is never cut off. A change too large to review in one prompt is blocked with a request to split it.
- After you confirm a write, the server reads the objects again and sends nothing if they changed while you were reading.
- The write audit log is one JSON line per call, with time, operation ID, tenant reference and plan ID. It is no longer silenced by `--log-level WARNING` or higher, and it also records dry runs and blocked calls.
- Write requests are retried after a 502–504 or a lost response only if repeating them is harmless (ignoring alarms or threats). Other PUT and DELETE requests are no longer retried automatically.
- Log lines on stderr now start with a timestamp.

### Fixed
- `ztb_get_ha_status` missed cluster members beyond the first 200 gateways of the tenant.
- Site names in `ztb_list_gateways` and the cluster-to-site mapping covered only the first 200 sites, and a cluster listed under two sites was silently assigned to one of them. Such clusters are now left unresolved, with a warning.
- Policy tools resolved only the first 1000 groups, and showed groups outside that page as `group N`. Names now come from the rule itself, every page of the group list, or a per-group lookup.
- `ztb_list_group_policy_rules` ordered policies by ID instead of by the policy order.
- Paging stops when the API repeats a page instead of reading it again up to the page limit, and the result says it is incomplete.

## [0.2.0] - 2026-12-23

### Added
- Opt-in write tools, off by default. `--enable-write-tools` takes group or tool names; unknown names stop the server.
- The `triage` group:
  - acknowledge or ignore alarms;
  - acknowledge or ignore compromised-device threats;
  - approve, reject or snooze policy recommendations;
  - approve or reject group recommendations.
- Confirmation prompts (MCP elicitation) before impactful writes, built from a fresh read of the affected objects. Writes fail closed on clients without prompt support. `--write-confirmation client` relies on the client's own tool approval instead.
- `dry_run` on every write tool, and an audit log line on stderr for every write.

### Changed
- Server instructions now state whether write tools are enabled.

## [0.1.0] - 2026-12-21

First release.

### Added
- 34 read-only MCP tools for the ZTB API, all prefixed `ztb_` and annotated `read_only_hint`:
  - sites, gateways, clusters, appliances, interfaces and gateway releases;
  - routing (BGP/OSPF), HA and tunnel status;
  - gateway telemetry: all 14 metrics endpoints, summarized as latest/min/avg/max;
  - alarms, devices, groups, group policies and rules, policy modules and policy recommendations.
- Server-side parsing:
  - strongSwan IPsec status text into IKE and child SAs;
  - memory and filesystem usage in GiB with `used_pct`;
  - process health condensed to up/down counts.
- API-key login with lazy, cached Bearer tokens, refreshed before expiry and once on 401. Retries on 429/502–504.
- Response redaction (tokens, secrets, keys, activation links, PSKs), field allowlists for list tools, and 1-based paging across the API's paging schemes.
- Transports: stdio (default) and streamable-http, which binds to localhost only.
- TLS through the OS trust store (`truststore`). `ZTB_CA_BUNDLE` adds a CA on top of the default store.
- Stdio-only Docker image, running as a non-root user, with an optional build secret for a TLS-inspection root CA.
- `ztb-mcp --version`. The version is read from `pyproject.toml`.
- MIT license.

[Unreleased]: https://github.com/sbchr90/ztb-mcp/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/sbchr90/ztb-mcp/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/sbchr90/ztb-mcp/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/sbchr90/ztb-mcp/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/sbchr90/ztb-mcp/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/sbchr90/ztb-mcp/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/sbchr90/ztb-mcp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/sbchr90/ztb-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/sbchr90/ztb-mcp/releases/tag/v0.1.0
