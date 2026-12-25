# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). See
[CONTRIBUTING.md](CONTRIBUTING.md#versioning-and-the-changelog) for what counts as a breaking change.

## [Unreleased]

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

[Unreleased]: https://github.com/sbchr90/ztb-mcp/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/sbchr90/ztb-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/sbchr90/ztb-mcp/releases/tag/v0.1.0
