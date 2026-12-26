# Changelog

## 0.3.1

- Update the Go toolchain to 1.26.12 and networking dependencies to address reachable Go advisories.

- Reject a mismatched or invalid `groupid` in raw group policy responses before saving policy data or reconciling group settings. Responses that omit the field retain their previous behaviour.

## 0.3.0

- Audited all 130 POST routes in Airlock Digital’s public 7.1.0 collection, including changes since the 6.1.4+, 7.0.1 and 7.0.2+ references.
- Added optional read-only agentic details to `airlock_group_policy`. Its JSON output now redacts proxy passwords and agent stop codes. Earlier state snapshots may retain those values.
- Added `group_proxy_settings_encoding = "json"` for the 7.0.2 and 7.1.0 group proxy contract. The existing `query` default preserves the 6.1.4 and 7.0.1 request format. Single-process rule writes now use the documented one-entry JSON array.
- Fixed hash registration and refresh to recognise the returned `sha256` and per-item status. Only a confirmed missing hash leaves state. Package membership readback now requires the expected XML export and results section.
- Refresh reads an allowlist’s subcategory or category ID when available and preserves recorded metadata on older listings. Group settings accept the documented omission of custom OTP durations.
- Package deletion waits for inventory confirmation. Category deletion refuses to cascade into contained allowlists or subcategories, and fails closed if their absence cannot be verified. Queued reference imports look for a new ID by archive export name.
- Reject incomplete JSON envelopes and missing inventory lists during reconciliation. Mutation acceptance tests now require the exact opt-in value `AIRLOCK_ACC_MUTATION=1`.
- Updated gRPC and Go networking dependencies to address reachable advisories. Builds require Go 1.26 or newer. The module selects Go 1.26.11 for builds using Go’s automatic toolchain selection.

## 0.2.3

- Added granular typed criteria changes for application and blocklist metarules without replacing the metarule. Known plans requiring more than one mutation call are rejected during planning and must be split into separate applies; the same guard runs before Update for previously unknown values. Immediately before a single mutation, the provider checks live criteria values against refreshed prior state and validates server-only criteria IDs and indexes; readback verifies desired final values and surviving preflight IDs. Concurrent console or API writes during apply are unsupported because Airlock does not provide conditional writes for these endpoints. Package, operating-system, legacy `criteria_json`, and recorded `settings_json` changes retain their existing replacement behaviour.

## 0.2.2

- Replaced unsafe whole-object group-settings updates with fail-closed, diff-only calls to verified granular Airlock endpoints. Unsupported differences and agent stop-code changes are rejected before any mutation; no-op reconciliation performs no writes.
- Added the read-only `airlock_cloud_groups` inventory data source.
- Verified agent group assignment create and update results through immediate Airlock read-back before saving Terraform state.

## 0.2.1

- Accepted absent or empty legacy group settings JSON during the version 0 state upgrade so imported resources can refresh their typed settings. Malformed non-empty JSON still fails closed.

## 0.2.0

- Replaced opaque group policy JSON with typed Airlock 6.1.4 settings and drift readback. Existing `settings_json` configuration must be converted to typed attributes during upgrade. Proxy passwords and agent stop codes are now write-only values with explicit version triggers.
- Changed application and blocklist hash membership to one authoritative complete-set resource per package. Canonical imports use `application:<target_id>` and `blocklist:<target_id>`. Existing v0.1 three-part chunk IDs must be removed from state and re-imported before refresh or mutation.
- Kept baseline hash membership additive so externally managed and reference baseline content is not removed.
- Added typed, ordered metarule criteria with canonical state migration from `criteria_json`. Convert existing metarule HCL to typed `criteria` during upgrade to keep the migrated state aligned without replacement.
- Made agent assignment destroy fail closed unless a fallback group is configured, moved to, and verified.
- Added blocklist relationship audit readback and explicit `proxy_url` / `AIRLOCK_PROXY_URL` support while preserving standard environment proxy behaviour when unset.
- Updated Terraform Framework dependencies and the Go toolchain baseline.

## 0.1.2

Added endpoint agent policy group assignment management with `airlock_agent_group_assignment`, backed by Airlock agent move/find APIs.

## 0.1.1

Fixed relationship resource import/read handling for schema-specific attributes, and changed hash membership drift detection to use package export readback instead of hash query membership inference.

## 0.1.0

Expanded durable Airlock administration coverage with group settings, metarules, hash repository and package membership resources, group policy and supporting administration data sources, reference baseline lookup/import support, and an API coverage map.

## 0.0.9

Initial provider implementation for Airlock Digital REST API v6.1.2+ with 11 resources, 6 data sources, import support, generated documentation, and signed-release automation.
