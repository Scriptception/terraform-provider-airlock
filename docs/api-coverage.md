# Airlock Digital REST API coverage

On 7 December 2026 the Airlock Digital documentation site served the **v7.0.2+** reference. The vendor’s public Postman workspace contained a newer **v7.1.0** collection for product v7.1.0. The release archive also lists product v7.1. The REST routes retain the `/v1` prefix. [Documentation site](https://api.airlockdigital.com/) · [v7.0.2+ collection](https://www.postman.com/airlockdigital/public-documentation/collection/d46x3r6/airlock-digital-rest-api-v7-0-2) · [Vendor workspace](https://www.postman.com/airlockdigital/public-documentation/overview) · [v7.1.0 public collection JSON](https://www.postman.com/collections/13151680-78d7eae3-05fc-4152-8071-b543092aa5d8) · [Product releases](https://www.airlockdigital.com/airlock-blog/product-release-archive)

| Published REST reference | Distinct method/path pairs | Changes from previous row |
| --- | ---: | --- |
| [6.1.4+](https://documenter.getpostman.com/view/13620273/2sBY4SNKFD) | 114 | Previous provider reference |
| [7.0.1](https://documenter.getpostman.com/view/13151680/2sBY4HUPZ9) | 117 | Three Trusted Installer routes added |
| 7.0.2+ | 126 | Nine routes added for relay membership, stale agents, accounts and authentication |
| 7.1.0 | 130 | Four routes added for API-key inventory, activity caps, agentic policy changes and job status |

None of these successive collections removed a route. All 18 routes in the vendor’s [separate metarules collection](https://www.postman.com/collections/13151680-764afa17-1402-4628-b89d-1e5de97bf973) also appear in 7.1.0. Counts use the request method and URL path once each, excluding saved responses and variations in parameters.

## Endpoint inventory

The 19 resources and 13 data sources call **71 of 130** routes. **47 implemented** routes serve the stated Terraform operation. **24 thin** routes expose a projection, raw JSON, an internal helper or a limited wire contract. **59 excluded** routes have no provider call. These are source and mock-contract classifications. Runtime behaviour depends on the server and the permissions of the supplied key.

The version column gives the earliest reference **in this comparison** containing the route. All rows use POST.

### Allowlist

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/application` | 6.1.4+ | Implemented | Application resource refresh and inventory. Reads category ID when returned. |
| `/v1/application/categories` | 6.1.4+ | Implemented | Category tree inventory and resource readback. |
| `/v1/application/categories/new` | 6.1.4+ | Thin | The resource creates children of an existing top-level category. Top-level creation on 7.x is unexposed. |
| `/v1/application/categories/delete` | 6.1.4+ | Implemented | Checks for contained allowlists and child categories before deletion. Requires visibility of both inventories. |
| `/v1/application/new` | 6.1.4+ | Implemented | Application resource creation and removal. On 7.0.2 and 7.1.0 creation requires a name, version and existing category ID. |
| `/v1/application/delete` | 6.1.4+ | Implemented | Application resource creation and removal. On 7.0.2 and 7.1.0 creation requires a name, version and existing category ID. |
| `/v1/application/export` | 6.1.4+ | Thin | XML readback for managed hash membership only. |
| `/v1/application/metarule` | 6.1.4+ | Thin | Metarule resource with ordered criteria. Settings are create-time metadata with limited readback. |
| `/v1/application/metarule/new` | 6.1.4+ | Thin | Metarule resource with ordered criteria. Settings are create-time metadata with limited readback. |
| `/v1/application/metarule/update` | 6.1.4+ | Implemented | Rename or delete the managed metarule. |
| `/v1/application/metarule/delete` | 6.1.4+ | Implemented | Rename or delete the managed metarule. |
| `/v1/application/metarule/criteria` | 6.1.4+ | Excluded | The resource already requests criteria in the package metarule listing. |
| `/v1/application/metarule/criteria/add` | 6.1.4+ | Implemented | One typed criterion mutation per apply with ID and order readback. |
| `/v1/application/metarule/criteria/update` | 6.1.4+ | Implemented | One typed criterion mutation per apply with ID and order readback. |
| `/v1/application/metarule/criteria/delete` | 6.1.4+ | Implemented | One typed criterion mutation per apply with ID and order readback. |
| `/v1/application/metarule/settings` | 6.1.4+ | Excluded | No in-place mutation of metarule settings. Independent settings drift is unavailable. |

### Agent

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/agent/find` | 6.1.4+ | Thin | Inventory and assignment readback use listing or ID lookup. Most server-side filters are unexposed. |
| `/v1/agent/config` | 6.1.4+ | Excluded | Agent deployment, download or removal is an operational workflow. |
| `/v1/agent/move` | 6.1.4+ | Thin | Existing single-agent assignment lifecycle with lookup and verified fallback on destroy. |
| `/v1/agent/download` | 6.1.4+ | Excluded | Agent deployment, download or removal is an operational workflow. |
| `/v1/agent/remove` | 6.1.4+ | Excluded | Agent deployment, download or removal is an operational workflow. |

### Baseline

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/baseline` | 6.1.4+ | Implemented | Baseline inventory and empty baseline lifecycle. |
| `/v1/baseline/new` | 6.1.4+ | Implemented | Baseline inventory and empty baseline lifecycle. |
| `/v1/baseline/delete` | 6.1.4+ | Implemented | Baseline inventory and empty baseline lifecycle. |
| `/v1/baseline/export` | 6.1.4+ | Thin | XML readback for managed hash membership only. |
| `/v1/baseline/reference` | 6.1.4+ | Implemented | Reference archive inventory. |
| `/v1/baseline/import_reference` | 6.1.4+ | Thin | Queues an archive once and looks for a new ID by export name. Content loading can continue after the ID appears. |

### Blocklist

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/blocklist` | 6.1.4+ | Implemented | Blocklist inventory and package lifecycle. |
| `/v1/blocklist/new` | 6.1.4+ | Implemented | Blocklist inventory and package lifecycle. |
| `/v1/blocklist/delete` | 6.1.4+ | Implemented | Blocklist inventory and package lifecycle. |
| `/v1/blocklist/export` | 6.1.4+ | Thin | XML readback for managed hash membership only. |
| `/v1/blocklist/metarule` | 6.1.4+ | Thin | Metarule resource with ordered criteria. Settings are create-time metadata with limited readback. |
| `/v1/blocklist/metarule/new` | 6.1.4+ | Thin | Metarule resource with ordered criteria. Settings are create-time metadata with limited readback. |
| `/v1/blocklist/metarule/update` | 6.1.4+ | Implemented | Rename or delete the managed metarule. |
| `/v1/blocklist/metarule/delete` | 6.1.4+ | Implemented | Rename or delete the managed metarule. |
| `/v1/blocklist/metarule/criteria` | 6.1.4+ | Excluded | The resource already requests criteria in the package metarule listing. |
| `/v1/blocklist/metarule/criteria/add` | 6.1.4+ | Implemented | One typed criterion mutation per apply with ID and order readback. |
| `/v1/blocklist/metarule/criteria/update` | 6.1.4+ | Implemented | One typed criterion mutation per apply with ID and order readback. |
| `/v1/blocklist/metarule/criteria/delete` | 6.1.4+ | Implemented | One typed criterion mutation per apply with ID and order readback. |
| `/v1/blocklist/metarule/settings` | 6.1.4+ | Excluded | No in-place mutation of metarule settings. Independent settings drift is unavailable. |

### Other

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/commlist` | 6.1.4+ | Thin | Communication list inventory as JSON. The effective-list group filter is unexposed. |
| `/v1/domaingroups` | 6.1.4+ | Thin | Domain group names as sensitive JSON. |
| `/v1/getexechistory` | 6.1.4+ | Excluded | Execution history reporting. |
| `/v1/cloudgroups` | 6.1.4+ | Thin | Raw cloud group inventory as sensitive JSON. |
| `/v1/commlist/relay/add` | 7.0.2+ | Excluded | Shared relay topology changes. |
| `/v1/commlist/relay/remove` | 7.0.2+ | Excluded | Shared relay topology changes. |

### Group

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/group` | 6.1.4+ | Implemented | Group inventory and policy group lifecycle. |
| `/v1/group/agents` | 6.1.4+ | Thin | Single-group agent inventory as sensitive JSON. |
| `/v1/group/assign` | 6.1.4+ | Excluded | Group reassignment and cloning are operational commands. |
| `/v1/group/clone` | 6.1.4+ | Excluded | Group reassignment and cloning are operational commands. |
| `/v1/group/policies` | 6.1.4+ | Thin | Policy JSON with secrets redacted, optional 7.1.0 agentic detail, typed settings and relationship readback. |
| `/v1/group/application/approve` | 6.1.4+ | Implemented | Existing application policy relationship lifecycle. |
| `/v1/group/application/deny` | 6.1.4+ | Implemented | Existing application policy relationship lifecycle. |
| `/v1/group/baseline/approve` | 6.1.4+ | Implemented | Existing baseline policy relationship lifecycle. |
| `/v1/group/baseline/deny` | 6.1.4+ | Implemented | Existing baseline policy relationship lifecycle. |
| `/v1/group/blocklist/approve` | 6.1.4+ | Implemented | Existing blocklist policy relationship lifecycle. |
| `/v1/group/blocklist/deny` | 6.1.4+ | Implemented | Existing blocklist policy relationship lifecycle. |
| `/v1/group/new` | 6.1.4+ | Implemented | Group inventory and policy group lifecycle. |
| `/v1/group/remove` | 6.1.4+ | Implemented | Group inventory and policy group lifecycle. |
| `/v1/group/path/add` | 6.1.4+ | Thin | Single path rule. Batch inputs are unexposed. Comment readback depends on the server. |
| `/v1/group/path/remove` | 6.1.4+ | Thin | Single path rule. Batch inputs are unexposed. Comment readback depends on the server. |
| `/v1/group/process/add` | 6.1.4+ | Thin | One managed process rule per request using the documented JSON processes array. Batch configuration is unexposed. |
| `/v1/group/process/remove` | 6.1.4+ | Implemented | Remove the managed rule by group, process and type. |
| `/v1/group/publisher/add` | 6.1.4+ | Thin | Single publisher rule. Batch inputs are unexposed. Comment readback depends on the server. |
| `/v1/group/publisher/remove` | 6.1.4+ | Thin | Single publisher rule. Batch inputs are unexposed. Comment readback depends on the server. |
| `/v1/group/trustedinstaller/add` | 7.0.1 | Excluded | Trusted Installer exceptions have no resource lifecycle here. |
| `/v1/group/trustedinstaller/remove` | 7.0.1 | Excluded | Trusted Installer exceptions have no resource lifecycle here. |
| `/v1/group/settings/agentic` | 7.1.0 | Excluded | Asynchronous policy change or job status. Effective policy detail is available through the policy data source. |
| `/v1/group/settings/agentic/status` | 7.1.0 | Excluded | Asynchronous policy change or job status. Effective policy detail is available through the policy data source. |
| `/v1/group/settings/updateall` | 6.1.4+ | Excluded | Bulk replacement would include settings outside the resource. |
| `/v1/group/settings/enable_notifications` | 6.1.4+ | Implemented | Existing granular group setting with policy readback. |
| `/v1/group/settings/notification_message` | 6.1.4+ | Implemented | Existing granular group setting with policy readback. |
| `/v1/group/settings/auditmode` | 6.1.4+ | Implemented | Existing granular group setting with policy readback. |
| `/v1/group/settings/commlist` | 6.1.4+ | Implemented | Existing granular group setting with policy readback. |
| `/v1/group/settings/stale_client_management` | 7.0.2+ | Excluded | Automated agent retirement settings are outside the resource. |
| `/v1/group/settings/cmdline_enabled` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/reflection` | 6.1.4+ | Implemented | Existing granular group setting with policy readback. |
| `/v1/group/settings/pslockdown` | 6.1.4+ | Implemented | Existing granular group setting with policy readback. |
| `/v1/group/settings/polltime` | 6.1.4+ | Implemented | Existing granular group setting with policy readback. |
| `/v1/group/settings/proxy` | 6.1.4+ | Implemented | Existing granular group setting with policy readback. |
| `/v1/group/settings/proxy/settings` | 6.1.4+ | Thin | Write-only password. Set `group_proxy_settings_encoding = "json"` for the 7.0.2 and 7.1.0 contract. The default preserves the older query encoding. |
| `/v1/group/settings/script` | 6.1.4+ | Implemented | Existing granular group setting with policy readback. |
| `/v1/group/settings/script/type` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/script_custom` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/otp_custom` | 6.1.4+ | Excluded | Access and bypass control changes are outside the resource. |
| `/v1/group/settings/selfservice` | 6.1.4+ | Excluded | Access and bypass control changes are outside the resource. |
| `/v1/group/settings/requests` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/selfupgrade` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/selfupgrade/target` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/mactrustedinstaller` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/airlocktrustedinstaller` | 7.0.1 | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/mitrustedinstaller` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/browser` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/trusted_upload` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/generalisation` | 6.1.4+ | Excluded | No managed granular write. Selected fields are visible in group settings or effective policy. |
| `/v1/group/settings/agentstopcode` | 6.1.4+ | Excluded | Access and bypass control changes are outside the resource. |
| `/v1/group/settings/activity_cap` | 7.1.0 | Excluded | Activity collection control. No managed setting. |

### Hash

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/hash/query` | 6.1.4+ | Thin | Verifies SHA256 and per-item outcome. Terraform JSON projects package membership and identity only. |
| `/v1/hash/blocklist/add` | 6.1.4+ | Implemented | Hash membership within one blocklist package. |
| `/v1/hash/blocklist/remove` | 6.1.4+ | Implemented | Hash membership within one blocklist package. |
| `/v1/hash/blocklist/remove/all` | 6.1.4+ | Excluded | Cross-package bulk removal. |
| `/v1/hash/add` | 6.1.4+ | Thin | Repository registration for one hash and path. Destroy forgets state. Additional metadata is unmodelled. |
| `/v1/hash/application/add` | 6.1.4+ | Implemented | Hash membership within one application package. |
| `/v1/hash/application/remove` | 6.1.4+ | Implemented | Hash membership within one application package. |
| `/v1/hash/application/remove/all` | 6.1.4+ | Excluded | Cross-package bulk removal. |
| `/v1/hash/baseline/add` | 6.1.4+ | Implemented | Hash membership within one baseline package. |
| `/v1/hash/baseline/remove` | 6.1.4+ | Implemented | Hash membership within one baseline package. |
| `/v1/hash/baseline/remove/all` | 6.1.4+ | Excluded | Cross-package bulk removal. |
| `/v1/hash/reputationlookup` | 6.1.4+ | Excluded | Reputation lookup is an operational query. |

### OTP

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/otp/retrieve` | 6.1.4+ | Excluded | Short-lived access workflow or its audit history. |
| `/v1/otp/revoke` | 6.1.4+ | Excluded | Short-lived access workflow or its audit history. |
| `/v1/otp/usage` | 6.1.4+ | Excluded | Short-lived access workflow or its audit history. |
| `/v1/otp/id` | 6.1.4+ | Excluded | Short-lived access workflow or its audit history. |
| `/v1/otp/activities` | 6.1.4+ | Excluded | Short-lived access workflow or its audit history. |

### License

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/license/set` | 6.1.4+ | Excluded | Sensitive licensing workflow. |
| `/v1/license/get` | 6.1.4+ | Excluded | Sensitive licensing workflow. |

### Logging

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/logging/exechistories` | 6.1.4+ | Excluded | Operational reporting and logs. |
| `/v1/logging/summary` | 6.1.4+ | Excluded | Operational reporting and logs. |
| `/v1/logging/policychanges` | 6.1.4+ | Excluded | Operational reporting and logs. |
| `/v1/logging/svractivities` | 6.1.4+ | Excluded | Operational reporting and logs. |

### Exception

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/exception/list` | 6.1.4+ | Excluded | Transient exception queue and approval workflow. |
| `/v1/exception/approve` | 6.1.4+ | Excluded | Transient exception queue and approval workflow. |
| `/v1/exception/deny` | 6.1.4+ | Excluded | Transient exception queue and approval workflow. |

### User Management

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/user` | 7.0.2+ | Excluded | Sensitive identity or credential inventory. |
| `/v1/usergroup` | 7.0.2+ | Excluded | Sensitive identity or credential inventory. |
| `/v1/user/new` | 7.0.2+ | Excluded | Account and credential administration. |
| `/v1/user/update` | 7.0.2+ | Excluded | Account and credential administration. |
| `/v1/user/delete` | 7.0.2+ | Excluded | Account and credential administration. |
| `/v1/apikey` | 7.1.0 | Excluded | Sensitive identity or credential inventory. |

### Authentication

| Path | First listed | Status | Provider behaviour |
| --- | --- | --- | --- |
| `/v1/authenticate` | 7.0.2+ | Excluded | Credential exchange. The provider accepts an existing API key. |

## Resource semantics

- Raw group policy reads for `airlock_group_policy` and `airlock_group_settings` check the top-level `groupid` when present. An empty, non-string or mismatched ID stops the read before the policy is used. Responses without this field retain their previous behaviour.
- `airlock_group_settings` reads its supported Airlock group policy settings through typed attributes. It writes only audit mode, script control, poll time, PowerShell lockdown, proxy configuration, notifications, reflection, and communication-list settings using verified granular contracts. Unsupported differences and agent stop-code changes fail before any mutation. Proxy passwords are write-only with an explicit version trigger. Destroy removes Terraform state only and does not reset the live settings.
- `airlock_application_hashes` and `airlock_blocklist_hashes` each manage the complete hash set for one package. Use one resource per package.
- `airlock_baseline_hashes` is additive. It does not remove baseline or reference baseline content managed outside that resource.
- `airlock_application_metarule` and `airlock_blocklist_metarule` apply one typed criterion add, update, or delete without replacing the metarule when the plan requires exactly one mutation call. Known combined name-and-criteria changes and multi-criterion changes are rejected during planning and must be split into separate applies; the same guard runs before Update for values that were previously unknown. Criteria IDs remain server-only and are not stored in Terraform state. Immediately before the mutation, the provider requires live criteria IDs to be present and unique, requires indexes to be ordered and contiguous, and compares live values and order with refreshed prior state. An update uses the immediate preflight ID; readback verifies the desired final values and all surviving preflight IDs. Airlock does not provide conditional writes for these endpoints, so concurrent console or API writes during apply are unsupported. Package, operating-system, legacy `criteria_json`, and recorded `settings_json` changes retain their existing replacement behaviour.
- `airlock_agent_group_assignment` requires an explicit fallback policy group on destroy, then moves and verifies the agent before removing state.
- Repository hashes use the per-item status from the query response. Only an explicit matching not-found result removes state on refresh.
- Application category IDs refresh when present in the listing. A legacy listing without category provenance retains the value already in state.
- Package deletions poll the inventory for disappearance. Category deletion first checks for contained subcategories and allowlists. If an application listing omits category IDs, the provider cannot verify emptiness and stops before deleting. This preflight requires visibility of the contents. Concurrent category or allowlist changes between the reads and deletion are unsupported.
