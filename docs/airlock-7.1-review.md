# Airlock Digital 7.1 compatibility review

26 December 2026 · [Provider v0.3.0](https://github.com/Scriptception/terraform-provider-airlock/tree/b45b59e0b78c15482d7547d4ada2cde5563c9f01) · [Prior release v0.2.3](https://github.com/Scriptception/terraform-provider-airlock/tree/9c549b6c72a85724b980ea3e3f11afab321f0b4c)

**Prioritise policy readback before adding writes.** The two releases call the same 71 distinct POST routes. The 7.1-specific option in v0.3.0 requests extra detail on an existing route. None of the four routes marked new in 7.1 has a client call.

## Evidence and limits

The [Airlock API Team workspace](https://www.postman.com/airlockdigital/public-documentation/overview) lists 7.1.0 as its newest REST collection. The [API landing page](https://api.airlockdigital.com/) still identifies 7.0.2+. Airlock's [7.1 announcement](https://www.airlockdigital.com/blog/v7-1-native-application-control-for-your-agentic-ai-workforce) confirms the product feature, but gives no wire contract.

The [7.1 collection export](https://www.postman.com/collections/13151680-78d7eae3-05fc-4152-8071-b543092aa5d8) returned no readable request data in the web reader. The count of 130, version labels and functional classifications below come from the [release inventory](https://github.com/Scriptception/terraform-provider-airlock/blob/v0.3.0/docs/api-coverage.md). The independent check compared every row to the Go source. A fresh vendor recount, parameter parity and behaviour on a tenant remain unverified.

| First listed in the inventory | Implemented | Limited or helper | Excluded | Total |
| --- | ---: | ---: | ---: | ---: |
| 6.1.4+ | 47 | 24 | 43 | 114 |
| 7.0.1 | 0 | 0 | 3 | 3 |
| 7.0.2+ | 0 | 0 | 9 | 9 |
| 7.1.0 | 0 | 0 | 4 | 4 |
| **All** | **47** | **24** | **59** | **130** |

- Counted 19 resource and 13 data source constructors in [provider.go](../internal/provider/provider.go#L92-L105). Both [transport paths](../internal/client/client.go#L99-L187) use POST.
- Found 73 route literal sites in production request code. Two paths occur twice, once per policy reader and once per proxy encoding. The 71 distinct paths match the implemented and limited rows exactly. All 59 excluded paths are absent. Checked indirect calls for [category listing](../internal/client/simple.go#L120-L125) and [agent lookup](../internal/client/simple.go#L292-L310).
- Only 35 of 71 paths occur as complete double-quoted strings in non-acceptance Go tests. This is a way to target additional request assertions. Indirect tests and computed paths can cover more, and a literal alone proves no behaviour.

## Release risks

1. **A policy for another group can pass the raw reader.** The [typed reader](../internal/client/relationships.go#L36-L44) checks group identity. The [raw reader in v0.3.0](https://github.com/Scriptception/terraform-provider-airlock/blob/v0.3.0/internal/client/admin.go#L30-L38) returns any decoded object. [v0.2.3](https://github.com/Scriptception/terraform-provider-airlock/blob/v0.2.3/internal/client/admin.go#L25-L29) already had this gap. If a request for A returns a valid policy for B, the [data source](../internal/provider/admin_data_source.go#L85-L120) can associate B's policy with A. [Settings create and update](../internal/provider/group_settings_resource.go#L190-L258) can then calculate changes for A from B's settings. Reject an explicitly mismatched, empty, null or non-string top-level `groupid` before returning raw data. Preserve the existing path for an omitted ID until older response shapes are confirmed. Mock both detail modes and prove that no state or settings write follows a mismatch.
2. **A partial relationship list can look like removal.** With the correct ID but an omitted `applications` field, the [typed decoder](../internal/client/relationships.go#L20-L50) leaves the slice empty. [Lookup](../internal/provider/relationship_resource.go#L260-L271) reports no match and [refresh](../internal/provider/relationship_resource.go#L95-L115) can remove state. Establish which fields are guaranteed for each relationship before changing behaviour. Test missing, null, empty and populated lists separately. This is a conditional risk, with no evidence of a server returning such a partial response.
3. **Upgrades require attention to request formats.** For 7.0.2 and 7.1 proxy writes, select `group_proxy_settings_encoding = "json"` explicitly. The [provider default](../internal/provider/provider.go#L84) still selects the query form. Keep tests for both encodings. For hash queries, [v0.3.0 checks each SHA256 at the requested position](../internal/client/admin.go#L191-L221). Add a two-hash reversed-order mock before relying on bulk results. An unexpected order currently produces an error and preserves state.

## Scope for the next release

| Candidate | Decision and evidence needed |
| --- | --- |
| `/v1/group/policies` | Keep `include_agentic_details` opt-in. The [existing mock](../internal/provider/api_compatibility_test.go#L125) checks omission by default, explicit true, missing detail and redaction. A non-null value alone passes the [current check](../internal/provider/admin_data_source.go#L108-L120). Obtain a public example before requiring any particular nested shape. |
| `/v1/commlist` | Best small read-only extension. [The client](../internal/client/admin.go#L248-L252) always requests the full inventory. Verify the documented group filter's spelling, location and effective-list response before adding an optional group selector. Keep an unfiltered request identical. |
| `/v1/group/settings/activity_cap` | First 7.1 write worth investigating. Require evidence for units, bounds, inheritance, reset semantics and effective policy readback. An unrelated settings apply must leave the cap untouched. |
| `/v1/group/settings/agentic` and `/v1/group/settings/agentic/status` | Defer until job identity, terminal states, timeout recovery and effective policy convergence are proven. Never resubmit a change just because polling timed out. A job ID alone cannot represent durable Terraform state. |
| `/v1/apikey` | Keep excluded. Key inventory has little value for reconciling policy and introduces sensitive state. |

## Reproduce offline

Run from the repository root with Python 3. The [checker](../tools/check-api-coverage.py) reads local files only. It recognises the current Go call patterns, so review it if the client starts constructing paths dynamically.

```sh
python3 tools/check-api-coverage.py --source-only
python3 tools/check-api-coverage.py --v71 public-7.1.json --v702 public-7.0.2.json
```

For the second command, use the public Postman collection exports for [7.1.0](https://www.postman.com/collections/13151680-78d7eae3-05fc-4152-8071-b543092aa5d8) and optionally [7.0.2+](https://www.postman.com/airlockdigital/public-documentation/collection/d46x3r6/airlock-digital-rest-api-v7-0-2). The checker deduplicates method and path, ignores query strings and saved responses, and exits non-zero on differences or unreadable input. A clean comparison only establishes route parity. Inspect changed request bodies, parameters and response examples separately.
