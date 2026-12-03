# Normalized schema v1

All keys required, no extras. Strict UTF-8 JSON <=8 MiB/file; no duplicate keys, floats, NaN or infinity. Integers cannot be bool. IDs ASCII `[a-z][a-z0-9_-]{0,63}`. Names canonical lowercase absolute ASCII hostnames (ending dot; labels 1..63 letters/digits/hyphen, no leading/trailing hyphen, max total 254 chars). No root, wildcard, underscores, scoped addresses or Unicode normalization; A-label IDNs are accepted as ASCII without IDNA verification. IPs/CIDRs canonical `ipaddress` strings, strict network host bits, IPv4-mapped IPv6 address and mapped-only subnet rejected. Broader IPv6 CIDRs may include mapped space, but mapped addresses are refused. Timestamps exact YYYY-MM-DDTHH:MM:SSZ, UTC, no leap second/offset/fraction.

## Policy

| Field | Type / constraint |
|---|---|
| schema_version | integer 1 |
| max_age_seconds | 1..604800 |
| max_skew_seconds | 0..max_age_seconds |
| contracts | 1..2000 objects, unique id, <=32 distinct views |
| separation | 0..2000 objects, unique ids and unordered contract pairs |

Contract: `id`, `view`, `name`, `expectation` (`resolve`, `nxdomain`, `nodata`), `allowed_target_suffixes` (0..32 unique names), `allowed_networks` (0..32 unique CIDRs), `required_families` (unique 4 and/or 6, or empty), `require_dnssec` (boolean), `max_hops` (0..64), `review_change` (boolean). Resolving contracts require nonempty networks and compatible families; negative contracts require empty networks and families. Empty suffix set disallows any aliases. Each separation: `id`, `left`, `right` reference distinct resolving contracts in distinct views; pair orientation ignored. Multiple contracts may target the same host/view intentionally; budgets apply.

## Snapshot

`schema_version`: 1; `views`: 1..32 objects, unique `id`, `observed_at`, `nodes` (0..20000 per view, total <=20000 across snapshot). Each node unique `name` within view; `kind`: `alias`, `address`, `nxdomain`, `nodata`, `indeterminate`; `dnssec`: `secure`, `insecure`, `bogus`, `indeterminate`; `target`: hostname only for alias, null otherwise; `addresses`: 1..32 unique IPs only for address, empty otherwise. NODATA is normalized absence of both A and AAAA at terminal; do not mislabel incomplete family queries. NXDOMAIN requires explicit observation; missing node is missing evidence, not NXDOMAIN. Scope is terminal address resolution, not general DNS RRsets. Collector must include all intermediate CNAME nodes and complete terminal addresses for the intended view; DNSSEC status is trusted input, not independently verified.

All view timestamps <= explicit `as_of` and within max age; max/min across views <= max skew. Compare both snapshots with same clock/policy, each shared baseline view timestamp <= candidate counterpart. A contracted view missing from a snapshot is a diagnostic finding; extra observed views are allowed, but still checked for freshness and limits. Final symlinks and nonregular files are refused; no filesystem sandbox.

## Output

JSON: schema_version, mode, as_of, views_at, threshold, gate, finding_count, findings, resolutions. Resolution includes contract/view/name, outcome (node kind terminal or missing/cycle/hop-limit), ordered chain with name/kind/dnssec, ordered targets, terminal, sorted addresses. Findings contain rule/severity/message/subject/detail/evidence/fingerprint. Fingerprint SHA-256 of compact JSON [rule,subject,detail], not signature. Compare additionally reports baseline timestamps and counts, candidate absolute findings and changed resolutions. SARIF carries findings with rule IDs, fingerprints, properties, no fabricated source locations. Budgets: <=20000 visited nodes + returned addresses per evaluation, <=10000 findings per evaluation or compare; excess returns 2. Comparison may hold two evaluations plus diff; not suitable for hostile multi-tenant service.
