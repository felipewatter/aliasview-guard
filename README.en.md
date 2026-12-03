# AliasView Guard

Offline DNS alias dependency, split-horizon contract and security regression gate. [Português](README.md) · [Schema](docs/SCHEMA.md) · [Threat model](docs/THREAT_MODEL.md) · [Operations](docs/OPERATIONS.md).

**Experimental, not independently audited.** No DNS queries, zone modifications, cryptographic DNSSEC verification, or takeover testing. Use authorized, normalized evidence from trusted collectors. The result is bounded by input completeness and policy; it is not proof of security or network isolation.

## Why

A syntactically valid DNS change can break a CNAME chain, introduce a disallowed target, remove a required IP family, or mix internal and external DNS responses. Independently reviewed per-view contracts make these changes visible before deployment. Each contract describes a hostname, expected terminal outcome, permitted alias suffixes and address networks, required families, DNSSEC evidence, hop limit, and whether changed resolution identity requires review. Explicit separation pairs require disjoint terminal address sets across views. Unknown or missing evidence is not interpreted as NXDOMAIN.

## Install and reproduce

Python 3.11–3.13, no runtime dependencies. Build dependencies are separate. Install a verified GitHub release wheel or clone and run `python -m pip install .`. The entry point is `aliasview` or `python -m aliasview_guard`.

```bash
aliasview audit --policy examples/policy.json --snapshot examples/baseline.json --as-of 2026-12-03T13:00:00Z
aliasview compare --policy examples/policy.json --snapshot examples/candidate.json --baseline examples/baseline.json --as-of 2026-12-03T13:00:00Z --format json
```

Expected: baseline 0 findings, candidate audit 10, candidate comparison 14. The examples use synthetic names/addresses and a historical clock. Use current trusted UTC for actual operations.

| Rule | Severity | Meaning |
|---|---|---|
| AVG001 | high | Missing or indeterminate evidence |
| AVG002 | critical | Alias cycle or hop limit |
| AVG003 | critical | Unexpected terminal outcome |
| AVG004 | critical | Unapproved CNAME target suffix |
| AVG005 | critical | Address outside approved networks |
| AVG006 | high | Required address family missing |
| AVG007 | critical | Bogus or missing required secure DNSSEC evidence |
| AVG008 | critical | Cross-view address overlap or unverified separation |
| AVG009 | high | Changed reviewed resolution identity (compare only) |

Outputs: text, JSON, SARIF 2.1.0. Exit 0 = no qualifying findings; 1 = blocked; 2 = invalid or incomplete analysis. Default threshold high. Critical and none thresholds deliberately relax gating. Run both absolute audit and compare; unchanged baseline risks are not counted as new. Inputs are strict JSON, <=8 MiB each, bounded nodes/contracts/visits/findings. Negative states refer to normalized A/AAAA evidence, not arbitrary RR types. See [schema](docs/SCHEMA.md).

## Development

`python -m unittest discover -s tests -v` after installing. 84 local tests passed; 500 seeded randomized graph comparisons; 99% combined line/branch coverage rounded in the local environment. CI builds and verifies wheel installation across 9 OS/Python combinations, then releases approved main revisions only. Verify actual remote workflow and release status on GitHub.

See [architecture](docs/ARCHITECTURE.md), [validation](docs/VALIDATION.md), [contributing](CONTRIBUTING.md), [security](SECURITY.md), and [MIT license](LICENSE).
