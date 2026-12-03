# Threat model

Trusted: independently reviewed policy, correct as-of clock, collector provenance and completeness, host, installed package. Untrusted: input structure and candidate modifications. Reports contain infrastructure metadata. The application does not authenticate collector identities or validate DNSSEC cryptography.

| Threat | Control | Residual risk |
|---|---|---|
| Malformed input, duplicate keys, unexpected data types | strict JSON, canonical identifiers, bounded reads | not a general-purpose hostile input service |
| Stale or temporally inconsistent evidence | age, future, skew and baseline order | timestamps can be forged by a compromised collector |
| CNAME loops and unexpected redirect | per-view visited set, hop cap, label-boundary suffix allowlist | no DNAME/wildcard/delegation resolution, collector may omit hops |
| Unapproved destination / missing family | all terminal addresses tested against explicit CIDRs/family policy | DNS response variation, allowed IP service compromise not detected |
| False negative interpretation | explicit NXDOMAIN vs normalized NODATA vs unknown | collector must correctly classify DNS semantics |
| DNSSEC downgrade | checks trusted per-node DNSSEC status | no signature/trust anchor/denial validation; state can be false |
| Split-horizon drift | explicit cross-view address separation and contract results | exact IP disjointness does not prove firewall or routing isolation |
| Regression hidden in baseline | fingerprints and review-required identity changes | unchanged risks not blocked by compare; run audit too |
| Resource exhaustion | bounded inputs, path length, visit and finding budgets | process memory and time remain finite; no sandbox |
| Supply chain compromise | SHA-pinned actions, read-only tests, gated release, hashes | platform/build dependencies and repository administrators trusted |

Non-goals: live DNS, scanning, takeover validation, exploitation, DNSSEC validation, DNS packet/zone parsing, authoritative completeness checks, TTL/caches, DNS rebinding defense, network reachability, ACL or application identity verification. Do not publish production inventory or secrets. No independent security audit.
