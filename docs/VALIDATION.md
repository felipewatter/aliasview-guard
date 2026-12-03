# Validation — initial release candidate

Local execution: Linux / Python 3.13.5, 84 unittest cases approved. Coverage.py combined line and branch coverage 99% rounded, implementation package. The suite includes 500 seeded randomized graph comparisons against a list-walk oracle; this is not formal verification. Includes input/JSON edge cases, name/CIDR normalization, IPv4/IPv6, explicit negative results, missing evidence, cycles, boundary hops, DNSSEC states, separation, regression identity, budget exhaustion, deterministic reports and exit codes.

Synthetic baseline: 0 findings (exit 0). Candidate: 10 absolute findings, 14 comparison findings (exit 1), all nine rules exercised. CI repeats tests on Ubuntu, Windows and macOS, Python 3.11–3.13, installs built wheel and gates release. Remote execution is not established until GitHub Actions runs. No independent audit or real DNS validation.
