# Karo Rule & Finding Explanation Index

Karo findings carry deterministic, redacted SARIF 2.1.0 `ruleId` identifiers linking back to human-readable remediation guides.

- To inspect any finding locally: `karo explain <finding-id>`
- To verify a candidate patch without merging blindly: `karo verify <finding-id> --mode replay --confirm`
- To sweep bypass regressions (path/method/version/GraphQL): `karo fix-bypass <finding-id> --confirm`
- To emit a permanent CI regression test: `karo regression generate <finding-id>`
