# Magrathea PKI

Magrathea PKI is a BDD-first Java trust-engine project. The complete Certificate Profile Integrity feature is implemented and semantically validated: all 14 requirements are `@implemented-and-validated`, Cucumber passes 25/25 scenarios and 123/123 steps, the domain JavaSpec suite passes 16/16, and the full Maven reactor verifies successfully. Other Gherkin features retain their explicit declared implementation status.

## Architecture

- [ARC42 architecture documentation](docs/arc42/index.adoc)
- [C4 System Context and architecture model](docs/c4/workspace.dsl)
- [Executable requirements catalogue](docs/arc42/appendix-requirements.adoc)

Current implementation boundary: CertificateProfile v1 includes pure-domain identity behavior, application use cases and ports, direct bounded SnakeYAML Engine admission, integrity comparison, and mismatch audit-event creation. Cucumber integration supplies already-loaded typed manifest entries and in-memory fixture bytes. A production manifest YAML parser, filesystem/Git content-loader adapter, audit persistence/delivery adapter, HTTP/CLI exposure, issuance-policy engine, and end-to-end deployment remain absent.
