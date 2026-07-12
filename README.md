# Magrathea PKI

Magrathea PKI is a BDD-first Java trust-engine project. Certificate Profile Integrity is implemented and semantically validated across all 14 requirements (Cucumber 25/25 scenarios and 123/123 steps). The lifecycle event-envelope requirement is also validated (1/1 scenario), as are taxonomy requirements `001`, `002`, `004`, and `005` (8 scenarios and 41 steps). The implemented-only Cucumber suite passes 34/34 scenarios and 172/172 steps overall. Taxonomy requirement `003`, all deployment-policy behavior, and the deployment-policy placeholders remain explicitly unsupported or unresolved.

## Architecture

- [ARC42 architecture documentation](docs/arc42/index.adoc)
- [C4 System Context and architecture model](docs/c4/workspace.dsl)
- [Executable requirements catalogue](docs/arc42/appendix-requirements.adoc)

Current implementation boundary: CertificateProfile v1 includes pure-domain identity behavior, application use cases and ports, direct bounded SnakeYAML Engine admission, integrity comparison, and mismatch audit-event creation. Lifecycle registration creates a structured envelope through an application use case with injected event-ID and `Clock` ports; it does not persist, publish, or integrate with Git. The implemented taxonomy slice preserves the subject-public-key vocabulary, exact parsing, rename-compatible identity, and intrinsic-only enum boundary. The other five algorithm-role vocabularies and governed operations required by taxonomy requirement `003` are not approved or implemented. Production manifest/content loading, audit delivery, public HTTP/CLI exposure, issuance policy, deployment policy, and end-to-end deployment remain absent.
