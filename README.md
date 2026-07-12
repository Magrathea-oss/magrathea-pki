# Magrathea PKI

Magrathea PKI is a BDD-first Java trust-engine project. Certificate Profile Integrity is implemented and semantically validated across all 14 requirements (Cucumber 25/25 scenarios and 123/123 steps). The lifecycle event-envelope requirement is also validated (1/1 scenario), as are taxonomy requirements `001`, `002`, `004`, and `005` (8 scenarios and 41 steps). The implemented-only Cucumber suite passes 34/34 scenarios and 172/172 steps overall. Taxonomy requirement `003`, all deployment-policy behavior, and the deployment-policy placeholders remain explicitly unsupported or unresolved.

## Architecture

Magrathea targets two product families: standalone KMS and PKI+KMS. KMS is the foundational upstream bounded context; X.509, SSH, and CVC remain separate downstream contexts and translate through explicit anti-corruption layers. Encrypted software custody is the default, while generic HSM and TPM devices are optional and accessible only through KMS. The initial PKI+KMS deployment co-locates all four contexts without collapsing their C2 boundaries.

Each family is planned in `server-api`, `server-web`, `client-gui`, and `desktop-gui` variants. Server variants require Alpine-based Docker images. These assemblies, images, shared UI, GUI shells, and offline desktop workflow are not implemented. The current broad Maven scaffold does not yet match the target context/product module structure.

- [ARC42 architecture documentation](docs/arc42/index.adoc)
- [C4 System Context, container, component, and deployment model](docs/c4/workspace.dsl)
- [ADR 0006: KMS-root contexts, products, and deployment](docs/adr/0006-separate-kms-and-certificate-contexts-from-product-deployment.md)
- [Executable requirements catalogue](docs/arc42/appendix-requirements.adoc)

Current implementation boundary: CertificateProfile v1 includes pure-domain identity behavior, application use cases and ports, direct bounded SnakeYAML Engine admission, integrity comparison, and mismatch audit-event creation. Lifecycle registration creates a structured envelope through an application use case with injected event-ID and `Clock` ports; it does not persist, publish, or integrate with Git. The implemented taxonomy slice preserves the subject-public-key vocabulary, exact parsing, rename-compatible identity, and intrinsic-only enum boundary. The other five algorithm-role vocabularies and governed operations required by taxonomy requirement `003` are not approved or implemented. Production manifest/content loading, audit delivery, public HTTP/CLI exposure, issuance policy, deployment policy, and end-to-end deployment remain absent.
