# Magrathea PKI

Magrathea PKI is a BDD-first Java trust-engine project. Certificate Profile Integrity is implemented and semantically validated across all 14 requirements (Cucumber 25/25 scenarios and 123/123 steps). The lifecycle event-envelope requirement is also validated (1/1 scenario), and all five taxonomy requirements are validated (9 scenarios and 47 steps). The implemented-only Cucumber suite passes 35/35 scenarios and 178/178 steps overall. Deployment-policy behavior remains `@not-implemented`, and its unresolved decision scenarios remain `@placeholder`.

## Architecture

Magrathea targets two product families: standalone KMS and PKI+KMS. KMS is the foundational upstream bounded context; X.509, SSH, and CVC remain separate downstream contexts and translate through explicit anti-corruption layers. Encrypted software custody is the default, while generic HSM and TPM devices are optional and accessible only through KMS. The initial PKI+KMS deployment co-locates all four contexts without collapsing their C2 boundaries.

Each family is planned in `server-api`, `server-web`, `client-gui`, and `desktop-gui` variants. Server variants require Alpine-based Docker images. These assemblies, images, shared UI, GUI shells, and offline desktop workflow are not implemented. The Maven reactor now expresses the implemented X.509 context layers and the initial KMS domain boundary, but it does not yet provide the target product assemblies or delivery variants.

- [ARC42 architecture documentation](docs/arc42/index.adoc)
- [C4 System Context, container, component, and deployment model](docs/c4/workspace.dsl)
- [ADR 0006: KMS-root contexts, products, and deployment](docs/adr/0006-separate-kms-and-certificate-contexts-from-product-deployment.md)
- [Executable requirements catalogue](docs/arc42/appendix-requirements.adoc)

Current implementation boundary: the byte-identical X.509 extraction places pure domain, application, infrastructure, and acceptance validation in `trust-engine-x509-domain`, `trust-engine-x509-application`, `trust-engine-x509-infrastructure`, and `trust-engine-x509-acceptance-tests`; the old broad bootstrap and empty layer modules were removed. CertificateProfile v1 includes pure-domain identity behavior, application use cases and ports, direct bounded SnakeYAML Engine admission, integrity comparison, and mismatch audit-event creation. Lifecycle registration creates a structured envelope through an application use case with injected event-ID and `Clock` ports; it does not persist, publish, or integrate with Git. All five taxonomy requirements now validate the separated role vocabularies and governed cross-taxonomy rejection boundary.

`trust-engine-kms-domain` provides only four verified pure-domain JavaSpec behaviors: `KmsKeyAlgorithm.EC_P256`, `KmsKeyUsage.SIGN`, `KeyLifecycleState.ENABLED`, and `KeyOrigin.GENERATED`. KMS acceptance requirements remain `@not-implemented`; no key material is generated. Production generation is blocked pending human security decisions for handle format, master-key/unseal handling, encrypted envelopes, durability, audit, and authorization. Production X.509 manifest/content loading, audit delivery, public HTTP/CLI exposure, issuance policy, deployment policy, product delivery, and end-to-end deployment remain absent.
