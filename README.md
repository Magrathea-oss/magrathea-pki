# Magrathea PKI

A BDD-first **Java 21 / Spring Boot 4.2 trust engine** providing Key Management
(KMS), X.509 certificate profiles, CA hierarchy management, CSR validation,
audited content signing, and authenticated encryption.

> **Status:** Active development (Spring Boot 4.2.0 platform baseline). See the
> requirement matrix and baseline evidence indexed from arc42 Appendices for
> exact `@implemented-and-validated`, `@partial`, `@placeholder`, and `@absent`
> counts. Previous detailed notes are preserved in
> [docs/arc42/legacy-readme-status.md](docs/arc42/legacy-readme-status.md).

## Features

- **KMS** — versioned YAML key base profiles (EC P-256, AES-256), durable audit outbox, and replay-safe signing.
- **X.509** — bounded YAML certificate profiles, CSR/SAN validation, and CA hierarchy rules.
- **Hexagonal DDD & ArchUnit** — pure domain modules verified with JavaSpec (`1.0.0-RC5`, fingerprinted) and Cucumber suites.

## Quick Start

```sh
./mvnw verify
python3 scripts/requirement-execution-matrix.py
```

## Documentation

- **[User Manual](docs/usermanual/index.adoc)** — usage workflows and troubleshooting (captures tracked in `docs/usermanual/images/`).
- **[Architecture (arc42)](docs/arc42/arc42-template.adoc)** — modular AsciiDoc architecture documentation, ADRs, quality requirements, risks, glossary, and appendices (requirements, suite traceability, and baselines).

## License

No top-level `LICENSE` file has been published in this repository yet.
