# Magrathea PKI

Magrathea PKI is a BDD-first Java trust-engine project. X.509 pure-domain behavior is currently verified by JavaSpec (16/16), but this does not establish application or acceptance-scenario support. Gherkin scenarios remain explicitly tagged with their declared implementation status.

## Architecture

- [ARC42 architecture documentation](docs/arc42/index.adoc)
- [C4 System Context and architecture model](docs/c4/workspace.dsl)
- [Executable requirements catalogue](docs/arc42/appendix-requirements.adoc)

Current implementation boundary: X.509 immutable profile/value types, enriched profile enums, canonical profile identity, typed integrity comparison, lifecycle states, and a registration-event envelope exist in the pure domain. YAML and manifest handling, audit emission, application use cases, adapters, persistence, publication, and deployment-policy runtime behavior remain absent.
