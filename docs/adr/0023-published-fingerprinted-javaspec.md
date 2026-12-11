# ADR 0023 — Use published fingerprinted JavaSpec artifacts

## Status

Accepted for the G01 candidate; supersedes the RC4-specific artifact selection
in the architecture constraints, while retaining fingerprint verification.

## Context

G01 requires reproducible Java 21 verification and retains JavaSpec specs.
The local RC4 artifacts used in historical semantic gates differ from Maven
Central artifacts at the same coordinates; Central RC4 support generation
fails to compile. The maintainer retired the named legacy authoring workflows,
not specification-driven practice. A Central RC5 diagnostic passed the full
reactor; the 41 KMS and 44 X.509 generated supports were byte-identical to
the local-RC4 output and all 363 reported domain case statuses matched. These
observations do not establish general framework or dataset equivalence.

## Decision

Select Central `1.0.0-RC5` consistently for JavaSpec core, plugin, engine and
launcher. Before the semantic reactor, resolve and fail-closed check all three
JAR fingerprints with `scripts/verify-javaspec-artifacts`; the launcher also
checks the core JAR. CI performs this check. Existing requirements, historical
RC4 evidence, datasets and their provenance remain intact. Qualify the exact
candidate with a fresh Maven repository and the locked web UI before promotion.

## Consequences

A clean runner can obtain the pinned inputs without the historical local RC4
cache. A toolchain change requires renewed qualification. This selection does
not claim equivalence beyond the recorded results or promote partial products.
