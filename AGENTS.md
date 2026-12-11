# AGENTS.md — Repository Policy

## Suite roadmap precedence

The current Magrathea suite roadmap supersedes legacy named agent workflows in
this file. References to `bdd-java`, `story-driven`, `spec-driven` and their
planner or scaffolder are historical process labels, not requirements to invoke
particular agents or skills. Continue story-driven Cucumber/Gherkin and
specification-driven JavaSpec practice; preserve requirement IDs, architecture
boundaries and evidence. Dataset-specific provenance rules apply when dataset
work is explicitly in scope. Never infer a passed gate from an unavailable tool
or an unexecuted test.

This repository follows **BDD-first Java development** with Cucumber/Gherkin and JavaSpec.

## Requirement-First Development

- Story BDD uses Cucumber/Gherkin when executable living documentation is valuable.
- Spec BDD uses javaspec for focused pure-domain behavior.
- Do not write direct hand-written JUnit behavior tests; JUnit Platform remains runner infrastructure only.
- The executable plan is **Gherkin** (`.feature` files) plus approved focused javaspec specifications.
- No `PLAN.md` is maintained as a planning artifact.
- At least one meaningful RED test must exist before production code changes.
- A requirement is complete only when production behavior exists and semantic validation passes.

## Gherkin as Executable Plan

- Feature files are the single source of truth for requirements.
- Multiple validation modes (unit, integration, e2e) reuse the same feature file.
- Different validation modes differ only through step definitions, glue, runner configuration, tags, profiles, or validation adapters.

## Multi-Runner Rule

- Do not duplicate feature text for different runners.
- Feature files define scenarios; runners define how they are validated.

## Thin Adapter Rule

Adapters follow:

```text
extract -> delegate -> response
```

Adapters must not contain:
- Domain rules
- Application orchestration
- Persistence logic
- Checksum/ETag computation
- In-memory production state
- Bucket/object existence rules
- Multipart state machines
- Cross-bounded-context translation outside explicit ACL/adapter modules

## Serialized Output Delegation Rule

Any production of serialized output (DER, BER, JSON, XML, HTML, CSV, YAML, or any text/binary wire format) MUST be delegated to a specialized infrastructure adapter. Hand-coded byte manipulation, string concatenation for structured formats, or manual tag writing is FORBIDDEN in domain and application layers.

Each manual serialization site MUST be:
- Identified with a comment `// @TODO: replace with proper FORMAT parser/encoder`
- Replaced by an adapter implementing a port interface from the application layer
- The adapter uses a standard library (BouncyCastle for DER/BER, Jackson for JSON, SnakeYaml for YAML, a template engine for HTML, etc.)
- The adapter is flagged as a candidate for future replacement when a project-specific parser/encoder is built

Violations found during code review generate a `SERIALIZATION_DELEGATION_VIOLATION` typed stop and block promotion until resolved.

This rule applies regardless of layer. Domain services that produce DER bytes (e.g., IssuanceService), application use cases that build JSON with StringBuilder, or infrastructure adapters that hand-code any wire format all violate this rule.

## spec-driven Domain Implementation

- `spec-driven` implements pure domain behavior one Java behavior slice at a time using **javaspec** red-green-refactor discipline:
  1. admit one externally meaningful behavior;
  2. establish a green baseline;
  3. add one javaspec RED example;
  4. classify the meaningful failure or typed stop;
  5. apply the smallest coherent GREEN domain change;
  6. optionally refactor without changing behavior;
  7. verify selected behavior, full specification, and domain module;
  8. hand off structured evidence to `dataset-writer`.
- A slice means semantic atomicity, not method-count atomicity. One behavior may require a constructor, factory, record component, invariant, typed error, private helper, or multiple mechanically generated members when they are necessary for the same domain behavior.
- A slice is invalid when it batches independent behaviors, weakens a specification, leaves pending generated stubs while claiming GREEN, or works around a javaspec framework incoherence as production design.
- Domain examples must trace to a Gherkin requirement, ADR, or approved domain-design decision. Do not invent javaspec examples solely to create dataset rows.

## story-driven Use Case and Adapter Validation

- `story-driven` implements exactly one coherent Gherkin scenario or application behavior per slice.
- `story-driven` owns application use cases, Cucumber runners, glue, inbound adapters, outbound infrastructure adapters, and adapter-side validation.
- Use cases and adapters are validated through Gherkin scenarios, not through javaspec.
- If a scenario exposes missing pure domain behavior, `story-driven` must stop with `MISSING_DOMAIN_BEHAVIOR` and hand off to `spec-driven`; it must not implement domain rules in application, glue, or adapters.
- Use-case Javadocs should include lightweight traceability to the use-case ID, feature file, and ARC42 requirements appendix section.

## Anti-Fake Completion Rule

Do not create fake functionality or overclaim support. Do not claim completion for placeholder, hardcoded, no-op, config-only, compile-only, or test-double-only behavior.

Use explicit status tags:

- `@implemented-and-validated`
- `@implemented-not-e2e-validated`
- `@partial`
- `@config-only`
- `@placeholder`
- `@absent`
- `@not-implemented`

## Documentation Gap Reporting

Missing documentation is reported with statuses:

- `actionable`
- `blocked`
- `missing-agent-capability`
- `out-of-scope`
- `stale`
- `unknown`

## Technical Baseline

- Java 21 is the default language level.
- Spring Boot 4.2.x is the runtime/application target. The synchronized Maven platform parent pins the candidate patch.
- Immutable domain value objects should normally use Java records unless a specific domain or tooling constraint requires a class.
- Aggregate roots normally use final classes with identity semantics, private construction, invariant-preserving behavior, and deterministic evolution. Records are normally IDs, values, commands, events, snapshots, and projections.
- Production Java files contain at most 50 non-Javadoc source lines and packages contain at most 10 top-level types, but semantic boundaries take priority: do not manufacture helper types or namespaces merely to satisfy counts.

## DDD and Persistence Admission

Before implementation, classify every proposed type as aggregate root, entity, value object, domain event, domain service, application service, immutable protocol document, projection, port, or adapter. Record identity, invariants, lifecycle, consistency boundary, and bounded-context owner.

Before persistence work, classify the durable boundary as one of:

- current-state repository;
- aggregate event store;
- write-ahead log (WAL), idempotency, or exact-result store;
- audit-evidence store;
- transactional outbox;
- immutable document/artifact store; or
- projection/read model.

An aggregate event store requires a real aggregate root, stable aggregate ID, pure decision/fold, per-aggregate ordered stream, monotonic version, expected-version/CAS append, deterministic replay, typed concurrency failure, and rebuildable projections. Append-only storage or an `Event` suffix is insufficient.

Do not delete or weaken a behavior-backed implementation until its replacement passes the same semantic, crash, concurrency, corruption, capacity, and recovery matrix. Compile-only success is not replacement evidence.

## Bounded Contexts

ADR 0015 defines exactly two bounded contexts:

1. **Key Management** is upstream and owns `ManagedKey`, provider-neutral lifecycle/capability semantics, custody integration, and cryptographic-operation boundaries.
2. **PKI** is downstream and owns certification authorities, certificate profiles, certificate issuance/revocation, protocol documents, publication, and status projections. X.509, SSH, and CVC are protocol subdomains/modules inside PKI.

PKI maps only through a PKI-owned anti-corruption layer. PKI aggregate source must not import Key Management domain types directly; it keeps only an ACL-owned opaque key reference. Key Management never imports PKI types. HSM, PKCS #11, TPM, and software custody remain internal Key Management infrastructure concerns.

## Ownership by Layer

| Layer / Artifact | Owner |
|---|---|
| `*-domain` pure domain behavior, invariants, value objects, aggregates, domain services | `spec-driven` |
| `*-application` use cases and application orchestration | `story-driven` |
| `*-infrastructure` outbound adapters, persistence adapters, crypto/provider integrations | `story-driven` |
| `*-adapter`, handlers, routers, controllers, Cucumber runners, step definitions | `story-driven` |
| `docs/dataset/**`, dataset manifests, validation artifacts, resume capsules | `dataset-writer` |
| Maven scaffolding, parent POMs, module POMs, Dockerfile, `.dockerignore` | `bdd-java-scaffolder` |
| Frontend code | Frontend agents (only when Gherkin requires it) |

## Dataset Ownership

- `dataset-writer` independently records and validates sealed `spec-driven` JavaSpec trajectories. `story-driven` and Cucumber trajectories are never dataset inputs.
- `dataset-curator` is a separate read-only gate for SFT, RL, preference, incident-evaluation, and partition decisions. It never repairs the artifacts it reviews; correction requests return through the planner to `dataset-writer`.
- Implementation agents do not author, approve, or repair their own raw dataset records, and `dataset-writer` does not approve its own derived training views.
- Dataset episodes are not automatically positive training data because tests passed. `BEHAVIOR_VERIFIED`, `CURATED_SFT_CANDIDATE`, and `CURATED_SFT` are separate curation states.
- SFT tool observations require preceding structured assistant tool calls with real bounded arguments. RL state artifacts must be temporally bounded and must not expose later actions, patches, observations, rewards, or terminal results.
- The previous domain-training corpus was explicitly discarded after quality regressions. Dataset numbering restarts at `0001`; only newly captured, sealed, javaspec-guided episodes may enter the replacement corpus.

## Typed Stops and Handoffs

- A correct typed stop is useful output and must be handed to `dataset-writer` with reproducible evidence.
- Common stop outcomes include `FRAMEWORK_INCOHERENCE`, `SPECIFICATION_AMBIGUITY`, `DOMAIN_MODEL_INCONSISTENCY`, `BASELINE_FAILURE`, `BUILD_ENVIRONMENT_FAILURE`, `SECURITY_RISK`, `REGRESSION_DETECTED`, `CONTEXT_LIMIT_REACHED`, and `HUMAN_DECISION_REQUIRED`.
- `spec-driven` and `story-driven` return success, typed stops, and checkpoints to `bdd-java-planner` using the active handoff contract.
- Only sealed `spec-driven` javaspec trajectories may be delegated to `dataset-writer`; story-driven/Cucumber work is never dataset input.
- `dataset-writer` may return a validated correction request or compact resume capsule, but never modifies production, specs, Gherkin, ADRs, POMs, or adapters to make an episode valid.

## Generated Artifact Language

All generated project artifacts, source-code comments, documentation, ADRs, reports, C4 descriptions, and user-facing text are written in **English**.

## Reactive Application and Repository Design

Application repository/gateway ports live in dedicated application boundary modules and depend internally only on domain contracts plus the reactive API required by the port. Domain is pure and never contains `Mono`, `Flux`, `byte[]`, buffers, paths, or serialization concerns.

Reactive contracts preserve natural cardinality:

- `Mono<T>` means zero or one result, including singular lookup, append acknowledgement, or command outcome.
- `Flux<T>` means zero to many results, including an event stream or projection query.
- Both `Mono` and `Flux` participate in Reactive Streams demand and cancellation.
- Application command handlers load aggregate state/events, invoke domain behavior, and persist results; repositories do not receive commands and invent domain events.
- No production application chain calls `.subscribe()`, `.block()`, `.blockLast()`, `Future.get()`, or unbounded `.collectList()`; the inbound runtime boundary subscribes.
- Blocking-only providers are isolated lazily behind infrastructure adapters on an appropriate scheduler, without a blocking bridge back into the chain.
- `DataBuffer` is used only when a transport/resource contract justifies it; it is not a blanket substitute for `ByteBuffer` in storage code.
- Repository and persistence implementations live in separate infrastructure modules named for their actual pattern. A signing WAL must not be named or claimed as event sourcing.
