# JavaSpec framework correction request — nested enum record components

## Blocking defect

JavaSpec `1.0.0-RC4-dev-4a140c9` (JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`) regenerates an uncompilable constructor cast when a record component uses an enum nested in the record.

For the component `MagnonceAuthorityStateBasename.State state`, generated support contains:

```java
beConstructedWith(
        (MagnonceAuthority) null,
        (com.magrathea.trustengine.kms.encryption.State) null,
        0L,
        (UUID) null);
```

The cast must retain the nested type:

```java
(com.magrathea.trustengine.kms.encryption.MagnonceAuthorityStateBasename.State) null
```

The same generated class already uses the correct nested type for the `state()` matcher return and expectation parameters. Constructor support is therefore internally inconsistent.

## Sealed reproducer

Trace: `fe03762d-aa1f-4ec6-9450-ad17b0cba62a`
Events SHA-256: `aa179ffdef9858f9bee5bef0c978770598a8d2206571252133aacf4219759d62`
Seal SHA-256: `2f59d3bea8eb0f44253ff642a4d9591c9732b12aeb9ebddf49bbea5c54cbfeb2`

The sealed chronology is:

1. Pre-baseline launcher fingerprint selected the exact JAR above.
2. Java 21 baseline passed `60/60`.
3. `javaspec describe` created only `MagnonceAuthorityStateBasenameSpec`.
4. A no-write dry run reported the missing record and pending skeleton.
5. `javaspec run --generate` first created the production path and printed the exact matching `Generated record skeleton:` line.
6. After the bounded implementation, cached selected/subject/domain runs reported `1/1`, `1/1`, and `61/61`.
7. `mvn -q -pl trust-engine-kms-domain verify` regenerated support and failed at constructor line 10 on nonexistent package-level `State`.
8. A JavaSpec run using a fresh compile output reproduced the same generated-support compilation error.

The generated support at failure has SHA-256 `563e2afb9fd847d3b2b5ec5c33c4df9f5bc14c68a3bb0b0686f13f40c6fc7655`.

## Required framework regression test

Add an isolated JavaSpec fixture with a record whose component type is its own nested enum, for example:

```java
record NestedStateRecord(NestedStateRecord.State state) {
    enum State { OPEN, CLOSED }
}
```

The specification must provide both constructor and accessor evidence. Regenerate support from an empty generated-support and compile-output location, then assert all of the following:

1. Constructor support casts to the fully qualified nested type.
2. No import or cast targets a nonexistent package-level `State`.
3. Constructor, accessor matcher, positive expectation, negative expectation, and throw support agree on the same nested type.
4. The generated support compiles from a fresh output directory.
5. CLI generation and Maven-integrated regeneration produce equivalent compilable support.
6. A stale JavaSpec class cache cannot turn the regression test green.

## Prohibited workarounds

- Do not add a package-level domain `State` enum.
- Do not hand-edit generated `SpecSupport`.
- Do not weaken or remove constructor/accessor expectations.
- Do not redesign the domain solely to accommodate generated support.

## Completion and retry gate

After the JavaSpec fix and regression test pass, publish a new launcher artifact and fingerprint. Return through `bdd-java-planner` to `spec-driven` for a completely new sealed trace from clean commit/tree `140ef905fd9bd29d42740e31b96f7da701031e7c` / `378fd12ba3bbd434bde7966b6013ed6ff32c9fe2` (or an explicitly approved descendant). Because post-seal hygiene removed the attempted subject and specification, the retry is a new-subject flow: capture a fresh pre-baseline fingerprint, run `describe`, preserve production absence through the first specification edit and meaningful RED, and let `javaspec run --generate` be the first creator of production again.
