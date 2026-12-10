package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.infrastructure.kms.custody.RestrictedPlaintextCustodyDeclaration.NonClaim;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import io.cucumber.java.After;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

public final class RestrictedPlaintextTypedCustodyMaterialSteps {
    private final TypedCustodyScenarioDriver scenario = new TypedCustodyScenarioDriver();

    @And("restricted-local custody has {string}")
    public void configureAcknowledgement(String acknowledgement) {
        scenario.configureAcknowledgement(acknowledgement);
    }

    @And("the recovery-index input is {string}")
    public void configureRecoveryInput(String condition) {
        scenario.configureRecoveryInput(condition);
    }

    @And("the exact final custody object is {string}")
    public void configureCustodyObject(String custodyObject) {
        scenario.configureCustodyObject(custodyObject);
    }

    @When("restricted-local custody attempts {string}")
    public void attemptRestrictedCustodyOperation(String operation) {
        scenario.attempt(operation);
    }

    @Then("^(the typed record and exact raw secret object are admitted without exposing secret bytes or creating public-key bytes or SPKI|the same opaque handle, AES_256 metadata, fixedField, and initial counter are recovered without an asymmetric private/public correspondence check|the typed asymmetric record is admitted only after private/public correspondence validation|publication fails closed because private-key-only consent is insufficient for raw AES secret material|the record is interpreted and validated only as legacy asymmetric material|historical destruction state is preserved without recovering or inferring AES material as a live key|recovery fails closed because the version has no accepted meaning|recovery fails closed because the material kind has no accepted meaning|recovery fails closed because the material kind is malformed or ambiguous|recovery fails closed because the record type has no accepted meaning|publication fails closed because material kind and algorithm disagree|recovery fails closed rather than treating asymmetric encoding as raw AES material|publication fails closed because a live AES fixedField is not exactly 8 bytes|recovery fails closed because a live AES initialNextCounter is not 0|publication fails closed because raw AES_256 material is not exactly 32 bytes|recovery fails closed because raw AES_256 material is not exactly 32 bytes|recovery fails closed because the tagged digest does not bind the exact final custody object|recovery fails closed because typed asymmetric material retains mandatory private/public correspondence validation)$")
    public void assertObservedOutcome(String expectedOutcome) {
        TypedCustodyScenarioDriver.Outcome expected = switch (expectedOutcome) {
            case "the typed record and exact raw secret object are admitted without exposing secret bytes or creating public-key bytes or SPKI" -> TypedCustodyScenarioDriver.Outcome.RAW_PUBLICATION_ADMITTED;
            case "the same opaque handle, AES_256 metadata, fixedField, and initial counter are recovered without an asymmetric private/public correspondence check" -> TypedCustodyScenarioDriver.Outcome.RAW_RECOVERY_ADMITTED;
            case "the typed asymmetric record is admitted only after private/public correspondence validation" -> TypedCustodyScenarioDriver.Outcome.ASYMMETRIC_RECOVERY_ADMITTED;
            case "publication fails closed because private-key-only consent is insufficient for raw AES secret material" -> TypedCustodyScenarioDriver.Outcome.PRIVATE_ONLY_ACKNOWLEDGEMENT_REFUSED;
            case "the record is interpreted and validated only as legacy asymmetric material" -> TypedCustodyScenarioDriver.Outcome.LEGACY_ASYMMETRIC_RECOVERED;
            case "historical destruction state is preserved without recovering or inferring AES material as a live key" -> TypedCustodyScenarioDriver.Outcome.LEGACY_DESTRUCTION_PRESERVED;
            case "recovery fails closed because the version has no accepted meaning" -> TypedCustodyScenarioDriver.Outcome.UNSUPPORTED_VERSION_REFUSED;
            case "recovery fails closed because the material kind has no accepted meaning" -> TypedCustodyScenarioDriver.Outcome.UNKNOWN_MATERIAL_KIND_REFUSED;
            case "recovery fails closed because the material kind is malformed or ambiguous" -> TypedCustodyScenarioDriver.Outcome.AMBIGUOUS_MATERIAL_KIND_REFUSED;
            case "recovery fails closed because the record type has no accepted meaning" -> TypedCustodyScenarioDriver.Outcome.UNKNOWN_RECORD_TYPE_REFUSED;
            case "publication fails closed because material kind and algorithm disagree" -> TypedCustodyScenarioDriver.Outcome.KIND_ALGORITHM_MISMATCH_REFUSED;
            case "recovery fails closed rather than treating asymmetric encoding as raw AES material" -> TypedCustodyScenarioDriver.Outcome.ASYMMETRIC_AES_MISMATCH_REFUSED;
            case "publication fails closed because a live AES fixedField is not exactly 8 bytes" -> TypedCustodyScenarioDriver.Outcome.FIXED_FIELD_LENGTH_REFUSED;
            case "recovery fails closed because a live AES initialNextCounter is not 0" -> TypedCustodyScenarioDriver.Outcome.INITIAL_COUNTER_REFUSED;
            case "publication fails closed because raw AES_256 material is not exactly 32 bytes" -> TypedCustodyScenarioDriver.Outcome.SHORT_SECRET_REFUSED;
            case "recovery fails closed because raw AES_256 material is not exactly 32 bytes" -> TypedCustodyScenarioDriver.Outcome.LONG_SECRET_REFUSED;
            case "recovery fails closed because the tagged digest does not bind the exact final custody object" -> TypedCustodyScenarioDriver.Outcome.DIGEST_MISMATCH_REFUSED;
            case "recovery fails closed because typed asymmetric material retains mandatory private/public correspondence validation" -> TypedCustodyScenarioDriver.Outcome.MISSING_SPKI_REFUSED;
            default -> throw new AssertionError("Unrecognized expected outcome: " + expectedOutcome);
        };
        assertEquals(expected, scenario.outcome());

        if (expected == TypedCustodyScenarioDriver.Outcome.RAW_PUBLICATION_ADMITTED
                || expected == TypedCustodyScenarioDriver.Outcome.RAW_RECOVERY_ADMITTED) {
            assertEquals(KmsKeyAlgorithm.AES_256, scenario.recovered().metadata().algorithm());
            assertEquals(0, scenario.recovered().subjectPublicKeyInfo().length);
            var context = scenario.recovered().secretCustodyContext().orElseThrow();
            assertEquals(
                    ByteBuffer.wrap(scenario.generatedFixedField()).getLong(),
                    context.nonceFixedField().value());
            assertEquals(0L, context.initialNextCounter());
        } else if (expected == TypedCustodyScenarioDriver.Outcome.ASYMMETRIC_RECOVERY_ADMITTED) {
            assertEquals(KmsKeyAlgorithm.EC_P256, scenario.recovered().metadata().algorithm());
            assertTrue(scenario.recovered().subjectPublicKeyInfo().length > 0);
            assertTrue(scenario.recovered().secretCustodyContext().isEmpty());
            assertNotNull(scenario.mismatchedCorrespondenceRefusal());
        } else if (expected == TypedCustodyScenarioDriver.Outcome.LEGACY_ASYMMETRIC_RECOVERED) {
            assertEquals(KmsKeyAlgorithm.EC_P256, scenario.recovered().metadata().algorithm());
            assertTrue(scenario.recovered().secretCustodyContext().isEmpty());
            assertTrue(scenario.exactJournalPreserved());
        } else if (expected == TypedCustodyScenarioDriver.Outcome.LEGACY_DESTRUCTION_PRESERVED) {
            assertEquals(KeyLifecycleState.DESTROYING, scenario.recovered().metadata().state());
            assertTrue(scenario.recovered().secretCustodyContext().isEmpty());
            assertTrue(scenario.exactJournalPreserved());
        } else {
            assertNotNull(scenario.failure());
            assertFalse(scenario.rejectionBoundaryEvidence().isEmpty());
            scenario.rejectionBoundaryEvidence().forEach(
                    RestrictedPlaintextTypedCustodyMaterialSteps::assertNoUsableRejectedBoundary);
        }
    }

    @And("every accepted schema-{int} frame encodes schemaVersion unsigned {int}-bit value {int} in network byte order")
    public void assertSchemaVersion(int schema, int bits, int value) {
        assertEquals(3, schema);
        assertEquals(16, bits);
        assertEquals(3, value);
        assertEquals(value, scenario.declaration().typedMaterialSchemaVersion());
        assertTrue(scenario.acceptedSchemaThreeFrames().stream()
                .allMatch(frame -> frame.schemaVersion() == value
                        && frame.schemaBytesAreNetworkOrderThree()));
    }

    @And("every accepted schema-{int} frame places recordType unsigned {int}-bit and then materialKind immediately after sequence")
    public void assertRecordTypeAndMaterialKindOrder(int schema, int bits) {
        assertEquals(3, schema);
        assertEquals(8, bits);
        assertTrue(scenario.acceptedSchemaThreeFrames().stream()
                .allMatch(TypedCustodyScenarioDriver.ParsedFrame::recordTypeAndMaterialKindFollowSequence));
    }

    @And("schema-{int} recordType has exactly these stable values:")
    public void assertStableRecordTypes(int schema, io.cucumber.datatable.DataTable values) {
        assertEquals(3, schema);
        assertEquals(Set.of(0, 1, 2), values.asMaps().stream()
                .map(row -> Integer.parseInt(row.get("value")))
                .collect(Collectors.toSet()));
        assertEquals(
                Map.of(0, "LIVE_OR_METADATA", 1, "DESTROYING", 2, "TOMBSTONE"),
                scenario.declaration().schemaThreeRecordTypes());
        assertTrue(scenario.acceptedSchemaThreeFrames().stream()
                .map(TypedCustodyScenarioDriver.ParsedFrame::recordType)
                .allMatch(Set.of(0, 1, 2)::contains));
    }

    @And("schema-{int} materialKind is exactly one unsigned-{int}-bit-length-prefixed strict case-sensitive ASCII token {string} or {string}")
    public void assertMaterialKinds(int schema, int bits, String asymmetric, String raw) {
        assertEquals(3, schema);
        assertEquals(32, bits);
        assertEquals(Set.of(asymmetric, raw),
                scenario.declaration().schemaThreeMaterialSuffixes().keySet());
        assertTrue(scenario.acceptedSchemaThreeFrames().stream()
                .allMatch(frame -> Arrays.equals(
                        frame.materialKindBytes(),
                        frame.materialKind().getBytes(java.nio.charset.StandardCharsets.US_ASCII))));
    }

    @And("every schema-{int} body contains exactly once and in order nonceFixedFieldLength unsigned {int}-bit, nonceFixedField of that exact length, and initialNextCounter unsigned {int}-bit, with every multi-byte integer in network byte order")
    public void assertNonceFieldOrder(int schema, int lengthBits, int counterBits) {
        assertEquals(3, schema);
        assertEquals(32, lengthBits);
        assertEquals(64, counterBits);
        assertTrue(scenario.acceptedSchemaThreeFrames().stream()
                .allMatch(TypedCustodyScenarioDriver.ParsedFrame::nonceLengthAndCounterAreNetworkOrder));
    }

    @And("every admitted live RAW_AES_{int} record durably stores and binds the exact generated {int}-byte fixedField and initialNextCounter {int} on both publication and recovery")
    public void assertRawNonceContext(int aesBits, int fixedLength, int counter) {
        assertEquals(256, aesBits);
        assertEquals(8, fixedLength);
        assertEquals(0, counter);
        var rawFrames = scenario.acceptedSchemaThreeFrames().stream()
                .filter(frame -> frame.recordType() == 0 && frame.materialKind().equals("RAW_AES_256"))
                .toList();
        assertTrue(rawFrames.stream().allMatch(frame -> frame.nonceFixedField().length == fixedLength
                && frame.initialNextCounter() == counter));
        if (!rawFrames.isEmpty()) {
            var recoveredContext = scenario.recovered().secretCustodyContext().orElseThrow();
            assertEquals(
                    ByteBuffer.wrap(rawFrames.getFirst().nonceFixedField()).getLong(),
                    recoveredContext.nonceFixedField().value());
            assertEquals(counter, recoveredContext.initialNextCounter());
        }
    }

    @And("every admitted ASYMMETRIC_PKCS8 record has nonceFixedFieldLength {int} and initialNextCounter {int}, while every tombstone has nonceFixedFieldLength {int}, no fixedField bytes, and its retained material kind")
    public void assertAsymmetricAndTombstoneNonceShape(
            int asymmetricLength, int asymmetricCounter, int tombstoneLength) {
        assertTrue(scenario.acceptedSchemaThreeFrames().stream()
                .filter(frame -> frame.materialKind().equals("ASYMMETRIC_PKCS8"))
                .allMatch(frame -> frame.nonceFixedField().length == asymmetricLength
                        && frame.initialNextCounter() == asymmetricCounter));
        assertTrue(scenario.acceptedSchemaThreeFrames().stream()
                .filter(frame -> frame.recordType() == 2)
                .allMatch(frame -> frame.nonceFixedField().length == tombstoneLength));
    }

    @And("schema-{int} RAW_AES_{int} selects the distinct {string} custody-object suffix solely after schema and material-kind validation, while schema-{int} ASYMMETRIC_PKCS8 and legacy asymmetric material retain {string}")
    public void assertTypedSuffixes(
            int schema, int aesBits, String rawSuffix, int repeatedSchema, String asymmetricSuffix) {
        assertEquals(3, schema);
        assertEquals(3, repeatedSchema);
        assertEquals(256, aesBits);
        assertEquals(rawSuffix,
                scenario.declaration().schemaThreeMaterialSuffixes().get("RAW_AES_256"));
        assertEquals(asymmetricSuffix,
                scenario.declaration().schemaThreeMaterialSuffixes().get("ASYMMETRIC_PKCS8"));
        scenario.acceptedSchemaThreeFrames().stream()
                .filter(frame -> frame.recordType() == 0)
                .forEach(frame -> {
                    assertTrue(Files.isRegularFile(scenario.objectPath(frame)));
                    assertTrue(scenario.objectPath(frame).getFileName().toString().endsWith(
                            scenario.declaration().schemaThreeMaterialSuffixes()
                                    .get(frame.materialKind())));
                });
    }

    @And("schema versions {int} and {int} contain no materialKind, retain their historical implicit asymmetric PKCS#{int} meanings, and are never inferred, rewritten, or migrated to schema {int}")
    public void assertLegacyPreservation(int one, int two, int pkcs, int typed) {
        assertEquals(8, pkcs);
        assertEquals(typed, scenario.declaration().typedMaterialSchemaVersion());
        assertEquals(Map.of(one, "ASYMMETRIC_PKCS8", two, "ASYMMETRIC_PKCS8"),
                scenario.declaration().legacyMaterialMeanings());
        if (scenario.outcome() == TypedCustodyScenarioDriver.Outcome.LEGACY_ASYMMETRIC_RECOVERED
                || scenario.outcome()
                        == TypedCustodyScenarioDriver.Outcome.LEGACY_DESTRUCTION_PRESERVED) {
            assertTrue(scenario.exactJournalPreserved());
        }
    }

    @And("whenever a schema-{int} LIVE_OR_METADATA record is the latest durable state, its kind-selected exact final custody object exists and matches its {string} tagged digest")
    public void assertLiveObjectDigest(int schema, String digestTag) throws Exception {
        assertEquals(3, schema);
        for (var frame : scenario.acceptedSchemaThreeFrames().stream()
                .filter(candidate -> candidate.recordType() == 0)
                .toList()) {
            assertEquals(digestTag, frame.digestTag());
            assertTrue(Files.isRegularFile(scenario.objectPath(frame)));
            assertArrayEquals(
                    frame.materialDigest(),
                    MessageDigest.getInstance(digestTag)
                            .digest(Files.readAllBytes(scenario.objectPath(frame))));
        }
    }

    @And("a schema-{int} DESTROYING record preserves the preceding tagged digest and material context unchanged, verifies the object when present, and accepts post-unlink absence only under matching durable destruction intent, stable operation identity, and custody history")
    public void assertDestroyingLifecycle(int schema) throws Exception {
        assertEquals(3, schema);
        var evidence = scenario.exerciseDestroyingLifecycle();
        if (evidence == null) {
            return;
        }
        assertArrayEquals(
                evidence.liveFrame().materialDigest(), evidence.destroyingFrame().materialDigest());
        assertEquals(evidence.liveFrame().digestTag(), evidence.destroyingFrame().digestTag());
        assertArrayEquals(
                evidence.destroyingFrame().materialDigest(),
                MessageDigest.getInstance(evidence.destroyingFrame().digestTag())
                        .digest(evidence.presentObject()));
        assertEquals(evidence.liveFrame().materialKind(), evidence.destroyingFrame().materialKind());
        assertArrayEquals(
                evidence.liveFrame().nonceFixedField(), evidence.destroyingFrame().nonceFixedField());
        assertEquals(
                evidence.liveFrame().initialNextCounter(),
                evidence.destroyingFrame().initialNextCounter());
        assertEquals(KeyLifecycleState.DESTROYING, evidence.presentRestart().metadata().state());
        assertEquals(KeyLifecycleState.DESTROYING, evidence.absentRestart().metadata().state());
        assertEquals(evidence.operationId(), evidence.recoveryState().operationId());
        assertEquals(evidence.requestedAt(), evidence.recoveryState().requestedAt());
        assertEquals(
                Set.of(
                        "material-present",
                        "operation-id-mismatch",
                        "caller-mismatch",
                        "request-time-mismatch"),
                evidence.tombstoneRefusals().keySet());
        evidence.tombstoneRefusals().values().forEach(org.junit.jupiter.api.Assertions::assertNotNull);
        var terminalBoundary = evidence.terminalBoundaryEvidence();
        assertTrue(terminalBoundary.listedKeys().isEmpty());
        assertEquals(
                KeyLifecycleState.DESTROYING,
                terminalBoundary.terminalRecovery().metadata().state());
        assertNotNull(terminalBoundary.directReadFailure());
        assertNotNull(terminalBoundary.cryptographicAdmissionFailure());
        assertNotNull(terminalBoundary.materialAdmissionFailure());
        assertFalse(Files.exists(evidence.objectPath()));
        assertNotNull(evidence.tamperRefusal());
    }

    @And("every schema-{int} TOMBSTONE has empty digest-tag and digest fields and is accepted only after the kind-selected final custody object is absent")
    public void assertTombstoneLifecycle(int schema) {
        assertEquals(3, schema);
        var evidence = scenario.exerciseTombstoneLifecycle();
        if (evidence == null) {
            return;
        }
        assertTrue(evidence.tombstoneFrame().digestTag().isEmpty());
        assertEquals(0, evidence.tombstoneFrame().materialDigest().length);
        assertEquals(0, evidence.tombstoneFrame().nonceFixedField().length);
        assertEquals(0L, evidence.tombstoneFrame().initialNextCounter());
        assertEquals(
                scenario.exerciseDestroyingLifecycle().destroyingFrame().materialKind(),
                evidence.tombstoneFrame().materialKind());
        assertEquals(KeyLifecycleState.DESTROYED, evidence.restarted().metadata().state());
        assertFalse(Files.exists(evidence.objectPath()));
        assertNotNull(evidence.tamperRefusal());
    }

    @And("every accepted schema-{int} frame verifies its checksum over frameLength followed by body")
    public void assertSchemaThreeChecksums(int schema) {
        assertEquals(3, schema);
        assertTrue(scenario.acceptedSchemaThreeFrames().stream()
                .allMatch(TypedCustodyScenarioDriver.ParsedFrame::checksumValid));
    }

    @And("every rejection occurs before a usable key is published, recovered, listed, read, or admitted to a cryptographic operation")
    public void assertRejectionsAreUnusable() {
        if (scenario.failure() != null) {
            assertFalse(scenario.rejectionBoundaryEvidence().isEmpty());
            scenario.rejectionBoundaryEvidence().forEach(
                    RestrictedPlaintextTypedCustodyMaterialSteps::assertNoUsableRejectedBoundary);
        }
        var independent = scenario.exerciseIndependentRejectionCoverage();
        if (!independent.isEmpty()) {
            assertEquals(20, independent.size());
            assertEquals(
                    Set.of(
                            "frame-checksum-mismatch",
                            "frame-bad-magic",
                            "frame-nonconsecutive-sequence",
                            "frame-length-below-bound",
                            "frame-length-above-bound",
                            "frame-trailing-torn-length-prefix",
                            "frame-trailing-torn-body",
                            "raw-shape-with-spki",
                            "asymmetric-shape-with-nonce",
                            "asymmetric-shape-with-counter",
                            "tombstone-kind-algorithm-mismatch",
                            "tombstone-state-mismatch",
                            "tombstone-spki-present",
                            "tombstone-digest-tag-present",
                            "tombstone-digest-present",
                            "tombstone-nonce-present",
                            "tombstone-counter-nonzero",
                            "pkcs8-indefinite-der-length",
                            "pkcs8-excessive-der-length-octets",
                            "pkcs8-nonminimal-long-form-length"),
                    independent.stream()
                            .map(TypedCustodyScenarioDriver.IndependentRejectionEvidence::label)
                            .collect(Collectors.toSet()));
            independent.forEach(evidence -> {
                assertNotNull(evidence.refusal());
                assertNoUsableRejectedBoundary(evidence.boundaryEvidence());
            });
        }
    }

    private static void assertNoUsableRejectedBoundary(
            TypedCustodyScenarioDriver.BoundaryEvidence evidence) {
        assertTrue(evidence.listedKeys().isEmpty());
        assertNotNull(evidence.directReadFailure());
        assertNotNull(evidence.recoveryFailure());
        assertNotNull(evidence.cryptographicAdmissionFailure());
        assertNotNull(evidence.materialAdmissionFailure());
    }

    @And("no path silently rewrites, migrates, or reinterprets a legacy asymmetric record as AES material")
    public void assertNoLegacyReinterpretation() {
        assertEquals(
                Map.of(1, "ASYMMETRIC_PKCS8", 2, "ASYMMETRIC_PKCS8"),
                scenario.declaration().legacyMaterialMeanings());
        if (scenario.outcome() == TypedCustodyScenarioDriver.Outcome.LEGACY_ASYMMETRIC_RECOVERED
                || scenario.outcome()
                        == TypedCustodyScenarioDriver.Outcome.LEGACY_DESTRUCTION_PRESERVED) {
            assertTrue(scenario.exactJournalPreserved());
        }
    }

    @And("the outcome claims no encrypted software custody, production custody, HSM backing, rollback protection, physical erasure, regulatory conformity, or compliance")
    public void assertSecurityNonClaims() {
        assertEquals(Set.of(NonClaim.values()), scenario.declaration().nonClaims());
    }

    @After("@REQ-KMS-PLAINTEXT-CUSTODY-017")
    public void removeScenarioArtifacts() throws IOException {
        scenario.cleanup();
    }
}
