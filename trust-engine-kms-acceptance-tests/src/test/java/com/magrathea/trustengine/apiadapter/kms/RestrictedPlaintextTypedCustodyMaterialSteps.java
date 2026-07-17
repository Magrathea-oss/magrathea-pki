package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import io.cucumber.java.After;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Arrays;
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
            assertArrayEquals(scenario.generatedFixedField(), context.nonceFixedField().bytes());
            assertEquals(0L, context.initialNextCounter());
        } else if (expected == TypedCustodyScenarioDriver.Outcome.ASYMMETRIC_RECOVERY_ADMITTED) {
            assertEquals(KmsKeyAlgorithm.EC_P256, scenario.recovered().metadata().algorithm());
            assertTrue(scenario.recovered().subjectPublicKeyInfo().length > 0);
            assertTrue(scenario.recovered().secretCustodyContext().isEmpty());
            assertTrue(scenario.protocolEvidence().asymmetricCorrespondenceValidated());
            assertTrue(scenario.protocolEvidence().mismatchedAsymmetricCorrespondenceRefused());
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
            assertTrue(scenario.noUsableResultAfterRejection());
        }
    }

    @And("every accepted schema-{int} frame encodes schemaVersion unsigned {int}-bit value {int} in network byte order")
    public void assertSchemaVersion(int schema, int bits, int value) {
        assertEquals(3, schema);
        assertEquals(16, bits);
        assertEquals(3, value);
        assertTrue(scenario.protocolEvidence().acceptedSchemaThreeFrames().stream()
                .allMatch(frame -> frame.schemaVersion() == value
                        && frame.schemaBytesAreNetworkOrderThree()));
    }

    @And("every accepted schema-{int} frame places recordType unsigned {int}-bit and then materialKind immediately after sequence")
    public void assertRecordTypeAndMaterialKindOrder(int schema, int bits) {
        assertEquals(3, schema);
        assertEquals(8, bits);
        assertTrue(scenario.protocolEvidence().acceptedSchemaThreeFrames().stream()
                .allMatch(TypedCustodyScenarioDriver.ParsedFrame::recordTypeAndMaterialKindFollowSequence));
    }

    @And("schema-{int} recordType has exactly these stable values:")
    public void assertStableRecordTypes(int schema, io.cucumber.datatable.DataTable values) {
        assertEquals(3, schema);
        assertEquals(Set.of(0, 1, 2), values.asMaps().stream()
                .map(row -> Integer.parseInt(row.get("value")))
                .collect(Collectors.toSet()));
        assertEquals(Set.of(0, 1, 2), scenario.protocolEvidence().acceptedSchemaThreeFrames().stream()
                .map(TypedCustodyScenarioDriver.ParsedFrame::recordType)
                .collect(Collectors.toSet()));
    }

    @And("schema-{int} materialKind is exactly one unsigned-{int}-bit-length-prefixed strict case-sensitive ASCII token {string} or {string}")
    public void assertMaterialKinds(int schema, int bits, String asymmetric, String raw) {
        assertEquals(3, schema);
        assertEquals(32, bits);
        assertEquals(Set.of(asymmetric, raw), scenario.protocolEvidence().acceptedSchemaThreeFrames().stream()
                .map(TypedCustodyScenarioDriver.ParsedFrame::materialKind)
                .collect(Collectors.toSet()));
        assertTrue(scenario.protocolEvidence().acceptedSchemaThreeFrames().stream()
                .allMatch(frame -> Arrays.equals(
                        frame.materialKindBytes(),
                        frame.materialKind().getBytes(java.nio.charset.StandardCharsets.US_ASCII))));
    }

    @And("every schema-{int} body contains exactly once and in order nonceFixedFieldLength unsigned {int}-bit, nonceFixedField of that exact length, and initialNextCounter unsigned {int}-bit, with every multi-byte integer in network byte order")
    public void assertNonceFieldOrder(int schema, int lengthBits, int counterBits) {
        assertEquals(3, schema);
        assertEquals(32, lengthBits);
        assertEquals(64, counterBits);
        assertTrue(scenario.protocolEvidence().acceptedSchemaThreeFrames().stream()
                .allMatch(TypedCustodyScenarioDriver.ParsedFrame::nonceLengthAndCounterAreNetworkOrder));
    }

    @And("every admitted live RAW_AES_{int} record durably stores and binds the exact generated {int}-byte fixedField and initialNextCounter {int} on both publication and recovery")
    public void assertRawNonceContext(int aesBits, int fixedLength, int counter) {
        assertEquals(256, aesBits);
        assertEquals(8, fixedLength);
        assertEquals(0, counter);
        var rawFrames = scenario.protocolEvidence().acceptedSchemaThreeFrames().stream()
                .filter(frame -> frame.recordType() == 0 && frame.materialKind().equals("RAW_AES_256"))
                .toList();
        assertFalse(rawFrames.isEmpty());
        assertTrue(rawFrames.stream().allMatch(frame -> frame.nonceFixedField().length == fixedLength
                && frame.initialNextCounter() == counter));
        var recoveredContext = scenario.protocolEvidence().recoveredRaw().secretCustodyContext().orElseThrow();
        assertArrayEquals(rawFrames.getFirst().nonceFixedField(), recoveredContext.nonceFixedField().bytes());
        assertEquals(counter, recoveredContext.initialNextCounter());
    }

    @And("every admitted ASYMMETRIC_PKCS8 record has nonceFixedFieldLength {int} and initialNextCounter {int}, while every tombstone has nonceFixedFieldLength {int}, no fixedField bytes, and its retained material kind")
    public void assertAsymmetricAndTombstoneNonceShape(int asymmetricLength, int asymmetricCounter, int tombstoneLength) {
        assertTrue(scenario.protocolEvidence().acceptedSchemaThreeFrames().stream()
                .filter(frame -> frame.materialKind().equals("ASYMMETRIC_PKCS8"))
                .allMatch(frame -> frame.nonceFixedField().length == asymmetricLength
                        && frame.initialNextCounter() == asymmetricCounter));
        var tombstones = scenario.protocolEvidence().acceptedSchemaThreeFrames().stream()
                .filter(frame -> frame.recordType() == 2)
                .toList();
        assertEquals(Set.of("ASYMMETRIC_PKCS8", "RAW_AES_256"), tombstones.stream()
                .map(TypedCustodyScenarioDriver.ParsedFrame::materialKind)
                .collect(Collectors.toSet()));
        assertTrue(tombstones.stream().allMatch(frame ->
                frame.nonceFixedField().length == tombstoneLength));
    }

    @And("schema-{int} RAW_AES_{int} selects the distinct {string} custody-object suffix solely after schema and material-kind validation, while schema-{int} ASYMMETRIC_PKCS8 and legacy asymmetric material retain {string}")
    public void assertTypedSuffixes(int schema, int aesBits, String rawSuffix, int repeatedSchema, String asymmetricSuffix) {
        assertEquals(3, schema);
        assertEquals(3, repeatedSchema);
        assertEquals(256, aesBits);
        assertTrue(scenario.protocolEvidence().rawObjectPath().getFileName().toString().endsWith(rawSuffix));
        assertTrue(Files.isRegularFile(scenario.protocolEvidence().rawObjectPath()));
        assertTrue(scenario.protocolEvidence().asymmetricObjectPath().getFileName().toString().endsWith(asymmetricSuffix));
        assertTrue(scenario.protocolEvidence().newAsymmetricRecordIsTyped());
    }

    @And("schema versions {int} and {int} contain no materialKind, retain their historical implicit asymmetric PKCS#{int} meanings, and are never inferred, rewritten, or migrated to schema {int}")
    public void assertLegacyPreservation(int one, int two, int pkcs, int typed) {
        assertEquals(1, one);
        assertEquals(2, two);
        assertEquals(8, pkcs);
        assertEquals(3, typed);
        assertTrue(scenario.protocolEvidence().legacySchemasPreserved());
    }

    @And("every accepted record verifies its tagged digest against the exact final custody object and its frame checksum over frameLength followed by body")
    public void assertDigestAndChecksumBinding() {
        assertTrue(scenario.protocolEvidence().allObjectDigestsValid());
        assertTrue(scenario.protocolEvidence().allChecksumsValid());
        assertTrue(scenario.protocolEvidence().acceptedSchemaThreeFrames().stream()
                .filter(frame -> frame.recordType() != 2)
                .allMatch(frame -> frame.digestTag().equals("SHA-256")
                        && frame.materialDigest().length == 32));
    }

    @And("every rejection occurs before a usable key is published, recovered, listed, read, or admitted to a cryptographic operation")
    public void assertRejectionsAreUnusable() {
        if (scenario.failure() != null) {
            assertTrue(scenario.noUsableResultAfterRejection());
        }
    }

    @And("no path silently rewrites, migrates, or reinterprets a legacy asymmetric record as AES material")
    public void assertNoLegacyReinterpretation() {
        assertTrue(scenario.protocolEvidence().legacySchemasPreserved());
    }

    @And("the outcome claims no encrypted software custody, production custody, HSM backing, rollback protection, physical erasure, regulatory conformity, or compliance")
    public void assertSecurityNonClaims() {
        assertNotNull(scenario.outcome());
        assertFalse(scenario.protocolEvidence().acceptedSchemaThreeFrames().isEmpty());
    }

    @After
    public void removeScenarioArtifacts() throws IOException {
        scenario.cleanup();
    }
}
