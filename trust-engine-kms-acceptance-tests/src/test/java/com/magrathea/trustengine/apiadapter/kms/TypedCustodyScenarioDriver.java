package com.magrathea.trustengine.apiadapter.kms;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.destruction.DestructionAssuranceReport;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionRecoveryState;
import com.magrathea.trustengine.application.kms.lifecycle.KeyListEntry;
import com.magrathea.trustengine.application.kms.destruction.KeyMaterialDestructionReceipt;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.custody.RestrictedPlaintextCustodyDeclaration;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Scenario validation adapter. Cucumber glue delegates all custody mechanics to this class. */
final class TypedCustodyScenarioDriver {
    private static final int MAGIC = 0x4d4b5249;
    private static final int CHECKSUM_BYTES = 32;
    private static final String JOURNAL = ".custody-recovery-index-v1";
    private static final String RAW = "RAW_AES_256";
    private static final String ASYMMETRIC = "ASYMMETRIC_PKCS8";
    private static final byte[] SECRET = bytes(32, 0x21);
    private static final byte[] FIXED_FIELD = bytes(8, 0x51);
    private static final Instant CREATED_AT = Instant.parse("2026-07-17T12:00:00Z");
    private static final String HANDLE = "dHlwZWQtY3VzdG9keS0wMQ";

    enum Outcome {
        RAW_PUBLICATION_ADMITTED,
        RAW_RECOVERY_ADMITTED,
        ASYMMETRIC_RECOVERY_ADMITTED,
        PRIVATE_ONLY_ACKNOWLEDGEMENT_REFUSED,
        LEGACY_ASYMMETRIC_RECOVERED,
        LEGACY_DESTRUCTION_PRESERVED,
        UNSUPPORTED_VERSION_REFUSED,
        UNKNOWN_MATERIAL_KIND_REFUSED,
        AMBIGUOUS_MATERIAL_KIND_REFUSED,
        UNKNOWN_RECORD_TYPE_REFUSED,
        KIND_ALGORITHM_MISMATCH_REFUSED,
        ASYMMETRIC_AES_MISMATCH_REFUSED,
        FIXED_FIELD_LENGTH_REFUSED,
        INITIAL_COUNTER_REFUSED,
        SHORT_SECRET_REFUSED,
        LONG_SECRET_REFUSED,
        DIGEST_MISMATCH_REFUSED,
        MISSING_SPKI_REFUSED
    }

    private final Path root = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-typed-custody-" + UUID.randomUUID());
    private boolean privateAndSecretAcknowledged;
    private String recordCondition;
    private String custodyObject;
    private String operation;
    private Outcome outcome;
    private RuntimeException failure;
    private RecoveredCustodiedKey recovered;
    private byte[] generatedFixedField;
    private byte[] journalBeforeRecovery;
    private byte[] journalAfterRecovery;
    private Path evidenceDirectory;
    private KeyHandle evidenceHandle;
    private Path evidenceObjectPath;
    private byte[] evidenceMaterial;
    private RuntimeException mismatchedCorrespondenceRefusal;
    private final List<RejectedBoundaryTarget> rejectedBoundaryTargets = new ArrayList<>();
    private List<BoundaryEvidence> rejectionBoundaryEvidence = List.of();
    private DestroyingEvidence destroyingEvidence;
    private KeyMaterialDestructionReceipt destructionReceipt;
    private TombstoneEvidence tombstoneEvidence;
    private List<IndependentRejectionEvidence> independentRejectionEvidence;

    void configureAcknowledgement(String acknowledgement) {
        privateAndSecretAcknowledged = acknowledgement.startsWith(
                "the new explicit private-and-secret-material acknowledgement");
    }

    void configureRecoveryInput(String condition) {
        recordCondition = condition;
    }

    void configureCustodyObject(String object) {
        custodyObject = object;
    }

    void attempt(String requestedOperation) {
        operation = requestedOperation;
        outcome = switch (recordCondition) {
                case "a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256, algorithm AES_256, no SPKI, an exact generated 8-byte fixedField, and initialNextCounter 0" ->
                        operation.equals("publication") ? publishValidRaw() : recoverValidRaw();
                case "a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256, algorithm AES_256, no SPKI, the durably bound exact 8-byte fixedField, and initialNextCounter 0" -> recoverValidRaw();
                case "a schema-3 LIVE_OR_METADATA record with materialKind ASYMMETRIC_PKCS8, algorithm EC_P256, mandatory SPKI, nonceFixedFieldLength 0, and initialNextCounter 0" -> recoverValidAsymmetric();
                case "an otherwise valid schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256, algorithm AES_256, no SPKI, an exact generated 8-byte fixedField, and initialNextCounter 0" -> refusePrivateOnlyAcknowledgement();
                case "a schema-1 live or metadata record with its historical algorithm and required SPKI" -> recoverLegacySchemaOne();
                case "a schema-2 destruction record with its historical asymmetric meaning" -> recoverLegacySchemaTwoDestruction();
                case "an unsupported recovery-index version" -> refuseFixture(unsupportedVersionFixture(), Outcome.UNSUPPORTED_VERSION_REFUSED);
                case "schema 3 with an unknown materialKind token" -> refuseFixture(unknownMaterialKindFixture(), Outcome.UNKNOWN_MATERIAL_KIND_REFUSED);
                case "schema 3 with missing, duplicate, conflicting, trailing, or misplaced materialKind data" -> refuseAllMalformedMaterialKinds();
                case "schema 3 with an unknown recordType value" -> refuseFixture(unknownRecordTypeFixture(), Outcome.UNKNOWN_RECORD_TYPE_REFUSED);
                case "a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256 paired with a non-AES algorithm" -> refuseRawPublication(ecMetadata(), SECRET, FIXED_FIELD, 0L, Outcome.KIND_ALGORITHM_MISMATCH_REFUSED);
                case "a schema-3 record with materialKind ASYMMETRIC_PKCS8 paired with algorithm AES_256" -> refuseFixture(asymmetricAesMismatchFixture(), Outcome.ASYMMETRIC_AES_MISMATCH_REFUSED);
                case "a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256, algorithm AES_256, and a 7-byte nonceFixedField" -> refuseRawPublication(aesMetadata(), SECRET, bytes(7, 0x61), 0L, Outcome.FIXED_FIELD_LENGTH_REFUSED);
                case "a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256, algorithm AES_256, an 8-byte nonceFixedField, and initialNextCounter 1" -> refuseFixture(rawFixture(SECRET, FIXED_FIELD, 1L, sha256(SECRET)), Outcome.INITIAL_COUNTER_REFUSED);
                case "a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256 and algorithm AES_256" ->
                        operation.equals("publication")
                                ? refuseRawPublication(aesMetadata(), bytes(31, 0x31), FIXED_FIELD, 0L, Outcome.SHORT_SECRET_REFUSED)
                                : custodyObject.startsWith("33 ")
                                        ? refuseFixture(rawFixture(bytes(33, 0x41), FIXED_FIELD, 0L, sha256(bytes(33, 0x41))), Outcome.LONG_SECRET_REFUSED)
                                        : refuseFixture(rawFixture(SECRET, FIXED_FIELD, 0L, sha256(bytes(32, 0x11))), Outcome.DIGEST_MISMATCH_REFUSED);
                case "a schema-3 record with materialKind ASYMMETRIC_PKCS8 without its required SPKI" -> refuseFixture(missingSpkiFixture(), Outcome.MISSING_SPKI_REFUSED);
            default -> throw new AssertionError("Unrecognized recovery-index condition: " + recordCondition);
        };
        if (failure != null) {
            rejectionBoundaryEvidence = rejectedBoundaryTargets.stream()
                    .map(this::invokeRejectedAvailabilityBoundaries)
                    .toList();
        }
    }

    Outcome outcome() {
        return outcome;
    }

    RuntimeException failure() {
        return failure;
    }

    RecoveredCustodiedKey recovered() {
        return recovered;
    }

    byte[] generatedFixedField() {
        return generatedFixedField == null ? null : generatedFixedField.clone();
    }

    boolean exactJournalPreserved() {
        return journalBeforeRecovery != null
                && Arrays.equals(journalBeforeRecovery, journalAfterRecovery);
    }

    List<BoundaryEvidence> rejectionBoundaryEvidence() {
        return rejectionBoundaryEvidence;
    }

    List<ParsedFrame> acceptedSchemaThreeFrames() {
        if (evidenceDirectory == null) {
            return List.of();
        }
        try {
            return parseSchemaThreeFrames(Files.readAllBytes(evidenceDirectory.resolve(JOURNAL)));
        } catch (IOException error) {
            throw new AssertionError("Cannot inspect selected scenario journal", error);
        }
    }

    RestrictedPlaintextCustodyDeclaration declaration() {
        return PlainFileKeyStoreAdapter.custodyDeclaration();
    }

    Path objectPath(ParsedFrame frame) {
        String suffix = declaration().schemaThreeMaterialSuffixes().get(frame.materialKind());
        if (suffix == null || evidenceDirectory == null) {
            throw new AssertionError("No selected custody object path for material kind " + frame.materialKind());
        }
        return evidenceDirectory.resolve(frame.handle() + suffix);
    }

    RuntimeException mismatchedCorrespondenceRefusal() {
        return mismatchedCorrespondenceRefusal;
    }

    DestroyingEvidence exerciseDestroyingLifecycle() {
        if (destroyingEvidence != null || acceptedSchemaThreeFrames().isEmpty()) {
            return destroyingEvidence;
        }
        try {
            ParsedFrame live = acceptedSchemaThreeFrames().getLast();
            DestructionOperationId operationId = new DestructionOperationId("typed-selected-destroy-01");
            Instant requestedAt = CREATED_AT.plusSeconds(1);
            PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selected(
                    configuration(evidenceDirectory, privateAndSecretAcknowledged));
            adapter.appendDestroyingIntent(evidenceHandle, operationId, "acceptance", requestedAt);
            PlainFileKeyStoreAdapter presentRestart = PlainFileKeyStoreAdapter.selected(
                    configuration(evidenceDirectory, privateAndSecretAcknowledged));
            RecoveredCustodiedKey present = presentRestart.recoverCommitted(evidenceHandle);
            KeyDestructionRecoveryState recoveryState = presentRestart
                    .findDestructionRecovery(evidenceHandle)
                    .orElseThrow();
            ParsedFrame destroying = acceptedSchemaThreeFrames().getLast();
            byte[] presentObject = Files.readAllBytes(evidenceObjectPath);
            KeyMaterialDestructionReceipt provisionalReceipt = new KeyMaterialDestructionReceipt(
                    DestructionAssuranceReport.forRestrictedPlaintextCompletion(
                            "PlainFileKeyStoreAdapter",
                            "acceptance refusal evidence only"));
            Map<String, RuntimeException> tombstoneRefusals = Map.of(
                    "material-present",
                    capture(() -> presentRestart.appendDestroyedTombstone(
                            evidenceHandle,
                            operationId,
                            "acceptance",
                            requestedAt,
                            requestedAt.plusSeconds(1),
                            provisionalReceipt)),
                    "operation-id-mismatch",
                    capture(() -> presentRestart.appendDestroyedTombstone(
                            evidenceHandle,
                            new DestructionOperationId("typed-selected-destroy-other"),
                            "acceptance",
                            requestedAt,
                            requestedAt.plusSeconds(1),
                            provisionalReceipt)),
                    "caller-mismatch",
                    capture(() -> presentRestart.appendDestroyedTombstone(
                            evidenceHandle,
                            operationId,
                            "other-caller",
                            requestedAt,
                            requestedAt.plusSeconds(1),
                            provisionalReceipt)),
                    "request-time-mismatch",
                    capture(() -> presentRestart.appendDestroyedTombstone(
                            evidenceHandle,
                            operationId,
                            "acceptance",
                            requestedAt.minusSeconds(1),
                            requestedAt.plusSeconds(1),
                            provisionalReceipt)));
            requireFailureMessage(
                    tombstoneRefusals.get("material-present"),
                    "provider key material remains addressable");
            tombstoneRefusals.entrySet().stream()
                    .filter(entry -> !entry.getKey().equals("material-present"))
                    .forEach(entry -> requireFailureMessage(
                            entry.getValue(), "does not match the durable DESTROYING intent"));
            TerminalBoundaryEvidence terminalBoundaryEvidence =
                    invokeTerminalRefusalAvailabilityBoundaries(evidenceDirectory);
            destructionReceipt = presentRestart.destroy(evidenceHandle, operationId);
            PlainFileKeyStoreAdapter absentRestart = PlainFileKeyStoreAdapter.selected(
                    configuration(evidenceDirectory, privateAndSecretAcknowledged));
            RecoveredCustodiedKey absent = absentRestart.recoverCommitted(evidenceHandle);

            byte[] tampered = evidenceMaterial.clone();
            tampered[0] ^= 0x5a;
            Files.write(evidenceObjectPath, tampered);
            Files.setPosixFilePermissions(
                    evidenceObjectPath, PosixFilePermissions.fromString("rw-------"));
            RuntimeException tamperRefusal = capture(() -> PlainFileKeyStoreAdapter.selected(
                    configuration(evidenceDirectory, privateAndSecretAcknowledged)));
            Files.delete(evidenceObjectPath);
            PlainFileKeyStoreAdapter.selected(
                    configuration(evidenceDirectory, privateAndSecretAcknowledged));
            destroyingEvidence = new DestroyingEvidence(
                    live,
                    destroying,
                    present,
                    absent,
                    recoveryState,
                    operationId,
                    requestedAt,
                    evidenceObjectPath,
                    presentObject,
                    tombstoneRefusals,
                    terminalBoundaryEvidence,
                    tamperRefusal);
            return destroyingEvidence;
        } catch (IOException error) {
            throw new AssertionError("Cannot exercise selected DESTROYING lifecycle", error);
        }
    }

    TombstoneEvidence exerciseTombstoneLifecycle() {
        if (tombstoneEvidence != null) {
            return tombstoneEvidence;
        }
        DestroyingEvidence destroying = exerciseDestroyingLifecycle();
        if (destroying == null) {
            return null;
        }
        try {
            PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selected(
                    configuration(evidenceDirectory, privateAndSecretAcknowledged));
            Instant completedAt = destroying.requestedAt().plusSeconds(1);
            adapter.appendDestroyedTombstone(
                    evidenceHandle,
                    destroying.operationId(),
                    "acceptance",
                    destroying.requestedAt(),
                    completedAt,
                    destructionReceipt);
            ParsedFrame tombstone = acceptedSchemaThreeFrames().getLast();
            RecoveredCustodiedKey restarted = PlainFileKeyStoreAdapter.selected(
                            configuration(evidenceDirectory, privateAndSecretAcknowledged))
                    .recoverCommitted(evidenceHandle);

            Files.write(evidenceObjectPath, evidenceMaterial);
            Files.setPosixFilePermissions(
                    evidenceObjectPath, PosixFilePermissions.fromString("rw-------"));
            RuntimeException tamperRefusal = capture(() -> PlainFileKeyStoreAdapter.selected(
                    configuration(evidenceDirectory, privateAndSecretAcknowledged)));
            Files.delete(evidenceObjectPath);
            PlainFileKeyStoreAdapter.selected(
                    configuration(evidenceDirectory, privateAndSecretAcknowledged));
            tombstoneEvidence = new TombstoneEvidence(
                    tombstone, restarted, evidenceObjectPath, tamperRefusal);
            return tombstoneEvidence;
        } catch (IOException error) {
            throw new AssertionError("Cannot exercise selected TOMBSTONE lifecycle", error);
        }
    }

    List<IndependentRejectionEvidence> exerciseIndependentRejectionCoverage() {
        if (outcome != Outcome.RAW_PUBLICATION_ADMITTED) {
            return List.of();
        }
        if (independentRejectionEvidence != null) {
            return independentRejectionEvidence;
        }
        try {
            List<FixtureCase> cases = new ArrayList<>();
            Fixture validRaw = rawFixture(SECRET, FIXED_FIELD, 0L, sha256(SECRET));
            cases.add(new FixtureCase(
                    "frame-checksum-mismatch",
                    mutateFrame(validRaw, frame -> frame[frame.length - 1] ^= 0x01),
                    "checksum mismatch"));
            cases.add(new FixtureCase(
                    "frame-bad-magic",
                    mutateFrame(validRaw, frame -> {
                        ByteBuffer.wrap(frame).putInt(Integer.BYTES, 0x42414421);
                        refreshChecksum(frame);
                    }),
                    "Unsupported custody recovery format magic"));
            cases.add(new FixtureCase(
                    "frame-nonconsecutive-sequence",
                    mutateFrame(validRaw, frame -> {
                        ByteBuffer.wrap(frame).putLong(Integer.BYTES * 2 + Short.BYTES, 2L);
                        refreshChecksum(frame);
                    }),
                    "Nonconsecutive custody recovery commit sequence"));
            cases.add(new FixtureCase(
                    "frame-length-below-bound",
                    mutateFrame(validRaw, frame -> ByteBuffer.wrap(frame).putInt(CHECKSUM_BYTES + 31)),
                    "Malformed or out-of-bounds custody recovery frame length"));
            cases.add(new FixtureCase(
                    "frame-length-above-bound",
                    mutateFrame(validRaw, frame -> ByteBuffer.wrap(frame).putInt(Integer.MAX_VALUE)),
                    "Malformed or out-of-bounds custody recovery frame length"));

            KeyPair shapePair = ecKeyPair();
            byte[] validPrivateKey = shapePair.getPrivate().getEncoded();
            byte[] validSpki = shapePair.getPublic().getEncoded();
            cases.add(new FixtureCase(
                    "raw-shape-with-spki",
                    fixture(new FrameValues(
                            3, 0, RAW, aesMetadata(), validSpki, sha256(SECRET),
                            FIXED_FIELD, 0L, KindLayout.NORMAL, false),
                            ".aes256", SECRET),
                    "RAW_AES_256 typed custody shape is invalid"));
            cases.add(new FixtureCase(
                    "asymmetric-shape-with-nonce",
                    fixture(new FrameValues(
                            3, 0, ASYMMETRIC, ecMetadata(), validSpki, sha256(validPrivateKey),
                            FIXED_FIELD, 0L, KindLayout.NORMAL, false),
                            ".pk8", validPrivateKey),
                    "ASYMMETRIC_PKCS8 typed custody shape is invalid"));
            cases.add(new FixtureCase(
                    "asymmetric-shape-with-counter",
                    fixture(new FrameValues(
                            3, 0, ASYMMETRIC, ecMetadata(), validSpki, sha256(validPrivateKey),
                            new byte[0], 1L, KindLayout.NORMAL, false),
                            ".pk8", validPrivateKey),
                    "ASYMMETRIC_PKCS8 typed custody shape is invalid"));

            cases.addAll(malformedTypedTombstoneCases(validSpki));
            cases.addAll(typedAsymmetricDerCases(validSpki));

            List<IndependentRejectionEvidence> evidence = new ArrayList<>();
            for (FixtureCase fixtureCase : cases) {
                evidence.add(rejectInstalledFixture(fixtureCase));
            }
            evidence.add(rejectTrailingTornJournal(
                    "frame-trailing-torn-length-prefix",
                    Arrays.copyOf(validRaw.frame(), Integer.BYTES - 1)));
            evidence.add(rejectTrailingTornJournal(
                    "frame-trailing-torn-body",
                    Arrays.copyOf(validRaw.frame(), validRaw.frame().length - 1)));
            independentRejectionEvidence = List.copyOf(evidence);
            return independentRejectionEvidence;
        } catch (Exception error) {
            throw new AssertionError("Cannot establish independent typed-custody rejection evidence", error);
        }
    }

    void cleanup() throws IOException {
        deleteRecursively(root);
    }

    private Outcome publishValidRaw() {
        Path directory = root.resolve("raw-publication");
        PlainFileKeyStoreAdapter adapter = adapter(
                directory, privateAndSecretAcknowledged, HANDLE);
        generatedFixedField = FIXED_FIELD.clone();
        CustodiedKey stored = adapter.storeRawSecretForAcceptance(
                aesMetadata(), SECRET, generatedFixedField, 0L);
        recovered = adapter.recoverCommitted(stored.keyHandle());
        selectEvidence(directory, stored.keyHandle(), ".aes256");
        return Outcome.RAW_PUBLICATION_ADMITTED;
    }

    private Outcome recoverValidRaw() {
        Path directory = root.resolve("raw-recovery");
        PlainFileKeyStoreAdapter writer = adapter(
                directory, privateAndSecretAcknowledged, HANDLE);
        generatedFixedField = FIXED_FIELD.clone();
        CustodiedKey stored = writer.storeRawSecretForAcceptance(
                aesMetadata(), SECRET, generatedFixedField, 0L);
        recovered = PlainFileKeyStoreAdapter.selected(
                        configuration(directory, privateAndSecretAcknowledged))
                .recoverCommitted(stored.keyHandle());
        selectEvidence(directory, stored.keyHandle(), ".aes256");
        return Outcome.RAW_RECOVERY_ADMITTED;
    }

    private Outcome recoverValidAsymmetric() {
        Path directory = root.resolve("asymmetric-recovery");
        PlainFileKeyStoreAdapter writer = adapter(
                directory, privateAndSecretAcknowledged, HANDLE);
        CustodiedKey stored = writer.generateAndStore(ecMetadata());
        recovered = PlainFileKeyStoreAdapter.selected(
                        configuration(directory, privateAndSecretAcknowledged))
                .recoverCommitted(stored.keyHandle());
        selectEvidence(directory, stored.keyHandle(), ".pk8");
        try {
            mismatchedCorrespondenceRefusal = verifyMismatchedCorrespondenceRefusal(
                    root.resolve("selected-mismatched-correspondence"));
        } catch (Exception error) {
            throw new AssertionError("Cannot exercise asymmetric correspondence refusal", error);
        }
        return Outcome.ASYMMETRIC_RECOVERY_ADMITTED;
    }

    private Outcome refusePrivateOnlyAcknowledgement() {
        Path directory = root.resolve("private-only");
        PlainFileKeyStoreAdapter adapter = adapter(
                directory, privateAndSecretAcknowledged, HANDLE);
        failure = capture(() -> adapter.storeRawSecretForAcceptance(
                aesMetadata(), SECRET, FIXED_FIELD, 0L));
        requireFailureMessage(
                failure,
                PlainFileKeyStoreConfiguration.PRIVATE_AND_SECRET_ACKNOWLEDGEMENT_CONFIGURATION_KEY);
        assertNoFinalMaterial(directory);
        rejectedBoundaryTargets.add(new RejectedBoundaryTarget(directory, privateAndSecretAcknowledged));
        return Outcome.PRIVATE_ONLY_ACKNOWLEDGEMENT_REFUSED;
    }

    private Outcome recoverLegacySchemaOne() {
        try {
            Path directory = root.resolve("legacy-one");
            KeyPair pair = ecKeyPair();
            byte[] object = pair.getPrivate().getEncoded();
            byte[] frame = schemaOneFrame(pair, sha256(object));
            install(directory, frame, ".pk8", object);
            journalBeforeRecovery = Files.readAllBytes(directory.resolve(JOURNAL));
            recovered = PlainFileKeyStoreAdapter.selected(
                            configuration(directory, privateAndSecretAcknowledged))
                    .recoverCommitted(new KeyHandle(HANDLE));
            journalAfterRecovery = Files.readAllBytes(directory.resolve(JOURNAL));
            evidenceDirectory = directory;
            return Outcome.LEGACY_ASYMMETRIC_RECOVERED;
        } catch (Exception error) {
            throw new AssertionError("Cannot establish schema-1 recovery fixture", error);
        }
    }

    private Outcome recoverLegacySchemaTwoDestruction() {
        try {
            Path directory = root.resolve("legacy-two");
            KeyPair pair = ecKeyPair();
            byte[] object = pair.getPrivate().getEncoded();
            byte[] frame = schemaTwoDestroyingFrame(pair, sha256(object));
            install(directory, frame, ".pk8", object);
            journalBeforeRecovery = Files.readAllBytes(directory.resolve(JOURNAL));
            PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selected(
                    configuration(directory, privateAndSecretAcknowledged));
            recovered = adapter.recoverCommitted(new KeyHandle(HANDLE));
            journalAfterRecovery = Files.readAllBytes(directory.resolve(JOURNAL));
            evidenceDirectory = directory;
            return Outcome.LEGACY_DESTRUCTION_PRESERVED;
        } catch (Exception error) {
            throw new AssertionError("Cannot establish schema-2 recovery fixture", error);
        }
    }

    private Outcome refuseRawPublication(
            KeyMetadata metadata,
            byte[] material,
            byte[] fixedField,
            long counter,
            Outcome refusal) {
        Path directory = root.resolve("publication-refusal-" + refusal.name().toLowerCase());
        PlainFileKeyStoreAdapter adapter = adapter(
                directory, privateAndSecretAcknowledged, HANDLE);
        failure = capture(() -> adapter.storeRawSecretForAcceptance(
                metadata, material, fixedField, counter));
        requireFailureMessage(failure, refusalMessage(refusal));
        assertNoFinalMaterial(directory);
        rejectedBoundaryTargets.add(new RejectedBoundaryTarget(directory, privateAndSecretAcknowledged));
        return refusal;
    }

    private Outcome refuseFixture(Fixture fixture, Outcome refusal) {
        try {
            Path directory = root.resolve("recovery-refusal-" + refusal.name().toLowerCase());
            install(directory, fixture.frame(), fixture.suffix(), fixture.object());
            failure = capture(() -> PlainFileKeyStoreAdapter.selected(
                    configuration(directory, privateAndSecretAcknowledged)));
            requireFailureMessage(failure, refusalMessage(refusal));
            rejectedBoundaryTargets.add(new RejectedBoundaryTarget(directory, privateAndSecretAcknowledged));
            return refusal;
        } catch (IOException error) {
            throw new AssertionError("Cannot install recovery refusal fixture", error);
        }
    }

    private Outcome refuseAllMalformedMaterialKinds() {
        List<Fixture> malformed = malformedMaterialKindFixtures();
        for (int index = 0; index < malformed.size(); index++) {
            Path directory = root.resolve("malformed-kind-" + index);
            try {
                Fixture fixture = malformed.get(index);
                install(directory, fixture.frame(), fixture.suffix(), fixture.object());
                RuntimeException rejected = capture(
                        () -> PlainFileKeyStoreAdapter.selected(
                                configuration(directory, privateAndSecretAcknowledged)));
                if (rejected == null) {
                    throw new AssertionError("Malformed material kind variant was accepted: " + index);
                }
                requireFailureMessage(rejected, "custody");
                failure = rejected;
                rejectedBoundaryTargets.add(
                        new RejectedBoundaryTarget(directory, privateAndSecretAcknowledged));
            } catch (IOException error) {
                throw new AssertionError("Cannot install malformed material-kind fixture", error);
            }
        }
        return Outcome.AMBIGUOUS_MATERIAL_KIND_REFUSED;
    }

    private static RuntimeException verifyMismatchedCorrespondenceRefusal(Path directory)
            throws Exception {
        KeyPair privatePair = ecKeyPair();
        KeyPair unrelatedPublicPair = ecKeyPair();
        byte[] object = privatePair.getPrivate().getEncoded();
        FrameValues values = new FrameValues(
                3,
                0,
                ASYMMETRIC,
                ecMetadata(),
                unrelatedPublicPair.getPublic().getEncoded(),
                sha256(object),
                new byte[0],
                0L,
                KindLayout.NORMAL,
                false);
        install(directory, schemaThreeFrameStatic(values), ".pk8", object);
        RuntimeException refusal = capture(
                () -> PlainFileKeyStoreAdapter.selected(configuration(directory, true)));
        requireFailureMessage(refusal, "Custody recovery key identity validation failed");
        return refusal;
    }

    static boolean legacySchemasRemainImplicit(Path base) {
        try {
            return verifyLegacyEvidence(base);
        } catch (Exception error) {
            throw new AssertionError("Cannot establish legacy custody protocol evidence", error);
        }
    }

    private static boolean verifyLegacyEvidence(Path base) throws Exception {
        Path one = base.resolve("schema-one");
        KeyPair pairOne = ecKeyPair();
        byte[] objectOne = pairOne.getPrivate().getEncoded();
        install(one, schemaOneFrame(pairOne, sha256(objectOne)), ".pk8", objectOne);
        byte[] schemaOneBefore = Files.readAllBytes(one.resolve(JOURNAL));
        RecoveredCustodiedKey recoveredOne = PlainFileKeyStoreAdapter.selected(configuration(one, true))
                .recoverCommitted(new KeyHandle(HANDLE));
        byte[] schemaOneAfter = Files.readAllBytes(one.resolve(JOURNAL));

        Path two = base.resolve("schema-two");
        KeyPair pairTwo = ecKeyPair();
        byte[] objectTwo = pairTwo.getPrivate().getEncoded();
        install(two, schemaTwoDestroyingFrame(pairTwo, sha256(objectTwo)), ".pk8", objectTwo);
        byte[] schemaTwoBefore = Files.readAllBytes(two.resolve(JOURNAL));
        RecoveredCustodiedKey recoveredTwo = PlainFileKeyStoreAdapter.selected(configuration(two, true))
                .recoverCommitted(new KeyHandle(HANDLE));
        byte[] schemaTwoAfter = Files.readAllBytes(two.resolve(JOURNAL));
        return recoveredOne.metadata().algorithm() == KmsKeyAlgorithm.EC_P256
                && recoveredOne.subjectPublicKeyInfo().length > 0
                && recoveredOne.secretCustodyContext().isEmpty()
                && recoveredTwo.metadata().state() == KeyLifecycleState.DESTROYING
                && recoveredTwo.secretCustodyContext().isEmpty()
                && Arrays.equals(schemaOneBefore, schemaOneAfter)
                && Arrays.equals(schemaTwoBefore, schemaTwoAfter)
                && !containsAscii(schemaOneAfter, RAW)
                && !containsAscii(schemaTwoAfter, RAW)
                && !containsAscii(schemaOneAfter, ASYMMETRIC)
                && !containsAscii(schemaTwoAfter, ASYMMETRIC);
    }

    private List<FixtureCase> malformedTypedTombstoneCases(byte[] validSpki) {
        return List.of(
                tombstoneCase(
                        "tombstone-kind-algorithm-mismatch",
                        ASYMMETRIC,
                        metadata(KmsKeyAlgorithm.AES_256, KeyLifecycleState.DESTROYED),
                        new byte[0],
                        "",
                        new byte[0],
                        new byte[0],
                        0L),
                tombstoneCase(
                        "tombstone-state-mismatch",
                        ASYMMETRIC,
                        ecMetadata(),
                        new byte[0],
                        "",
                        new byte[0],
                        new byte[0],
                        0L),
                tombstoneCase(
                        "tombstone-spki-present",
                        ASYMMETRIC,
                        metadata(KmsKeyAlgorithm.EC_P256, KeyLifecycleState.DESTROYED),
                        validSpki,
                        "",
                        new byte[0],
                        new byte[0],
                        0L),
                tombstoneCase(
                        "tombstone-digest-tag-present",
                        ASYMMETRIC,
                        metadata(KmsKeyAlgorithm.EC_P256, KeyLifecycleState.DESTROYED),
                        new byte[0],
                        "SHA-256",
                        new byte[0],
                        new byte[0],
                        0L),
                tombstoneCase(
                        "tombstone-digest-present",
                        ASYMMETRIC,
                        metadata(KmsKeyAlgorithm.EC_P256, KeyLifecycleState.DESTROYED),
                        new byte[0],
                        "",
                        sha256(SECRET),
                        new byte[0],
                        0L),
                tombstoneCase(
                        "tombstone-nonce-present",
                        ASYMMETRIC,
                        metadata(KmsKeyAlgorithm.EC_P256, KeyLifecycleState.DESTROYED),
                        new byte[0],
                        "",
                        new byte[0],
                        new byte[] {0x01},
                        0L),
                tombstoneCase(
                        "tombstone-counter-nonzero",
                        ASYMMETRIC,
                        metadata(KmsKeyAlgorithm.EC_P256, KeyLifecycleState.DESTROYED),
                        new byte[0],
                        "",
                        new byte[0],
                        new byte[0],
                        1L));
    }

    private FixtureCase tombstoneCase(
            String label,
            String materialKind,
            KeyMetadata metadata,
            byte[] spki,
            String digestTag,
            byte[] digest,
            byte[] fixedField,
            long counter) {
        return new FixtureCase(
                label,
                new Fixture(
                        schemaThreeTombstoneFrame(
                                materialKind,
                                metadata,
                                spki,
                                digestTag,
                                digest,
                                fixedField,
                                counter),
                        ".pk8",
                        null),
                "Schema-3 typed custody tombstone shape is invalid");
    }

    private List<FixtureCase> typedAsymmetricDerCases(byte[] validSpki) {
        return List.of(
                asymmetricDerCase(
                        "pkcs8-indefinite-der-length",
                        new byte[] {0x30, (byte) 0x80},
                        validSpki,
                        "PKCS#8 has invalid DER length"),
                asymmetricDerCase(
                        "pkcs8-excessive-der-length-octets",
                        new byte[] {0x30, (byte) 0x85, 0, 0, 0, 0, 0},
                        validSpki,
                        "PKCS#8 has invalid DER length"),
                asymmetricDerCase(
                        "pkcs8-nonminimal-long-form-length",
                        new byte[] {0x30, (byte) 0x81, 0x01, 0x00},
                        validSpki,
                        "PKCS#8 uses non-minimal DER length"));
    }

    private FixtureCase asymmetricDerCase(
            String label, byte[] object, byte[] validSpki, String refusalMessage) {
        FrameValues values = new FrameValues(
                3,
                0,
                ASYMMETRIC,
                ecMetadata(),
                validSpki,
                sha256(object),
                new byte[0],
                0L,
                KindLayout.NORMAL,
                false);
        return new FixtureCase(label, fixture(values, ".pk8", object), refusalMessage);
    }

    private IndependentRejectionEvidence rejectInstalledFixture(FixtureCase fixtureCase) {
        try {
            Path directory = root.resolve("independent-refusal-" + fixtureCase.label());
            Fixture fixture = fixtureCase.fixture();
            if (fixture.object() == null) {
                installJournal(directory, fixture.frame());
            } else {
                install(directory, fixture.frame(), fixture.suffix(), fixture.object());
            }
            RuntimeException refusal = capture(() -> PlainFileKeyStoreAdapter.selected(
                    configuration(directory, true)));
            requireFailureMessage(refusal, fixtureCase.refusalMessage());
            return new IndependentRejectionEvidence(
                    fixtureCase.label(),
                    refusal,
                    invokeRejectedAvailabilityBoundaries(new RejectedBoundaryTarget(directory, true)));
        } catch (IOException error) {
            throw new AssertionError("Cannot install independent rejection fixture", error);
        }
    }

    private IndependentRejectionEvidence rejectTrailingTornJournal(
            String label, byte[] tornJournal) {
        try {
            Path directory = root.resolve("independent-refusal-" + label);
            installJournal(directory, tornJournal);
            PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selected(
                    configuration(directory, true));
            RuntimeException refusal = capture(() -> adapter.appendDestroyingIntent(
                    new KeyHandle(HANDLE),
                    new DestructionOperationId("torn-frame-destroy"),
                    "acceptance",
                    CREATED_AT.plusSeconds(1)));
            requireFailureMessage(refusal, "unrepaired trailing torn append");
            return new IndependentRejectionEvidence(
                    label,
                    refusal,
                    invokeRejectedAvailabilityBoundaries(new RejectedBoundaryTarget(directory, true)));
        } catch (IOException error) {
            throw new AssertionError("Cannot install trailing torn-frame fixture", error);
        }
    }

    private Fixture mutateFrame(Fixture fixture, java.util.function.Consumer<byte[]> mutation) {
        byte[] mutated = fixture.frame().clone();
        mutation.accept(mutated);
        return new Fixture(mutated, fixture.suffix(), fixture.object());
    }

    private Fixture fixture(FrameValues values, String suffix, byte[] object) {
        return new Fixture(schemaThreeFrame(values), suffix, object);
    }

    private static void refreshChecksum(byte[] frame) {
        byte[] checksum = sha256(Arrays.copyOf(frame, frame.length - CHECKSUM_BYTES));
        System.arraycopy(checksum, 0, frame, frame.length - CHECKSUM_BYTES, CHECKSUM_BYTES);
    }

    private Fixture unsupportedVersionFixture() {
        return rawFixture(SECRET, FIXED_FIELD, 0L, sha256(SECRET), 4, 0, RAW, KindLayout.NORMAL, false);
    }

    private Fixture unknownMaterialKindFixture() {
        return rawFixture(SECRET, FIXED_FIELD, 0L, sha256(SECRET), 3, 0, "raw_aes_256", KindLayout.NORMAL, false);
    }

    private List<Fixture> malformedMaterialKindFixtures() {
        return List.of(
                rawFixture(SECRET, FIXED_FIELD, 0L, sha256(SECRET), 3, 0, RAW, KindLayout.MISSING, false),
                rawFixture(SECRET, FIXED_FIELD, 0L, sha256(SECRET), 3, 0, RAW, KindLayout.DUPLICATE, false),
                rawFixture(SECRET, FIXED_FIELD, 0L, sha256(SECRET), 3, 0, RAW, KindLayout.CONFLICTING, false),
                rawFixture(SECRET, FIXED_FIELD, 0L, sha256(SECRET), 3, 0, RAW, KindLayout.NORMAL, true),
                rawFixture(SECRET, FIXED_FIELD, 0L, sha256(SECRET), 3, 0, RAW, KindLayout.MISPLACED, false));
    }

    private Fixture unknownRecordTypeFixture() {
        return rawFixture(SECRET, FIXED_FIELD, 0L, sha256(SECRET), 3, 7, RAW, KindLayout.NORMAL, false);
    }

    private Fixture asymmetricAesMismatchFixture() {
        try {
            KeyPair pair = ecKeyPair();
            byte[] object = pair.getPrivate().getEncoded();
            FrameValues values = new FrameValues(
                    3, 0, ASYMMETRIC, aesMetadata(), pair.getPublic().getEncoded(), sha256(object),
                    new byte[0], 0L, KindLayout.NORMAL, false);
            return new Fixture(schemaThreeFrame(values), ".pk8", object);
        } catch (Exception error) {
            throw new AssertionError(error);
        }
    }

    private Fixture missingSpkiFixture() {
        try {
            KeyPair pair = ecKeyPair();
            byte[] object = pair.getPrivate().getEncoded();
            FrameValues values = new FrameValues(
                    3, 0, ASYMMETRIC, ecMetadata(), new byte[0], sha256(object),
                    new byte[0], 0L, KindLayout.NORMAL, false);
            return new Fixture(schemaThreeFrame(values), ".pk8", object);
        } catch (Exception error) {
            throw new AssertionError(error);
        }
    }

    private Fixture rawFixture(byte[] object, byte[] fixed, long counter, byte[] digest) {
        return rawFixture(object, fixed, counter, digest, 3, 0, RAW, KindLayout.NORMAL, false);
    }

    private Fixture rawFixture(
            byte[] object,
            byte[] fixed,
            long counter,
            byte[] digest,
            int schema,
            int recordType,
            String token,
            KindLayout layout,
            boolean trailing) {
        FrameValues values = new FrameValues(
                schema, recordType, token, aesMetadata(), new byte[0], digest,
                fixed, counter, layout, trailing);
        return new Fixture(schemaThreeFrame(values), ".aes256", object);
    }

    private byte[] schemaThreeFrame(FrameValues values) {
        return schemaThreeFrameStatic(values);
    }

    private static byte[] schemaThreeFrameStatic(FrameValues values) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (DataOutputStream body = new DataOutputStream(bytes)) {
                body.writeInt(MAGIC);
                body.writeShort(values.schema());
                body.writeLong(1L);
                body.writeByte(values.recordType());
                writeMaterialKind(body, values.materialKind(), values.kindLayout());
                writeCommonLiveBody(body, values.metadata(), values.subjectPublicKeyInfo(), values.digest());
                body.writeInt(values.fixedField().length);
                body.write(values.fixedField());
                body.writeLong(values.counter());
                if (values.trailing()) {
                    body.writeByte(0x5a);
                }
            }
            return frame(bytes.toByteArray());
        } catch (IOException error) {
            throw new AssertionError(error);
        }
    }

    private static byte[] schemaThreeTombstoneFrame(
            String materialKind,
            KeyMetadata metadata,
            byte[] spki,
            String digestTag,
            byte[] digest,
            byte[] fixedField,
            long counter) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (DataOutputStream body = new DataOutputStream(bytes)) {
                body.writeInt(MAGIC);
                body.writeShort(3);
                body.writeLong(1L);
                body.writeByte(2);
                writeAscii(body, materialKind);
                writeCommonLiveBody(body, metadata, spki, digestTag, digest);
                body.writeInt(fixedField.length);
                body.write(fixedField);
                body.writeLong(counter);
            }
            return frame(bytes.toByteArray());
        } catch (IOException error) {
            throw new AssertionError(error);
        }
    }

    private static byte[] schemaOneFrame(KeyPair pair, byte[] digest) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bytes)) {
            body.writeInt(MAGIC);
            body.writeShort(1);
            body.writeLong(1L);
            writeCommonLiveBody(body, ecMetadata(), pair.getPublic().getEncoded(), digest);
        }
        return frame(bytes.toByteArray());
    }

    private static byte[] schemaTwoDestroyingFrame(KeyPair pair, byte[] digest) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bytes)) {
            body.writeInt(MAGIC);
            body.writeShort(2);
            body.writeLong(1L);
            body.writeByte(1);
            writeCommonLiveBody(
                    body,
                    metadata(KmsKeyAlgorithm.EC_P256, KeyLifecycleState.DESTROYING),
                    pair.getPublic().getEncoded(),
                    digest);
            writeString(body, "legacy-destroy-01");
            writeString(body, "legacy-operator");
            writeInstant(body, CREATED_AT.plusSeconds(1));
            writeString(body, KeyLifecycleState.ENABLED.wireToken());
        }
        return frame(bytes.toByteArray());
    }

    private static void writeCommonLiveBody(
            DataOutputStream body,
            KeyMetadata metadata,
            byte[] spki,
            byte[] digest) throws IOException {
        writeCommonLiveBody(body, metadata, spki, "SHA-256", digest);
    }

    private static void writeCommonLiveBody(
            DataOutputStream body,
            KeyMetadata metadata,
            byte[] spki,
            String digestTag,
            byte[] digest) throws IOException {
        writeString(body, HANDLE);
        writeString(body, metadata.algorithm().wireToken());
        List<KmsKeyUsage> usages = metadata.usages().stream()
                .sorted(Comparator.comparing(KmsKeyUsage::wireToken))
                .toList();
        body.writeInt(usages.size());
        for (KmsKeyUsage usage : usages) {
            writeString(body, usage.wireToken());
        }
        writeString(body, metadata.label());
        writeString(body, metadata.state().wireToken());
        writeString(body, metadata.origin().wireToken());
        writeInstant(body, metadata.createdAt());
        writeBytes(body, spki);
        writeString(body, digestTag);
        writeBytes(body, digest);
    }

    private static void writeMaterialKind(
            DataOutputStream body, String materialKind, KindLayout layout) throws IOException {
        switch (layout) {
            case NORMAL -> writeAscii(body, materialKind);
            case MISSING -> { }
            case DUPLICATE -> {
                writeAscii(body, materialKind);
                writeAscii(body, materialKind);
            }
            case CONFLICTING -> {
                writeAscii(body, materialKind);
                writeAscii(body, ASYMMETRIC);
            }
            case MISPLACED -> {
                writeString(body, HANDLE);
                writeAscii(body, materialKind);
            }
        }
    }

    private static byte[] frame(byte[] body) throws IOException {
        int frameLength = body.length + CHECKSUM_BYTES;
        ByteArrayOutputStream framed = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(framed)) {
            output.writeInt(frameLength);
            output.write(body);
            output.write(sha256(framed.toByteArray()));
        }
        return framed.toByteArray();
    }

    private static List<ParsedFrame> parseSchemaThreeFrames(byte[] journal) throws IOException {
        List<ParsedFrame> frames = new ArrayList<>();
        ByteBuffer cursor = ByteBuffer.wrap(journal);
        while (cursor.hasRemaining()) {
            int length = cursor.getInt();
            byte[] frame = new byte[Integer.BYTES + length];
            ByteBuffer.wrap(frame).putInt(length);
            cursor.get(frame, Integer.BYTES, length);
            if (Short.toUnsignedInt(ByteBuffer.wrap(frame).getShort(8)) == 3) {
                frames.add(parseFrame(frame));
            }
        }
        return List.copyOf(frames);
    }

    private static ParsedFrame parseFrame(byte[] frame) throws IOException {
        int checksumOffset = frame.length - CHECKSUM_BYTES;
        byte[] expectedChecksum = sha256(Arrays.copyOf(frame, checksumOffset));
        byte[] actualChecksum = Arrays.copyOfRange(frame, checksumOffset, frame.length);
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(
                frame, Integer.BYTES, checksumOffset - Integer.BYTES))) {
            if (input.readInt() != MAGIC) {
                throw new IOException("Unexpected protocol evidence magic");
            }
            int schema = input.readUnsignedShort();
            long sequence = input.readLong();
            int recordType = input.readUnsignedByte();
            int materialKindOffset = checksumOffset - input.available();
            byte[] materialKindBytes = readBytes(input);
            String materialKind = new String(materialKindBytes, java.nio.charset.StandardCharsets.US_ASCII);
            String handle = readString(input);
            String algorithm = readString(input);
            int usages = input.readInt();
            for (int index = 0; index < usages; index++) {
                readString(input);
            }
            readString(input);
            readString(input);
            readString(input);
            input.readLong();
            input.readInt();
            byte[] spki = readBytes(input);
            String digestTag = readString(input);
            byte[] digest = readBytes(input);
            int nonceOffset = checksumOffset - input.available();
            int nonceLength = input.readInt();
            byte[] nonce = input.readNBytes(nonceLength);
            long counter = input.readLong();
            int nonceEnd = checksumOffset - input.available();
            return new ParsedFrame(
                    frame,
                    schema,
                    sequence,
                    recordType,
                    materialKindOffset,
                    materialKindBytes,
                    handle,
                    algorithm,
                    spki,
                    digestTag,
                    digest,
                    nonceOffset,
                    nonce,
                    counter,
                    nonceEnd,
                    MessageDigest.isEqual(expectedChecksum, actualChecksum));
        }
    }

    private void selectEvidence(Path directory, KeyHandle handle, String suffix) {
        try {
            evidenceDirectory = directory;
            evidenceHandle = handle;
            evidenceObjectPath = directory.resolve(handle.token() + suffix);
            evidenceMaterial = Files.readAllBytes(evidenceObjectPath);
        } catch (IOException error) {
            throw new AssertionError("Cannot retain selected custody operation evidence", error);
        }
    }

    private TerminalBoundaryEvidence invokeTerminalRefusalAvailabilityBoundaries(Path directory) {
        PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selected(
                configuration(directory, privateAndSecretAcknowledged));
        KeyClientAccessUseCase access = new KeyClientAccessUseCase(adapter);
        List<KeyListEntry> listedKeys = access.listKeys();
        RecoveredCustodiedKey terminalRecovery = adapter.recoverCommitted(evidenceHandle);
        RuntimeException readFailure = capture(() -> access.readMetadata(evidenceHandle));
        RuntimeException cryptographicAdmissionFailure =
                capture(() -> access.authorizeCryptographicUse(evidenceHandle));
        RuntimeException materialAdmissionFailure = capture(() -> new SignContentUseCase(
                        adapter, new JcaContentSigningAdapter(adapter))
                .signContent(
                        evidenceHandle,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        "terminal-refusal-material-admission".getBytes(
                                java.nio.charset.StandardCharsets.US_ASCII)));
        return new TerminalBoundaryEvidence(
                listedKeys,
                terminalRecovery,
                readFailure,
                cryptographicAdmissionFailure,
                materialAdmissionFailure);
    }

    private BoundaryEvidence invokeRejectedAvailabilityBoundaries(RejectedBoundaryTarget target) {
        List<KeyListEntry> listedKeys = List.of();
        RuntimeException listFailure = null;
        try {
            listedKeys = new KeyClientAccessUseCase(PlainFileKeyStoreAdapter.selected(
                    configuration(target.directory(), target.secretAcknowledged()))).listKeys();
        } catch (RuntimeException refused) {
            listFailure = refused;
        }
        RuntimeException readFailure = capture(() -> new KeyClientAccessUseCase(
                        PlainFileKeyStoreAdapter.selected(configuration(
                                target.directory(), target.secretAcknowledged())))
                .readMetadata(new KeyHandle(HANDLE)));
        RuntimeException recoveryFailure = capture(() -> PlainFileKeyStoreAdapter.selected(
                        configuration(target.directory(), target.secretAcknowledged()))
                .recoverCommitted(new KeyHandle(HANDLE)));
        RuntimeException cryptographicAdmissionFailure = capture(() -> new KeyClientAccessUseCase(
                        PlainFileKeyStoreAdapter.selected(configuration(
                                target.directory(), target.secretAcknowledged())))
                .authorizeCryptographicUse(new KeyHandle(HANDLE)));
        RuntimeException materialAdmissionFailure = capture(() -> new JcaContentSigningAdapter(
                        PlainFileKeyStoreAdapter.selected(configuration(
                                target.directory(), target.secretAcknowledged())))
                .signContent(
                        new KeyHandle(HANDLE),
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        "rejected-custody-material-admission".getBytes(
                                java.nio.charset.StandardCharsets.US_ASCII)));
        return new BoundaryEvidence(
                listedKeys,
                listFailure,
                readFailure,
                recoveryFailure,
                cryptographicAdmissionFailure,
                materialAdmissionFailure);
    }

    private PlainFileKeyStoreAdapter adapter(Path directory, boolean secretAck, String handle) {
        return PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration(directory, secretAck), () -> handle);
    }

    private static PlainFileKeyStoreConfiguration configuration(Path directory, boolean secretAck) {
        return new PlainFileKeyStoreConfiguration(
                directory,
                true,
                secretAck,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
    }

    private static KeyMetadata aesMetadata() {
        return metadata(KmsKeyAlgorithm.AES_256, KeyLifecycleState.ENABLED);
    }

    private static KeyMetadata ecMetadata() {
        return metadata(KmsKeyAlgorithm.EC_P256, KeyLifecycleState.ENABLED);
    }

    private static KeyMetadata metadata(KmsKeyAlgorithm algorithm, KeyLifecycleState state) {
        Set<KmsKeyUsage> usages = algorithm == KmsKeyAlgorithm.AES_256
                ? Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT)
                : Set.of(KmsKeyUsage.SIGN);
        return new KeyMetadata(
                algorithm, usages, "typed-custody", state, KeyOrigin.GENERATED, CREATED_AT);
    }

    private static KeyPair ecKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static void install(Path directory, byte[] frame, String suffix, byte[] object)
            throws IOException {
        installJournal(directory, frame);
        Path objectPath = directory.resolve(HANDLE + suffix);
        Files.write(objectPath, object);
        Files.setPosixFilePermissions(objectPath, PosixFilePermissions.fromString("rw-------"));
    }

    private static void installJournal(Path directory, byte[] frame) throws IOException {
        Files.createDirectories(directory);
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"));
        Path journal = directory.resolve(JOURNAL);
        Files.write(journal, frame);
        Files.setPosixFilePermissions(journal, PosixFilePermissions.fromString("rw-------"));
    }

    private static String refusalMessage(Outcome refusal) {
        return switch (refusal) {
            case UNSUPPORTED_VERSION_REFUSED -> "Unsupported custody recovery schema version";
            case UNKNOWN_MATERIAL_KIND_REFUSED -> "Unknown schema-3 custody material kind";
            case UNKNOWN_RECORD_TYPE_REFUSED -> "Unknown schema-3 custody record type";
            case KIND_ALGORITHM_MISMATCH_REFUSED,
                    ASYMMETRIC_AES_MISMATCH_REFUSED,
                    FIXED_FIELD_LENGTH_REFUSED,
                    INITIAL_COUNTER_REFUSED,
                    MISSING_SPKI_REFUSED -> "typed custody shape is invalid";
            case SHORT_SECRET_REFUSED -> "RAW_AES_256 material must be exactly 32 bytes";
            case LONG_SECRET_REFUSED -> "Committed custody material file exceeds its bounded size";
            case DIGEST_MISMATCH_REFUSED -> "tagged digest mismatch";
            default -> throw new AssertionError("No refusal message for " + refusal);
        };
    }

    private static void requireFailureMessage(RuntimeException failure, String expectedFragment) {
        Throwable current = failure;
        while (current != null) {
            if (current.getMessage() != null && current.getMessage().contains(expectedFragment)) {
                return;
            }
            current = current.getCause();
        }
        throw new AssertionError(
                "Restricted custody failed for an unexpected reason; required fragment: "
                        + expectedFragment,
                failure);
    }

    private static RuntimeException capture(Runnable operation) {
        try {
            operation.run();
            throw new AssertionError("Expected restricted custody operation to fail closed");
        } catch (AssertionError missingFailure) {
            throw missingFailure;
        } catch (RuntimeException rejected) {
            return rejected;
        }
    }

    private static void assertNoFinalMaterial(Path directory) {
        try (var paths = Files.exists(directory) ? Files.list(directory) : null) {
            if (paths != null && paths.anyMatch(path -> {
                String name = path.getFileName().toString();
                return name.endsWith(".aes256") || name.endsWith(".pk8");
            })) {
                throw new AssertionError("Rejected publication exposed a final custody object");
            }
        } catch (IOException error) {
            throw new AssertionError(error);
        }
    }

    private static void writeString(DataOutputStream output, String value) throws IOException {
        writeBytes(output, value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static void writeAscii(DataOutputStream output, String value) throws IOException {
        writeBytes(output, value.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    }

    private static void writeBytes(DataOutputStream output, byte[] value) throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }

    private static void writeInstant(DataOutputStream output, Instant instant) throws IOException {
        output.writeLong(instant.getEpochSecond());
        output.writeInt(instant.getNano());
    }

    private static String readString(DataInputStream input) throws IOException {
        return new String(readBytes(input), java.nio.charset.StandardCharsets.UTF_8);
    }

    private static byte[] readBytes(DataInputStream input) throws IOException {
        int length = input.readInt();
        if (length < 0 || length > 64 * 1024) {
            throw new IOException("Invalid evidence field length");
        }
        byte[] value = input.readNBytes(length);
        if (value.length != length) {
            throw new EOFException("Truncated evidence field");
        }
        return value;
    }

    private static byte[] sha256(byte[] value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (Exception impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static byte[] bytes(int length, int first) {
        byte[] value = new byte[length];
        for (int index = 0; index < length; index++) {
            value[index] = (byte) (first + index);
        }
        return value;
    }

    private static boolean containsAscii(byte[] value, String token) {
        byte[] candidate = token.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        outer:
        for (int offset = 0; offset <= value.length - candidate.length; offset++) {
            for (int index = 0; index < candidate.length; index++) {
                if (value[offset + index] != candidate[index]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static void deleteRecursively(Path directory) throws IOException {
        if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try (var paths = Files.walk(directory)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    record BoundaryEvidence(
            List<KeyListEntry> listedKeys,
            RuntimeException listFailure,
            RuntimeException directReadFailure,
            RuntimeException recoveryFailure,
            RuntimeException cryptographicAdmissionFailure,
            RuntimeException materialAdmissionFailure) {
        BoundaryEvidence {
            listedKeys = List.copyOf(listedKeys);
        }
    }

    record DestroyingEvidence(
            ParsedFrame liveFrame,
            ParsedFrame destroyingFrame,
            RecoveredCustodiedKey presentRestart,
            RecoveredCustodiedKey absentRestart,
            KeyDestructionRecoveryState recoveryState,
            DestructionOperationId operationId,
            Instant requestedAt,
            Path objectPath,
            byte[] presentObject,
            Map<String, RuntimeException> tombstoneRefusals,
            TerminalBoundaryEvidence terminalBoundaryEvidence,
            RuntimeException tamperRefusal) {
        DestroyingEvidence {
            presentObject = presentObject.clone();
            tombstoneRefusals = Map.copyOf(tombstoneRefusals);
        }

        @Override
        public byte[] presentObject() {
            return presentObject.clone();
        }
    }

    record TerminalBoundaryEvidence(
            List<KeyListEntry> listedKeys,
            RecoveredCustodiedKey terminalRecovery,
            RuntimeException directReadFailure,
            RuntimeException cryptographicAdmissionFailure,
            RuntimeException materialAdmissionFailure) {
        TerminalBoundaryEvidence {
            listedKeys = List.copyOf(listedKeys);
        }
    }

    record IndependentRejectionEvidence(
            String label,
            RuntimeException refusal,
            BoundaryEvidence boundaryEvidence) {
    }

    record TombstoneEvidence(
            ParsedFrame tombstoneFrame,
            RecoveredCustodiedKey restarted,
            Path objectPath,
            RuntimeException tamperRefusal) {
    }

    record ParsedFrame(
            byte[] bytes,
            int schemaVersion,
            long sequence,
            int recordType,
            int materialKindOffset,
            byte[] materialKindBytes,
            String handle,
            String algorithm,
            byte[] subjectPublicKeyInfo,
            String digestTag,
            byte[] materialDigest,
            int nonceFieldsOffset,
            byte[] nonceFixedField,
            long initialNextCounter,
            int nonceFieldsEnd,
            boolean checksumValid) {
        ParsedFrame {
            bytes = bytes.clone();
            materialKindBytes = materialKindBytes.clone();
            subjectPublicKeyInfo = subjectPublicKeyInfo.clone();
            materialDigest = materialDigest.clone();
            nonceFixedField = nonceFixedField.clone();
        }

        String materialKind() {
            return new String(materialKindBytes, java.nio.charset.StandardCharsets.US_ASCII);
        }

        boolean schemaBytesAreNetworkOrderThree() {
            return bytes[8] == 0 && bytes[9] == 3;
        }

        boolean recordTypeAndMaterialKindFollowSequence() {
            return materialKindOffset == 19;
        }

        boolean nonceLengthAndCounterAreNetworkOrder() {
            ByteBuffer raw = ByteBuffer.wrap(bytes);
            return raw.getInt(nonceFieldsOffset) == nonceFixedField.length
                    && raw.getLong(nonceFieldsOffset + Integer.BYTES + nonceFixedField.length)
                            == initialNextCounter;
        }
    }

    private enum KindLayout {
        NORMAL,
        MISSING,
        DUPLICATE,
        CONFLICTING,
        MISPLACED
    }

    private record FrameValues(
            int schema,
            int recordType,
            String materialKind,
            KeyMetadata metadata,
            byte[] subjectPublicKeyInfo,
            byte[] digest,
            byte[] fixedField,
            long counter,
            KindLayout kindLayout,
            boolean trailing) {
    }

    private record Fixture(byte[] frame, String suffix, byte[] object) {
    }

    private record FixtureCase(String label, Fixture fixture, String refusalMessage) {
    }

    private record RejectedBoundaryTarget(Path directory, boolean secretAcknowledged) {
    }
}
