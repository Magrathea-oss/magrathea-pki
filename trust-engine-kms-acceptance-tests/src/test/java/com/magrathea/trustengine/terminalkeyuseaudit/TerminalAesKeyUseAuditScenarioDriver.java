package com.magrathea.trustengine.terminalkeyuseaudit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.encryption.ActivePolicySnapshotPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmDecryptionPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmEncryptionPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmEncryptionResult;
import com.magrathea.trustengine.application.kms.encryption.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.encryption.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.encryption.DecryptContentUseCase;
import com.magrathea.trustengine.application.kms.encryption.DecryptionAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.encryption.EncryptContentUseCase;
import com.magrathea.trustengine.application.kms.encryption.EncryptionAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionAuditOutcome;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicyDeniedException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
import com.magrathea.trustengine.application.kms.encryption.LifecycleAdmittedAesProviderEntry;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.encryption.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.encryption.profile.AesContentReceipt;
import com.magrathea.trustengine.application.kms.encryption.profile.AesProfileException;
import com.magrathea.trustengine.application.kms.encryption.profile.ProfiledAesContentUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.DeploymentScope;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.OperatingSystemIdentity;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.KmsOsAccountIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.LinuxRenameat2NonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceStorageQualification;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.encryption.AuditEnvelopeCodecAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmDecryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmEncryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.nonce.RestrictedLocalNonceAuthorityAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalPolicyDenialAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlAesContentProfiles;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditOutcome;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort.AuditEnvelope;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRule;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.policy.PolicyVersion;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.reflect.RecordComponent;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/** Real restricted-local application and infrastructure validation for REQ-KMS-ENCRYPTION-007. */
final class TerminalAesKeyUseAuditScenarioDriver implements AutoCloseable {
    private static final int CHECKSUM_BYTES = 32;
    private static final AuditEnvelopeCodecAdapter ENVELOPE_CODEC =
            new AuditEnvelopeCodecAdapter();
    private static final String CALLER = "data-service";
    private static final KeyHandle HANDLE = new KeyHandle("cmVxMDA3LWFlcy1rZXktaGFuZGxl");
    private static final byte[] SECRET = sequence(32, 0x21);
    private static final byte[] FIXED_FIELD = sequence(8, 0x51);
    private static final byte[] PLAINTEXT =
            "REQ007-PRIVATE-PLAINTEXT".getBytes(StandardCharsets.US_ASCII);
    private static final Instant CREATED_AT = Instant.parse("2026-07-19T12:00:00Z");
    private static final Instant AUDITED_AT = Instant.parse("2026-07-19T12:01:00.123456789Z");
    private static final PolicySnapshot ALLOW_BOTH = new PolicySnapshot(
            new PolicyId("cG9saWN5LTAwMDAwMDAwMQ"),
            new PolicyVersion(1),
            List.of(
                    new PolicyRule(
                            new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwMg"),
                            PolicyEffect.ALLOW,
                            PolicyOperation.ENCRYPT),
                    new PolicyRule(
                            new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwMw"),
                            PolicyEffect.ALLOW,
                            PolicyOperation.DECRYPT)));

    private final List<String> order = new ArrayList<>();
    private final List<PolicyEvaluationId> evaluationIds = new ArrayList<>();
    private final List<byte[]> forbiddenCryptographicValues = new ArrayList<>();
    private CaseKind selectedCase;
    private PolicySnapshot activePolicy = ALLOW_BOTH;
    private KeyPolicyDeniedException profilePolicyDenial;
    private Path root;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalNonceAuthorityAdapter nonceAuthority;
    private RecoveredSecretCustodyContext custodyContext;
    private RestrictedLocalKeyAuditOutboxAdapter audit;
    private RestrictedLocalPolicyDenialAuditOutboxAdapter policyDenials;
    private ControlledAuditDurability auditDurability;
    private EncryptContentUseCase encrypt;
    private DecryptContentUseCase decrypt;
    private byte[] validEnvelope;
    private byte[] firstOutput;
    private byte[] secondOutput;
    private byte[] providerOwnedPlaintext;
    private Throwable initialFailure;
    private byte[] legacyPrefix;
    private String nonceAuthorityNameBefore;
    private List<FileSnapshot> nonAuditStateBefore;
    private int authorizationCalls;
    private int custodyReads;
    private int policyReads;
    private int admissions;
    private int admissionReleases;
    private int reservations;
    private int encryptionProviderCalls;
    private int decryptionProviderCalls;
    private int durableAuditAcknowledgements;
    private int releaseCalls;
    private int releasesAfterInitialFailure;

    void initializeManagedProfileFixture() throws Exception {
        initializeComposition();
    }

    void requestUnprofiledOperations() {
        var managed = managedAes(null);
        var encryptRefusal = assertThrows(AesProfileException.class,
                () -> managed.encrypt(CALLER, nextEvaluationId(), HANDLE, null, PLAINTEXT));
        var decryptRefusal = assertThrows(AesProfileException.class,
                () -> managed.decrypt(CALLER, nextEvaluationId(), HANDLE, null, validEnvelope));
        assertEquals(AesProfileException.Reason.PROFILE_UNAVAILABLE, encryptRefusal.reason());
        assertEquals(AesProfileException.Reason.PROFILE_UNAVAILABLE, decryptRefusal.reason());
    }

    AesContentReceipt encryptWithProfile(byte[] document, String expectedRevision) {
        return managedAes(document).encrypt(CALLER, nextEvaluationId(), HANDLE, expectedRevision, PLAINTEXT);
    }

    AesContentReceipt decryptWithProfile(byte[] document, String expectedRevision, byte[] envelope) {
        return managedAes(document).decrypt(CALLER, nextEvaluationId(), HANDLE, expectedRevision, envelope);
    }

    private ProfiledAesContentUseCase managedAes(byte[] document) {
        var profiles = new SnakeYamlAesContentProfiles(document == null ? Map.of() : Map.of(HANDLE, document));
        return new ProfiledAesContentUseCase(profiles, encrypt, decrypt);
    }

    void assertProfileReceipt(byte[] document, AesContentReceipt sealed, AesContentReceipt opened) throws Exception {
        String revision = "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(document));
        assertEquals(revision, sealed.profileRevision());
        assertEquals(revision, opened.profileRevision());
        assertEquals(HANDLE, ENVELOPE_CODEC.parse(sealed.content()).keyHandle());
        assertArrayEquals(PLAINTEXT, opened.content());
    }

    void assertProfiledAuditAndNonce() {
        assertEquals(2, authorizationCalls);
        assertEquals(2, policyReads);
        assertEquals(1, reservations);
        assertEquals(1, currentNonceCounter());
        assertEquals(1, encryptionProviderCalls);
        assertEquals(1, decryptionProviderCalls);
        assertEquals(2, durableAuditAcknowledgements);
        assertEquals(2, releaseCalls);
        assertEquals(List.of(AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT, AesKeyUseAuditEventType.KEY_USED_FOR_DECRYPT),
                audit.readCommittedKeyUses().stream().map(AesKeyUseAuditEvent::type).toList());
        assertEachReleaseFollowsDurableAudit();
        assertFrameCompatibility();
    }

    void denyProfileEncryption(byte[] document) {
        activePolicy = new PolicySnapshot(ALLOW_BOTH.policyId(), new PolicyVersion(2), List.of(
                new PolicyRule(new PolicyRuleId("cnVsZS1kZW55LTAwMDAwMQ"), PolicyEffect.DENY, PolicyOperation.ENCRYPT)));
        profilePolicyDenial = assertThrows(KeyPolicyDeniedException.class, () -> encryptWithProfile(document, null));
    }

    void assertProfilePolicyDenial() {
        assertEquals(1, authorizationCalls);
        assertEquals(1, policyReads);
        assertEquals(profilePolicyDenial.denialEvent(), policyDenials.findCommitted(evaluationIds.getLast()).orElseThrow());
    }

    void assertNoProfileEffects() {
        assertEquals(0, reservations, "An AES operation without an admitted profile reserved a nonce");
        assertEquals(0, encryptionProviderCalls);
        assertEquals(0, decryptionProviderCalls);
        assertEquals(0, releaseCalls);
        assertEquals(nonceAuthorityNameBefore, currentNonceAuthorityName());
        assertTrue(audit.readCommittedKeyUses().isEmpty());
    }

    void prepare(String matrixCase) {
        selectedCase = CaseKind.from(matrixCase);
    }

    void applyTerminalBoundary() {
        assertNotNull(selectedCase);
        try {
            initializeComposition();
            switch (selectedCase) {
                case SUCCESSFUL_ENCRYPT -> firstOutput = encryptOnce();
                case SUCCESSFUL_DECRYPT -> firstOutput = decryptOnce();
                case ENCRYPT_AUDIT_FAILURE -> executeEncryptionAuditFailure();
                case DECRYPT_AUDIT_FAILURE -> executeDecryptionAuditFailureThenFreshRetry();
                case ENCRYPT_RESPONSE_LOSS -> executeFreshEncryptionRetry();
                case DECRYPT_RETRY, DECRYPT_RESUBMISSION -> executeFreshDecryptionRetry();
            }
        } catch (Exception failure) {
            throw new AssertionError("Cannot execute restricted-local REQ-KMS-ENCRYPTION-007 fixture", failure);
        }
    }

    void assertCallerOutcome(String expected) {
        assertNotNull(expected);
        switch (selectedCase) {
            case SUCCESSFUL_ENCRYPT -> {
                assertNotNull(firstOutput);
                AuditEnvelope parsed = ENVELOPE_CODEC.parse(firstOutput);
                assertEquals(HANDLE, parsed.keyHandle());
                assertEquals(1, releaseCalls);
            }
            case SUCCESSFUL_DECRYPT -> {
                assertArrayEquals(PLAINTEXT, firstOutput);
                assertEquals(1, releaseCalls);
            }
            case ENCRYPT_AUDIT_FAILURE -> {
                EncryptionAuditCommitFailureException failure = assertInstanceOf(
                        EncryptionAuditCommitFailureException.class, initialFailure);
                assertEquals("ENCRYPTION_AUDIT_COMMIT_FAILURE", failure.code());
                assertNull(firstOutput);
                assertEquals(0, releasesAfterInitialFailure);
            }
            case DECRYPT_AUDIT_FAILURE -> {
                DecryptionAuditCommitFailureException failure = assertInstanceOf(
                        DecryptionAuditCommitFailureException.class, initialFailure);
                assertEquals("DECRYPTION_AUDIT_COMMIT_FAILURE", failure.code());
                assertNull(firstOutput);
                assertEquals(0, releasesAfterInitialFailure);
                assertAllZero(providerOwnedPlaintext);
            }
            case ENCRYPT_RESPONSE_LOSS -> {
                assertNotNull(firstOutput);
                assertNotNull(secondOutput);
                assertFalse(Arrays.equals(firstOutput, secondOutput));
                assertNotEquals(
                        ENVELOPE_CODEC.parse(firstOutput).nonce()[11],
                        ENVELOPE_CODEC.parse(secondOutput).nonce()[11]);
            }
            case DECRYPT_RETRY, DECRYPT_RESUBMISSION -> {
                assertArrayEquals(PLAINTEXT, firstOutput);
                assertArrayEquals(PLAINTEXT, secondOutput);
            }
        }
    }

    void assertAuditOutcome(String expected) {
        assertNotNull(expected);
        List<DecodedKeyUseFrame> frames = decodedV4Frames();
        int expectedFrames = switch (selectedCase) {
            case SUCCESSFUL_ENCRYPT, SUCCESSFUL_DECRYPT, ENCRYPT_AUDIT_FAILURE -> 1;
            case DECRYPT_AUDIT_FAILURE, ENCRYPT_RESPONSE_LOSS, DECRYPT_RETRY,
                    DECRYPT_RESUBMISSION -> 2;
        };
        assertEquals(expectedFrames, frames.size());
        assertEquals(releaseCalls, durableAuditAcknowledgements);
        assertEachReleaseFollowsDurableAudit();
        if (selectedCase == CaseKind.ENCRYPT_AUDIT_FAILURE) {
            assertEquals(0, durableAuditAcknowledgements);
        }
        if (selectedCase == CaseKind.DECRYPT_AUDIT_FAILURE) {
            assertEquals(1, durableAuditAcknowledgements);
            assertEquals(0, releasesAfterInitialFailure);
        }
    }

    void assertRetryOutcome(String expected) {
        assertNotNull(expected);
        switch (selectedCase) {
            case SUCCESSFUL_ENCRYPT -> {
                assertEquals(1, reservations);
                assertEquals(1L, currentNonceCounter());
            }
            case SUCCESSFUL_DECRYPT -> {
                assertEquals(0, reservations);
                assertEquals(nonceAuthorityNameBefore, currentNonceAuthorityName());
                assertNonAuditStateUnchanged();
            }
            case ENCRYPT_AUDIT_FAILURE -> {
                assertEquals(1, reservations);
                assertEquals(1L, currentNonceCounter());
                assertEquals(0, releaseCalls);
            }
            case DECRYPT_AUDIT_FAILURE -> {
                assertFreshDecryptWork(2);
                assertArrayEquals(PLAINTEXT, secondOutput);
            }
            case ENCRYPT_RESPONSE_LOSS -> {
                assertEquals(2, authorizationCalls);
                assertEquals(2, custodyReads);
                assertEquals(2, policyReads);
                assertEquals(2, admissions);
                assertEquals(2, admissionReleases);
                assertEquals(2, reservations);
                assertEquals(2, encryptionProviderCalls);
                assertEquals(2, durableAuditAcknowledgements);
                assertEquals(2, releaseCalls);
                assertEquals(2L, currentNonceCounter());
            }
            case DECRYPT_RETRY, DECRYPT_RESUBMISSION -> assertFreshDecryptWork(2);
        }
    }

    void assertFrameCompatibility() {
        byte[] complete = readOutbox();
        assertTrue(complete.length > legacyPrefix.length);
        assertArrayEquals(legacyPrefix, Arrays.copyOf(complete, legacyPrefix.length));
        ByteBuffer header = ByteBuffer.wrap(complete, 0, 8);
        assertEquals(0x4d4b414f, header.getInt());
        assertEquals(1, Short.toUnsignedInt(header.getShort()));
        assertEquals(8, Short.toUnsignedInt(header.getShort()));
        assertEquals(List.of(1, 3, 2), frameVersions(legacyPrefix));
        for (DecodedKeyUseFrame frame : decodedV4Frames()) {
            assertEquals(4, frame.version());
        }
        RestrictedLocalKeyAuditOutboxAdapter reopened =
                new RestrictedLocalKeyAuditOutboxAdapter(audit.outboxPath().getParent());
        assertEquals(audit.readCommittedKeyUses(), reopened.readCommittedKeyUses());
    }

    void assertEventOperationPairing() {
        for (DecodedKeyUseFrame frame : decodedV4Frames()) {
            if (frame.eventType().equals("KEY_USED_FOR_ENCRYPT")) {
                assertEquals("ENCRYPT", frame.operation());
            } else {
                assertEquals("KEY_USED_FOR_DECRYPT", frame.eventType());
                assertEquals("DECRYPT", frame.operation());
            }
        }
        for (AesKeyUseAuditEvent event : audit.readCommittedKeyUses()) {
            assertTrue((event.type() == AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT
                            && event.policyOperation() == PolicyOperation.ENCRYPT)
                    || (event.type() == AesKeyUseAuditEventType.KEY_USED_FOR_DECRYPT
                            && event.policyOperation() == PolicyOperation.DECRYPT));
        }
    }

    void assertSeparateTypedEvent() {
        assertTrue(AesKeyUseAuditEvent.class.isRecord());
        assertEquals(
                List.of(
                        "keyHandle",
                        "callerIdentity",
                        "policyOperation",
                        "encryptionScheme",
                        "timestamp"),
                recordComponentNames(AesKeyUseAuditEvent.class));
        assertEquals(
                List.of(
                        "type",
                        "keyHandle",
                        "callerIdentity",
                        "occurredAt",
                        "destructionOperationId",
                        "assuranceScope",
                        "terminalOutcome"),
                recordComponentNames(KeyAuditEvent.class));
        assertFalse(KeyAuditEvent.class.isAssignableFrom(AesKeyUseAuditEvent.class));
    }

    void assertMinimalFields() {
        for (DecodedKeyUseFrame frame : decodedV4Frames()) {
            assertEquals(HANDLE.token(), frame.handle());
            assertEquals(CALLER, frame.caller());
            assertEquals("AES_256_GCM", frame.scheme());
            assertEquals("SUCCESS", frame.outcome());
            assertEquals(AUDITED_AT, frame.timestamp());
            assertEquals(6, frame.minimalFieldCount());
        }
        for (AesKeyUseAuditEvent event : audit.readCommittedKeyUses()) {
            assertEquals(HANDLE, event.keyHandle());
            assertEquals(CALLER, event.callerIdentity());
            assertEquals(KmsEncryptionScheme.AES_256_GCM, event.encryptionScheme());
            assertEquals(AesKeyUseAuditOutcome.SUCCESS, event.outcome());
            assertEquals(AUDITED_AT, event.timestamp());
        }
    }

    void assertForbiddenFieldsAbsent() {
        List<byte[]> forbidden = new ArrayList<>(forbiddenCryptographicValues);
        forbidden.add(SECRET);
        forbidden.add(PLAINTEXT);
        forbidden.add("PRIVATE_PROVIDER_DETAIL".getBytes(StandardCharsets.US_ASCII));
        forbidden.add("PRIVATE_EXCEPTION".getBytes(StandardCharsets.US_ASCII));
        forbidden.add("PRIVATE_CREDENTIAL".getBytes(StandardCharsets.US_ASCII));
        forbidden.add("PRIVATE_TRANSPORT_IDENTIFIER".getBytes(StandardCharsets.US_ASCII));
        forbidden.add("PRIVATE_AEAD_OPERATION_IDENTITY".getBytes(StandardCharsets.US_ASCII));
        forbidden.add("PRIVATE_REPLAY_IDENTITY".getBytes(StandardCharsets.US_ASCII));
        for (DecodedKeyUseFrame frame : decodedV4Frames()) {
            for (byte[] candidate : forbidden) {
                assertFalse(contains(frame.rawFrame(), candidate));
            }
        }
        Set<String> components = Set.copyOf(recordComponentNames(AesKeyUseAuditEvent.class));
        for (String forbiddenName : List.of(
                "plaintext", "ciphertext", "envelope", "nonce", "tag", "secretKey",
                "providerDetail", "exception", "credential", "transportIdentifier",
                "aeadOperationIdentity", "replayIdentity", "policyEvaluationId")) {
            assertFalse(components.contains(forbiddenName));
        }
    }

    void assertPolicyEvaluationIdentityBoundary() {
        assertFalse(evaluationIds.isEmpty());
        for (PolicyEvaluationId evaluationId : evaluationIds) {
            assertTrue(policyDenials.findCommitted(evaluationId).isEmpty());
            byte[] identity = evaluationId.token().getBytes(StandardCharsets.US_ASCII);
            for (DecodedKeyUseFrame frame : decodedV4Frames()) {
                assertFalse(contains(frame.rawFrame(), identity));
            }
        }
        assertFalse(recordComponentNames(AesKeyUseAuditEvent.class).contains("policyEvaluationId"));
    }

    private void initializeComposition() throws Exception {
        root = Files.createTempDirectory("magrathea-terminal-aes-audit-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"));
        String owner = Files.getOwner(root, LinkOption.NOFOLLOW_LINKS).getName();

        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        root.resolve("custody"),
                        true,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        owner),
                () -> HANDLE.token());
        KeyMetadata pending = new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                "REQ007 terminal AES audit key",
                KeyLifecycleState.PENDING_AUDIT,
                KeyOrigin.GENERATED,
                CREATED_AT);
        CustodiedKey stored = custody.storeRawSecretForAcceptance(
                pending, SECRET, FIXED_FIELD, 0L);
        assertEquals(HANDLE, stored.keyHandle());
        custody.commitMetadataTransition(HANDLE, pending.completeAuditBackedActivation());
        RecoveredCustodiedKey recovered = custody.recoverCommitted(HANDLE);
        custodyContext = recovered.secretCustodyContext().orElseThrow();

        Path nonceAuthorityRoot = Files.createDirectory(
                root.resolve("nonce-authority-v1"),
                PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwx------")));
        LinuxRenameat2NonceTransitionDurability rename =
                new LinuxRenameat2NonceTransitionDurability();
        NonceStorageQualification qualification =
                NonceStorageQualification.fromExternalGovernedAttestation(
                        nonceAuthorityAttestation(nonceAuthorityRoot, rename), rename);
        nonceAuthority = new RestrictedLocalNonceAuthorityAdapter(
                nonceAuthorityRoot,
                new KmsOsAccountIdentity(owner),
                rename,
                qualification,
                UUID::randomUUID,
                16);
        nonceAuthority.initialize(HANDLE, custodyContext);
        nonceAuthorityNameBefore = currentNonceAuthorityName();

        initializeVersionedAuditOutbox();
        policyDenials = new RestrictedLocalPolicyDenialAuditOutboxAdapter(
                root.resolve("policy-denials"));
        composeUseCases();
        validEnvelope = createValidEnvelope();
        forbiddenCryptographicValues.add(validEnvelope.clone());
        addEnvelopeParts(validEnvelope);
        order.clear();
        nonAuditStateBefore = snapshotNonAuditState();
        auditDurability.observeOperations = true;
    }

    private void initializeVersionedAuditOutbox() throws Exception {
        Path directory = root.resolve("terminal-audit");
        RestrictedLocalKeyAuditOutboxAdapter bootstrap =
                new RestrictedLocalKeyAuditOutboxAdapter(directory);
        bootstrap.record(new KeyAuditEvent(
                KeyAuditEventType.KEY_CREATED,
                HANDLE,
                "legacy-v1-auditor",
                AUDITED_AT.minusSeconds(30)));
        bootstrap.recordDestructionOnce(new KeyAuditEvent(
                KeyAuditEventType.KEY_DESTROYED,
                HANDLE,
                "legacy-v3-auditor",
                AUDITED_AT.minusSeconds(20),
                new DestructionOperationId("legacy-v3-operation"),
                "legacy-v3-assurance",
                KeyDestructionAuditOutcome.SUCCESS));
        appendLegacyV2Frame(bootstrap.outboxPath());
        legacyPrefix = Files.readAllBytes(bootstrap.outboxPath());
        assertEquals(List.of(1, 3, 2), frameVersions(legacyPrefix));

        auditDurability = new ControlledAuditDurability();
        audit = new RestrictedLocalKeyAuditOutboxAdapter(
                directory,
                Clock.fixed(AUDITED_AT, ZoneOffset.UTC),
                auditDurability);
    }

    private void composeUseCases() {
        InProcessKeyUseAdmissionCoordinator coordinator =
                new InProcessKeyUseAdmissionCoordinator();
        KeyUseAdmissionPort observedAdmission = new KeyUseAdmissionPort() {
            @Override
            public Admission admitCryptographicUse(KeyHandle keyHandle) {
                admissions++;
                order.add("admission");
                Admission admitted = coordinator.admitCryptographicUse(keyHandle);
                return () -> {
                    admitted.close();
                    admissionReleases++;
                    order.add("admission-release");
                };
            }

            @Override
            public void commitIntentCloseAndDrain(
                    KeyHandle keyHandle, Runnable durableIntentCommit) {
                coordinator.commitIntentCloseAndDrain(keyHandle, durableIntentCommit);
            }
        };
        RecoverableKeyCustodyPort observedCustody = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                custodyReads++;
                order.add("custody");
                return custody.recoverCommitted(keyHandle);
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return custody.recoverAllCommitted();
            }
        };
        AesOperationAuthorizationPort authorization = new AesOperationAuthorizationPort() {
            @Override
            public void authorizeEncrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme encryptionScheme) {
                observeAuthorization(callerIdentity, keyHandle, encryptionScheme);
            }

            @Override
            public void authorizeDecrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme encryptionScheme) {
                observeAuthorization(callerIdentity, keyHandle, encryptionScheme);
            }
        };
        ActivePolicySnapshotPort policy = () -> {
            policyReads++;
            order.add("policy");
            return activePolicy;
        };
        AesProviderEntryPort prohibitedLegacyEntry = new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(
                    KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Callback must own complete encryption");
            }

            @Override
            public void enterDecrypt(
                    KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Callback must own complete decryption");
            }
        };
        PolicyEnforcedAesOperationAdmissionUseCase admission =
                new PolicyEnforcedAesOperationAdmissionUseCase(
                        authorization,
                        observedCustody,
                        policy,
                        policyDenials,
                        new LifecycleAdmittedAesProviderEntry(
                                observedAdmission, prohibitedLegacyEntry),
                        Clock.fixed(AUDITED_AT, ZoneOffset.UTC));

        NonceAuthorityPort observedNonceAuthority = observingNonceAuthority();
        AesGcmEncryptionPort realEncryption =
                new RestrictedLocalJcaAesGcmEncryptionAdapter(custody);
        AesGcmEncryptionPort observedEncryption =
                (keyHandle, scheme, nonce, aad, plaintext) -> {
                    encryptionProviderCalls++;
                    order.add("encrypt-provider");
                    forbiddenCryptographicValues.add(nonce.clone());
                    AesGcmEncryptionResult result =
                            realEncryption.encrypt(keyHandle, scheme, nonce, aad, plaintext);
                    forbiddenCryptographicValues.add(result.ciphertext());
                    forbiddenCryptographicValues.add(result.tag());
                    return result;
                };
        AesGcmDecryptionPort realDecryption =
                new RestrictedLocalJcaAesGcmDecryptionAdapter(custody);
        AesGcmDecryptionPort observedDecryption =
                (keyHandle, scheme, nonce, aad, ciphertext, tag) -> {
                    decryptionProviderCalls++;
                    order.add("decrypt-provider");
                    providerOwnedPlaintext = realDecryption.decrypt(
                            keyHandle, scheme, nonce, aad, ciphertext, tag);
                    return providerOwnedPlaintext;
                };

        encrypt = new EncryptContentUseCase(
                admission,
                observedNonceAuthority,
                observedEncryption,
                audit,
                keyHandle -> {
                    releaseCalls++;
                    order.add("encrypt-release");
                }, ENVELOPE_CODEC);
        decrypt = new DecryptContentUseCase(
                admission,
                observedDecryption,
                audit,
                keyHandle -> {
                    releaseCalls++;
                    order.add("decrypt-release");
                }, ENVELOPE_CODEC);
    }

    private NonceAuthorityPort observingNonceAuthority() {
        return new NonceAuthorityPort() {
            @Override
            public void initialize(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext context) {
                nonceAuthority.initialize(keyHandle, context);
            }

            @Override
            public Reservation reserve(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext context) {
                Reservation reservation = nonceAuthority.reserve(keyHandle, context);
                reservations++;
                order.add("nonce-reservation-durable");
                return reservation;
            }

            @Override
            public AuthorityStatus recover(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext context) {
                return nonceAuthority.recover(keyHandle, context);
            }

            @Override
            public AuthorityStatus recoverLifecycleClosure(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext context) {
                return nonceAuthority.recoverLifecycleClosure(keyHandle, context);
            }

            @Override
            public void close(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext context) {
                nonceAuthority.close(keyHandle, context);
            }
        };
    }

    private byte[] createValidEnvelope() {
        byte[] nonce = sequence(12, 0x71);
        byte[] aad = ENVELOPE_CODEC.canonicalAad(HANDLE, PLAINTEXT.length);
        AesGcmEncryptionResult encrypted =
                new RestrictedLocalJcaAesGcmEncryptionAdapter(custody).encrypt(
                        HANDLE,
                        KmsEncryptionScheme.AES_256_GCM,
                        nonce,
                        aad,
                        PLAINTEXT);
        byte[] encoded = ENVELOPE_CODEC.encode(new AuditEnvelope(
                HANDLE, nonce, encrypted.ciphertext(), encrypted.tag()));
        Arrays.fill(nonce, (byte) 0);
        Arrays.fill(aad, (byte) 0);
        return encoded;
    }

    private byte[] encryptOnce() {
        PolicyEvaluationId evaluationId = nextEvaluationId();
        return encrypt.execute(new EncryptContentUseCase.Request(
                CALLER,
                evaluationId,
                HANDLE,
                KmsEncryptionScheme.AES_256_GCM,
                PLAINTEXT));
    }

    private byte[] decryptOnce() {
        PolicyEvaluationId evaluationId = nextEvaluationId();
        return decrypt.execute(new DecryptContentUseCase.Request(
                CALLER,
                evaluationId,
                HANDLE,
                KmsEncryptionScheme.AES_256_GCM,
                validEnvelope));
    }

    private void executeEncryptionAuditFailure() {
        auditDurability.failNextObservedForce = true;
        initialFailure = assertThrows(
                EncryptionAuditCommitFailureException.class, this::encryptOnce);
        releasesAfterInitialFailure = releaseCalls;
    }

    private void executeDecryptionAuditFailureThenFreshRetry() {
        auditDurability.failNextObservedForce = true;
        initialFailure = assertThrows(
                DecryptionAuditCommitFailureException.class, this::decryptOnce);
        releasesAfterInitialFailure = releaseCalls;
        secondOutput = decryptOnce();
    }

    private void executeFreshEncryptionRetry() {
        firstOutput = encryptOnce();
        secondOutput = encryptOnce();
    }

    private void executeFreshDecryptionRetry() {
        firstOutput = decryptOnce();
        secondOutput = decryptOnce();
    }

    private void observeAuthorization(
            String callerIdentity,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme) {
        assertEquals(CALLER, callerIdentity);
        assertEquals(HANDLE, keyHandle);
        assertEquals(KmsEncryptionScheme.AES_256_GCM, encryptionScheme);
        authorizationCalls++;
        order.add("authorization");
    }

    private void assertFreshDecryptWork(int expectedCalls) {
        assertEquals(expectedCalls, authorizationCalls);
        assertEquals(expectedCalls, custodyReads);
        assertEquals(expectedCalls, policyReads);
        assertEquals(expectedCalls, admissions);
        assertEquals(expectedCalls, admissionReleases);
        assertEquals(0, reservations);
        assertEquals(expectedCalls, decryptionProviderCalls);
        assertEquals(expectedCalls - (selectedCase == CaseKind.DECRYPT_AUDIT_FAILURE ? 1 : 0),
                durableAuditAcknowledgements);
        assertEquals(expectedCalls - (selectedCase == CaseKind.DECRYPT_AUDIT_FAILURE ? 1 : 0),
                releaseCalls);
        assertEquals(nonceAuthorityNameBefore, currentNonceAuthorityName());
    }

    private void assertEachReleaseFollowsDurableAudit() {
        int acknowledged = 0;
        int released = 0;
        for (String action : order) {
            if (action.equals("terminal-audit-durable")) {
                acknowledged++;
            }
            if (action.endsWith("-release") && !action.equals("admission-release")) {
                released++;
                assertTrue(acknowledged >= released, () -> "Release preceded audit: " + order);
            }
        }
        assertEquals(durableAuditAcknowledgements, acknowledged);
        assertEquals(releaseCalls, released);
    }

    private PolicyEvaluationId nextEvaluationId() {
        byte[] value = new byte[16];
        ByteBuffer.wrap(value).putLong(0x5245513030370000L).putLong(evaluationIds.size() + 1L);
        PolicyEvaluationId identity = new PolicyEvaluationId(
                Base64.getUrlEncoder().withoutPadding().encodeToString(value));
        evaluationIds.add(identity);
        return identity;
    }

    private long currentNonceCounter() {
        String name = currentNonceAuthorityName();
        return Long.parseLong(name.split("-")[4]);
    }

    private String currentNonceAuthorityName() {
        try (var paths = Files.list(nonceAuthority.authorityDirectory(HANDLE))) {
            List<Path> files = paths.filter(Files::isRegularFile).toList();
            assertEquals(1, files.size());
            return files.getFirst().getFileName().toString();
        } catch (IOException failure) {
            throw new AssertionError(
                    "Cannot inspect bounded Nonce Authority v1 state", failure);
        }
    }

    private void assertNonAuditStateUnchanged() {
        List<FileSnapshot> after = snapshotNonAuditState();
        assertEquals(nonAuditStateBefore.size(), after.size());
        for (int index = 0; index < nonAuditStateBefore.size(); index++) {
            FileSnapshot beforeFile = nonAuditStateBefore.get(index);
            FileSnapshot afterFile = after.get(index);
            assertEquals(beforeFile.relativePath(), afterFile.relativePath());
            assertArrayEquals(beforeFile.bytes(), afterFile.bytes());
            String name = afterFile.relativePath().toString().toLowerCase();
            assertFalse(name.contains("consumed") || name.contains("replay"));
        }
    }

    private List<FileSnapshot> snapshotNonAuditState() {
        try (var paths = Files.walk(root)) {
            List<FileSnapshot> snapshots = new ArrayList<>();
            for (Path path : paths.filter(Files::isRegularFile).sorted().toList()) {
                if (!path.equals(audit.outboxPath())) {
                    snapshots.add(new FileSnapshot(root.relativize(path), Files.readAllBytes(path)));
                }
            }
            return List.copyOf(snapshots);
        } catch (IOException failure) {
            throw new AssertionError("Cannot inspect non-audit restricted-local state", failure);
        }
    }

    private List<DecodedKeyUseFrame> decodedV4Frames() {
        byte[] outbox = readOutbox();
        ByteBuffer frames = ByteBuffer.wrap(outbox);
        frames.position(8);
        List<DecodedKeyUseFrame> decoded = new ArrayList<>();
        while (frames.hasRemaining()) {
            int start = frames.position();
            int frameLength = frames.getInt();
            int end = Math.addExact(start + Integer.BYTES, frameLength);
            int version = Short.toUnsignedInt(frames.getShort());
            if (version == 4) {
                String eventType = readBounded(frames);
                String handle = readBounded(frames);
                String caller = readBounded(frames);
                String operation = readBounded(frames);
                String scheme = readBounded(frames);
                String outcome = readBounded(frames);
                Instant timestamp = Instant.ofEpochSecond(frames.getLong(), frames.getInt());
                assertEquals(end - CHECKSUM_BYTES, frames.position());
                decoded.add(new DecodedKeyUseFrame(
                        version,
                        eventType,
                        handle,
                        caller,
                        operation,
                        scheme,
                        outcome,
                        timestamp,
                        6,
                        Arrays.copyOfRange(outbox, start, end)));
            }
            frames.position(end);
        }
        return List.copyOf(decoded);
    }

    private byte[] readOutbox() {
        try {
            return Files.readAllBytes(audit.outboxPath());
        } catch (IOException failure) {
            throw new AssertionError("Cannot read exact key-audit outbox bytes", failure);
        }
    }

    private static List<Integer> frameVersions(byte[] outbox) {
        ByteBuffer frames = ByteBuffer.wrap(outbox);
        frames.position(8);
        List<Integer> versions = new ArrayList<>();
        while (frames.hasRemaining()) {
            int frameLength = frames.getInt();
            int body = frames.position();
            versions.add(Short.toUnsignedInt(frames.getShort()));
            frames.position(Math.addExact(body, frameLength));
        }
        return List.copyOf(versions);
    }

    private static String readBounded(ByteBuffer input) {
        int length = Short.toUnsignedInt(input.getShort());
        byte[] encoded = new byte[length];
        input.get(encoded);
        return new String(encoded, StandardCharsets.UTF_8);
    }

    private static void appendLegacyV2Frame(Path outbox) throws Exception {
        byte[] body;
        try (ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeShort(2);
            writeBounded(output, "KEY_DESTROYED");
            writeBounded(output, HANDLE.token());
            writeBounded(output, "legacy-v2-auditor");
            writeBounded(output, "");
            writeBounded(output, "legacy-v2-operation");
            writeBounded(output, "legacy-v2-assurance");
            output.writeLong(AUDITED_AT.minusSeconds(10).getEpochSecond());
            output.writeInt(AUDITED_AT.minusSeconds(10).getNano());
            body = bytes.toByteArray();
        }
        int frameLength = body.length + CHECKSUM_BYTES;
        byte[] checksummed = ByteBuffer.allocate(Integer.BYTES + body.length)
                .putInt(frameLength)
                .put(body)
                .array();
        byte[] checksum = MessageDigest.getInstance("SHA-256").digest(checksummed);
        byte[] frame = ByteBuffer.allocate(checksummed.length + checksum.length)
                .put(checksummed)
                .put(checksum)
                .array();
        try (FileChannel channel = FileChannel.open(outbox, StandardOpenOption.APPEND)) {
            channel.write(ByteBuffer.wrap(frame));
            channel.force(true);
        }
    }

    private static void writeBounded(DataOutputStream output, String value) throws IOException {
        byte[] encoded = value.getBytes(StandardCharsets.UTF_8);
        output.writeShort(encoded.length);
        output.write(encoded);
    }

    private void addEnvelopeParts(byte[] encoded) {
        AuditEnvelope envelope = ENVELOPE_CODEC.parse(encoded);
        forbiddenCryptographicValues.add(envelope.nonce());
        forbiddenCryptographicValues.add(envelope.ciphertext());
        forbiddenCryptographicValues.add(envelope.tag());
    }

    private static List<String> recordComponentNames(Class<?> recordType) {
        return Arrays.stream(recordType.getRecordComponents())
                .map(RecordComponent::getName)
                .toList();
    }

    private static boolean contains(byte[] container, byte[] candidate) {
        if (candidate.length == 0 || container.length < candidate.length) {
            return false;
        }
        outer: for (int offset = 0; offset <= container.length - candidate.length; offset++) {
            for (int index = 0; index < candidate.length; index++) {
                if (container[offset + index] != candidate[index]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static void assertAllZero(byte[] bytes) {
        assertNotNull(bytes);
        for (byte value : bytes) {
            assertEquals(0, value);
        }
    }

    private static byte[] sequence(int length, int start) {
        byte[] value = new byte[length];
        for (int index = 0; index < length; index++) {
            value[index] = (byte) (start + index);
        }
        return value;
    }

    private static ExternallyGovernedNonceDeploymentAttestation nonceAuthorityAttestation(
            Path exactRoot, NonceTransitionDurability boundary) throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(
                exactRoot, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        long device = ((Number) Files.getAttribute(
                exactRoot, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
        Instant now = Instant.now();
        return new ExternallyGovernedNonceDeploymentAttestation(
                "TEST-ONLY REQ007 restricted-local Nonce Authority v1 fixture",
                exactRoot,
                device,
                attributes.fileKey().toString(),
                new OperatingSystemIdentity(
                        System.getProperty("os.name"),
                        System.getProperty("os.version"),
                        System.getProperty("os.arch")),
                boundary.boundaryIdentity(),
                NonceStorageQualification.currentMountIdentity(exactRoot),
                NonceStorageQualification.currentStorageStackIdentity(exactRoot),
                DeploymentScope.HOST_LOCAL_ONE_PROCESS,
                true,
                true,
                now.minusSeconds(1),
                now.plusSeconds(3600));
    }

    @Override
    public void close() throws Exception {
        if (firstOutput != null) {
            Arrays.fill(firstOutput, (byte) 0);
        }
        if (secondOutput != null) {
            Arrays.fill(secondOutput, (byte) 0);
        }
        if (providerOwnedPlaintext != null) {
            Arrays.fill(providerOwnedPlaintext, (byte) 0);
        }
        for (byte[] value : forbiddenCryptographicValues) {
            Arrays.fill(value, (byte) 0);
        }
        if (root != null && Files.exists(root)) {
            try (var paths = Files.walk(root)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private final class ControlledAuditDurability implements AuditOutboxDurability {
        private final AuditOutboxDurability delegate = new FileChannelAuditOutboxDurability();
        private boolean observeOperations;
        private boolean failNextObservedForce;

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            if (observeOperations && failNextObservedForce) {
                failNextObservedForce = false;
                order.add("terminal-audit-failed");
                throw new IOException("Injected terminal key-use audit force failure");
            }
            delegate.forceFile(channel);
            if (observeOperations) {
                durableAuditAcknowledgements++;
                order.add("terminal-audit-durable");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private enum CaseKind {
        SUCCESSFUL_ENCRYPT("a successful ENCRYPT provider result"),
        SUCCESSFUL_DECRYPT("a successful DECRYPT with final authentication"),
        ENCRYPT_AUDIT_FAILURE("KEY_USED_FOR_ENCRYPT cannot be durably committed"),
        DECRYPT_AUDIT_FAILURE("KEY_USED_FOR_DECRYPT cannot be durably committed"),
        ENCRYPT_RESPONSE_LOSS("ENCRYPT is retried after response loss"),
        DECRYPT_RETRY("DECRYPT is retried with the same valid envelope"),
        DECRYPT_RESUBMISSION("the same valid envelope is submitted again after success");

        private final String featureText;

        CaseKind(String featureText) {
            this.featureText = featureText;
        }

        private static CaseKind from(String featureText) {
            return Arrays.stream(values())
                    .filter(candidate -> candidate.featureText.equals(featureText))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("Unexpected REQ007 case: " + featureText));
        }
    }

    private record FileSnapshot(Path relativePath, byte[] bytes) {
        private FileSnapshot {
            bytes = bytes.clone();
        }

        @Override
        public byte[] bytes() {
            return bytes.clone();
        }
    }

    private record DecodedKeyUseFrame(
            int version,
            String eventType,
            String handle,
            String caller,
            String operation,
            String scheme,
            String outcome,
            Instant timestamp,
            int minimalFieldCount,
            byte[] rawFrame) {
        private DecodedKeyUseFrame {
            rawFrame = rawFrame.clone();
        }

        @Override
        public byte[] rawFrame() {
            return rawFrame.clone();
        }
    }
}
