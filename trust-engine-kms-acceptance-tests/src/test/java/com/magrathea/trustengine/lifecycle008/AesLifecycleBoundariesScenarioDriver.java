package com.magrathea.trustengine.lifecycle008;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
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
import com.magrathea.trustengine.application.kms.destruction.DestructionAssuranceReport;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyCommand;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyResult;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.DisableKeyUseCase;
import com.magrathea.trustengine.application.kms.encryption.EncryptContentUseCase;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionAuditOutcome;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionLifecyclePort;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionRecoveryState;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.destruction.KeyMaterialDestructionReceipt;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionClosedException;
import com.magrathea.trustengine.application.kms.encryption.LifecycleAdmittedAesProviderEntry;
import com.magrathea.trustengine.application.kms.encryption.LifecycleAdmittedAesProviderEntryPort;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.encryption.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.infrastructure.kms.custody.CustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.DeploymentScope;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.OperatingSystemIdentity;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.KmsOsAccountIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.LinuxRenameat2NonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceStorageQualification;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.custody.RecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.encryption.AuditEnvelopeCodecAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.NonceCodec;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmDecryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmEncryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.RestrictedLocalNonceAuthorityAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalPolicyDenialAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.custody.RestrictedPlaintextCustodyDeclaration;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.EncryptionNonceExhaustedException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityState;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityState.State;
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
import java.io.IOException;
import java.lang.reflect.RecordComponent;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/** Canonical real restricted-local composition for REQ-KMS-KEY-LIFECYCLE-008. */
final class AesLifecycleBoundariesScenarioDriver implements AutoCloseable {
    private static final long TERMINAL_COUNTER = 4_294_967_296L;
    private static final AuditEnvelopeCodecAdapter ENVELOPE_CODEC =
            new AuditEnvelopeCodecAdapter();
    private static final String CALLER = "data-service";
    private static final String DESTROY_CALLER = "kms-operator";
    private static final Instant CREATED_AT = Instant.parse("2026-07-20T01:00:00Z");
    private static final Instant DESTROYED_AT = Instant.parse("2026-07-20T01:01:00Z");
    private static final Set<PosixFilePermission> DIRECTORY_MODE =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_MODE =
            PosixFilePermissions.fromString("rw-------");
    private static final KeyHandle ENABLED = handle(1);
    private static final KeyHandle DISABLED = handle(2);
    private static final KeyHandle DESTROYING = handle(3);
    private static final KeyHandle EXHAUSTED = handle(4);
    private static final List<KeyHandle> HANDLES = List.of(ENABLED, DISABLED, DESTROYING, EXHAUSTED);
    private static final DestructionOperationId DESTROY_OPERATION =
            new DestructionOperationId("req008-destroy-operation");
    private static final PolicySnapshot ALLOW_BOTH = new PolicySnapshot(
            new PolicyId("cG9saWN5LTAwMDAwMDAwOA"),
            new PolicyVersion(1),
            List.of(
                    new PolicyRule(
                            new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwOA"),
                            PolicyEffect.ALLOW,
                            PolicyOperation.ENCRYPT),
                    new PolicyRule(
                            new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwOQ"),
                            PolicyEffect.ALLOW,
                            PolicyOperation.DECRYPT)));

    private final Map<KeyHandle, byte[]> secrets = new HashMap<>();
    private final Map<KeyHandle, byte[]> plaintexts = new HashMap<>();
    private final Map<KeyHandle, byte[]> historicalEnvelopes = new HashMap<>();
    private final Map<KeyHandle, AtomicInteger> encryptionProviderCalls = new HashMap<>();
    private final Map<KeyHandle, AtomicInteger> decryptionProviderCalls = new HashMap<>();
    private final List<String> destructionOrder = new ArrayList<>();
    private final AtomicInteger evaluationSequence = new AtomicInteger();
    private final BlockingDecryptionPort blockingDecryption = new BlockingDecryptionPort();
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    private Path root;
    private Path custodyRoot;
    private Path nonceAuthorityRoot;
    private PlainFileKeyStoreAdapter custody;
    private PlainFileKeyStoreConfiguration custodyConfiguration;
    private RestrictedLocalNonceAuthorityAdapter nonceAuthority;
    private RestrictedLocalKeyAuditOutboxAdapter audit;
    private RestrictedLocalPolicyDenialAuditOutboxAdapter policyDenials;
    private InProcessKeyUseAdmissionCoordinator coordinator;
    private LifecycleAdmittedAesProviderEntryPort providerEntry;
    private EncryptContentUseCase encrypt;
    private DecryptContentUseCase decrypt;
    private ObservingPublicationDurability publicationDurability;
    private ObservingRecoveryIndexDurability recoveryIndexDurability;
    private ObservingLifecyclePort destructionLifecycle;
    private Future<byte[]> admittedDecrypt;
    private Future<DestroyKeyResult> destruction;
    private byte[] admittedHistoricalPlaintext;
    private DestroyKeyResult destroyResult;
    private KeyNotUsableException disabledEncryptFailure;
    private KeyNotUsableException disabledDecryptFailure;
    private KeyUseAdmissionClosedException destroyingEncryptFailure;
    private KeyUseAdmissionClosedException destroyingDecryptFailure;
    private EncryptionNonceExhaustedException exhaustionFailure;
    private byte[] enabledEncrypted;
    private byte[] enabledDecrypted;
    private byte[] exhaustedDecrypted;
    private Path destroyingObject;
    private Object destroyingObjectIdentity;
    private String destroyingObjectDigest;
    private Path exhaustedAuthorityPath;
    private String exhaustedAuthorityDigest;

    void initializeActualLifecycleConditions() throws Exception {
        root = Files.createTempDirectory("magrathea-aes-lifecycle-008-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(root, DIRECTORY_MODE);
        String owner = Files.getOwner(root, LinkOption.NOFOLLOW_LINKS).getName();
        custodyRoot = root.resolve("custody");
        custodyConfiguration = new PlainFileKeyStoreConfiguration(
                custodyRoot,
                true,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                owner);
        publicationDurability = new ObservingPublicationDurability(destructionOrder);
        recoveryIndexDurability = new ObservingRecoveryIndexDurability(destructionOrder);
        ArrayDeque<KeyHandle> suppliedHandles = new ArrayDeque<>(HANDLES);
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                custodyConfiguration,
                () -> suppliedHandles.removeFirst().token(),
                publicationDurability,
                recoveryIndexDurability);

        for (int index = 0; index < HANDLES.size(); index++) {
            KeyHandle handle = HANDLES.get(index);
            byte[] secret = sequence(32, 0x21 + index * 0x20);
            byte[] fixedField = sequence(8, 0x11 + index * 0x10);
            byte[] plaintext = ("historical-MAGRAEAD-v1-" + (index + 1))
                    .getBytes(StandardCharsets.US_ASCII);
            secrets.put(handle, secret);
            plaintexts.put(handle, plaintext);
            encryptionProviderCalls.put(handle, new AtomicInteger());
            decryptionProviderCalls.put(handle, new AtomicInteger());
            KeyMetadata pending = new KeyMetadata(
                    KmsKeyAlgorithm.AES_256,
                    Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                    "REQ008 AES lifecycle key " + (index + 1),
                    KeyLifecycleState.PENDING_AUDIT,
                    KeyOrigin.GENERATED,
                    CREATED_AT.plusSeconds(index));
            CustodiedKey stored = custody.storeRawSecretForAcceptance(
                    pending, secret, fixedField, 0L);
            assertEquals(handle, stored.keyHandle());
            custody.commitMetadataTransition(handle, pending.completeAuditBackedActivation());
        }

        nonceAuthorityRoot = Files.createDirectory(
                root.resolve("nonce-authority-v1"),
                PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        LinuxRenameat2NonceTransitionDurability nativeDurability =
                new LinuxRenameat2NonceTransitionDurability();
        NonceStorageQualification qualification =
                NonceStorageQualification.fromExternalGovernedAttestation(
                        nonceAuthorityAttestation(nonceAuthorityRoot, nativeDurability),
                        nativeDurability);
        nonceAuthority = new RestrictedLocalNonceAuthorityAdapter(
                nonceAuthorityRoot,
                new KmsOsAccountIdentity(owner),
                nativeDurability,
                qualification,
                UUID::randomUUID,
                32);
        for (KeyHandle handle : List.of(ENABLED, DISABLED, DESTROYING)) {
            nonceAuthority.initialize(
                    handle,
                    custody.recoverCommitted(handle).secretCustodyContext().orElseThrow());
        }
        installExhaustedAuthority(nativeDurability);

        audit = new RestrictedLocalKeyAuditOutboxAdapter(
                root.resolve("audit"),
                Clock.fixed(DESTROYED_AT, ZoneOffset.UTC),
                new FileChannelAuditOutboxDurability());
        policyDenials = new RestrictedLocalPolicyDenialAuditOutboxAdapter(
                root.resolve("policy-denials"));

        for (int index = 0; index < HANDLES.size(); index++) {
            KeyHandle handle = HANDLES.get(index);
            historicalEnvelopes.put(handle, createHistoricalEnvelope(handle, index));
        }
        new DisableKeyUseCase(
                custody,
                custody,
                providerEntry(new InProcessKeyUseAdmissionCoordinator()),
                nonceAuthority).disable(DISABLED);
        composeUseCases(custody, new InProcessKeyUseAdmissionCoordinator());

        assertEquals(KeyLifecycleState.ENABLED, custody.recoverCommitted(ENABLED).metadata().state());
        assertEquals(KeyLifecycleState.DISABLED, custody.recoverCommitted(DISABLED).metadata().state());
        assertEquals(KeyLifecycleState.ENABLED, custody.recoverCommitted(DESTROYING).metadata().state());
        assertEquals(KeyLifecycleState.ENABLED, custody.recoverCommitted(EXHAUSTED).metadata().state());
        assertEquals(
                com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort.AuthorityStatus.EXHAUSTED,
                nonceAuthority.recover(
                        EXHAUSTED,
                        custody.recoverCommitted(EXHAUSTED).secretCustodyContext().orElseThrow()));

        startAdmittedDecryptAndDurableDestroyingBoundary();
        assertEquals(
                KeyLifecycleState.DESTROYING,
                custody.recoverCommitted(DESTROYING).metadata().state());
    }

    void assertHistoricalVersionOneEnvelopes() {
        assertEquals(Set.copyOf(HANDLES), historicalEnvelopes.keySet());
        for (KeyHandle handle : HANDLES) {
            byte[] encoded = historicalEnvelopes.get(handle);
            assertEquals('M', encoded[0]);
            assertEquals(1, Byte.toUnsignedInt(encoded[8]));
            assertEquals(handle, ENVELOPE_CODEC.parse(encoded).keyHandle());
        }
    }

    void evaluateAllBoundaries() throws Exception {
        enabledEncrypted = encrypt.execute(encryptRequest(
                ENABLED, "new-enabled-encryption".getBytes(StandardCharsets.US_ASCII)));
        enabledDecrypted = decrypt.execute(decryptRequest(ENABLED, historicalEnvelopes.get(ENABLED)));

        disabledEncryptFailure = assertThrows(
                KeyNotUsableException.class,
                () -> encrypt.execute(encryptRequest(
                        DISABLED, "must-not-encrypt".getBytes(StandardCharsets.US_ASCII))));
        disabledDecryptFailure = assertThrows(
                KeyNotUsableException.class,
                () -> decrypt.execute(decryptRequest(DISABLED, historicalEnvelopes.get(DISABLED))));

        destroyingEncryptFailure = assertThrows(
                KeyUseAdmissionClosedException.class,
                () -> encrypt.execute(encryptRequest(
                        DESTROYING, "must-not-encrypt".getBytes(StandardCharsets.US_ASCII))));
        destroyingDecryptFailure = assertThrows(
                KeyUseAdmissionClosedException.class,
                () -> decrypt.execute(decryptRequest(
                        DESTROYING, historicalEnvelopes.get(DESTROYING))));
        assertFalse(destruction.isDone(), "destruction must still drain the admitted decryption");
        assertTrue(Files.isRegularFile(destroyingObject, LinkOption.NOFOLLOW_LINKS));

        exhaustionFailure = assertThrows(
                EncryptionNonceExhaustedException.class,
                () -> encrypt.execute(encryptRequest(
                        EXHAUSTED, "must-not-encrypt".getBytes(StandardCharsets.US_ASCII))));
        exhaustedDecrypted = decrypt.execute(
                decryptRequest(EXHAUSTED, historicalEnvelopes.get(EXHAUSTED)));

        blockingDecryption.release();
        admittedHistoricalPlaintext = get(admittedDecrypt);
        destroyResult = get(destruction);
    }

    void assertDisabledDeniesBothOperations() {
        assertEquals(KeyLifecycleState.DISABLED, disabledEncryptFailure.lifecycleState());
        assertEquals(KeyLifecycleState.DISABLED, disabledDecryptFailure.lifecycleState());
        assertEquals(DISABLED, disabledEncryptFailure.keyHandle());
        assertEquals(DISABLED, disabledDecryptFailure.keyHandle());
        assertEquals(0, encryptionProviderCalls.get(DISABLED).get());
        assertEquals(0, decryptionProviderCalls.get(DISABLED).get());
        assertEquals(KeyLifecycleState.DISABLED, custody.recoverCommitted(DISABLED).metadata().state());
    }

    void assertDestroyingClosureAndDrain(String adrNumber) {
        assertEquals("0010", adrNumber);
        assertEquals(DESTROYING, destroyingEncryptFailure.keyHandle());
        assertEquals(DESTROYING, destroyingDecryptFailure.keyHandle());
        assertArrayEquals(plaintexts.get(DESTROYING), admittedHistoricalPlaintext);
        assertEquals(1, decryptionProviderCalls.get(DESTROYING).get());
        assertEquals(0, encryptionProviderCalls.get(DESTROYING).get());
        assertEquals(KeyLifecycleState.DESTROYED, destroyResult.terminalState());
        assertTrue(destructionLifecycle.nonceWasClosedBeforeDestroyingIntent);
        assertEquals(
                List.of("index-record-1", "unlink", "custody-directory-fsync", "index-record-2"),
                destructionOrder);
    }

    void assertExactSecretUnlinkAndDirectoryFsync(int expectedBytes) throws Exception {
        assertEquals(32, expectedBytes);
        assertEquals(expectedBytes, publicationDurability.unlinkedSize);
        assertEquals(destroyingObject, publicationDurability.unlinkedPath);
        assertEquals(destroyingObjectIdentity, publicationDurability.unlinkedIdentity);
        assertEquals(destroyingObjectDigest, publicationDurability.unlinkedDigest);
        assertFalse(Files.exists(destroyingObject, LinkOption.NOFOLLOW_LINKS));
        assertTrue(destructionLifecycle.directoryWasForcedBeforeTombstone);
        assertEquals(KeyLifecycleState.DESTROYED,
                custody.findTombstone(DESTROYING).orElseThrow().terminalState());
    }

    void assertMinimalPermanentTombstone() throws Exception {
        KeyDestructionTombstone tombstone = custody.findTombstone(DESTROYING).orElseThrow();
        assertEquals(DESTROYING, tombstone.keyHandle());
        assertEquals(DESTROY_OPERATION, tombstone.operationId());
        assertEquals(DESTROY_CALLER, tombstone.callerIdentity());
        assertEquals(KeyLifecycleState.DESTROYED, tombstone.metadata().state());

        byte[] terminalFrame = finalRecoveryFrame();
        assertEquals(2, Byte.toUnsignedInt(terminalFrame[18]), "final schema-3 record must be TOMBSTONE");
        AuditEnvelope envelope = ENVELOPE_CODEC.parse(historicalEnvelopes.get(DESTROYING));
        for (byte[] forbidden : List.of(
                secrets.get(DESTROYING),
                plaintexts.get(DESTROYING),
                historicalEnvelopes.get(DESTROYING),
                envelope.nonce(),
                envelope.ciphertext(),
                envelope.tag())) {
            assertFalse(contains(terminalFrame, forbidden));
        }
        Set<String> components = Arrays.stream(KeyDestructionTombstone.class.getRecordComponents())
                .map(RecordComponent::getName)
                .collect(java.util.stream.Collectors.toSet());
        for (String forbidden : List.of(
                "secretKey", "plaintext", "ciphertext", "envelope", "nonce", "tag")) {
            assertFalse(components.contains(forbidden));
        }

        AtomicInteger reservedHandleAttempts = new AtomicInteger();
        PlainFileKeyStoreAdapter restarted = PlainFileKeyStoreAdapter.selectedForAcceptance(
                custodyConfiguration,
                () -> {
                    if (reservedHandleAttempts.getAndIncrement() == 0) {
                        return DESTROYING.token();
                    }
                    throw new ReservedHandleProbe();
                });
        assertEquals(DESTROY_OPERATION,
                restarted.findTombstone(DESTROYING).orElseThrow().operationId());
        ReservedHandleProbe probe = assertThrows(
                ReservedHandleProbe.class,
                () -> restarted.storeRawSecretForAcceptance(
                        enabledMetadata("reserved-handle-probe", CREATED_AT.plusSeconds(20)),
                        sequence(32, 0x72),
                        sequence(8, 0x32),
                        0L));
        assertEquals("terminal handle remained reserved", probe.getMessage());
        assertFalse(Files.exists(destroyingObject, LinkOption.NOFOLLOW_LINKS));
    }

    void assertDestroyedHistoricalEnvelopeIsUndecryptable() {
        Throwable sameProcess = assertThrows(
                KeyUseAdmissionClosedException.class,
                () -> decrypt.execute(decryptRequest(
                        DESTROYING, historicalEnvelopes.get(DESTROYING))));
        assertNotNull(sameProcess);

        PlainFileKeyStoreAdapter restarted = PlainFileKeyStoreAdapter.selected(custodyConfiguration);
        InProcessKeyUseAdmissionCoordinator restartedCoordinator =
                new InProcessKeyUseAdmissionCoordinator();
        AtomicInteger restartedProviderCalls = new AtomicInteger();
        LifecycleAdmittedAesProviderEntry restartedEntry = providerEntry(restartedCoordinator);
        PolicyEnforcedAesOperationAdmissionUseCase restartedAdmission = admission(restarted, restartedEntry);
        AesGcmDecryptionPort restartedJca = new RestrictedLocalJcaAesGcmDecryptionAdapter(restarted);
        DecryptContentUseCase restartedDecrypt = new DecryptContentUseCase(
                restartedAdmission,
                (handle, scheme, nonce, aad, ciphertext, tag) -> {
                    restartedProviderCalls.incrementAndGet();
                    return restartedJca.decrypt(handle, scheme, nonce, aad, ciphertext, tag);
                },
                audit,
                ignored -> {
                }, ENVELOPE_CODEC);
        assertThrows(RuntimeException.class, () -> restartedDecrypt.execute(
                decryptRequest(DESTROYING, historicalEnvelopes.get(DESTROYING))));
        assertEquals(0, restartedProviderCalls.get());
        assertTrue(noProviderScopedCopyOfDestroyedSecretRemains());
    }

    void assertExhaustionOnlyBlocksEncrypt() throws Exception {
        assertEquals("ENCRYPTION_NONCE_EXHAUSTED", exhaustionFailure.code());
        assertEquals(0, encryptionProviderCalls.get(EXHAUSTED).get());
        assertEquals(1, decryptionProviderCalls.get(EXHAUSTED).get());
        assertArrayEquals(plaintexts.get(EXHAUSTED), exhaustedDecrypted);
        assertEquals(KeyLifecycleState.ENABLED, custody.recoverCommitted(EXHAUSTED).metadata().state());
        assertTrue(custody.findTombstone(EXHAUSTED).isEmpty());
        assertTrue(Files.isRegularFile(custodyRoot.resolve(EXHAUSTED.token() + ".aes256")));
        assertEquals(exhaustedAuthorityDigest, sha256(Files.readAllBytes(exhaustedAuthorityPath)));
        NonceAuthority immutableAuthority = NonceCodec.parse(
                ByteBuffer.wrap(Files.readAllBytes(exhaustedAuthorityPath)));
        NonceAuthorityState authorityState = parseNonceAuthorityStateBasename(
                immutableAuthority, exhaustedAuthorityPath.getFileName().toString());
        assertEquals(State.CLOSED, authorityState.state());
        assertEquals(TERMINAL_COUNTER, authorityState.nextCounter());

        assertArrayEquals(plaintexts.get(ENABLED), enabledDecrypted);
        assertEquals(1, encryptionProviderCalls.get(ENABLED).get());
        assertEquals(1, decryptionProviderCalls.get(ENABLED).get());
        assertEquals(ENABLED, ENVELOPE_CODEC.parse(enabledEncrypted).keyHandle());
    }

    void assertExplicitNonClaims() {
        KeyDestructionTombstone tombstone = custody.findTombstone(DESTROYING).orElseThrow();
        Set<DestructionAssuranceReport.NonClaim> destructionNonClaims =
                EnumSet.copyOf(tombstone.destructionAssuranceReport().nonClaims());
        assertTrue(destructionNonClaims.contains(DestructionAssuranceReport.NonClaim.BACKUPS));
        assertTrue(destructionNonClaims.contains(DestructionAssuranceReport.NonClaim.ESCROW));
        assertTrue(destructionNonClaims.contains(DestructionAssuranceReport.NonClaim.PROCESS_MEMORY));
        assertTrue(destructionNonClaims.contains(
                DestructionAssuranceReport.NonClaim.FIPS_140_3_VALIDATED_ZEROIZATION));
        assertTrue(destructionNonClaims.contains(
                DestructionAssuranceReport.NonClaim.NIST_SP_800_88_DESTROY));

        Set<RestrictedPlaintextCustodyDeclaration.NonClaim> custodyNonClaims =
                PlainFileKeyStoreAdapter.custodyDeclaration().nonClaims();
        assertTrue(custodyNonClaims.contains(RestrictedPlaintextCustodyDeclaration.NonClaim.HSM_BACKING));
        assertTrue(custodyNonClaims.contains(
                RestrictedPlaintextCustodyDeclaration.NonClaim.PHYSICAL_ERASURE));
        assertTrue(custodyNonClaims.contains(
                RestrictedPlaintextCustodyDeclaration.NonClaim.REGULATORY_CONFORMITY));
        assertTrue(custodyNonClaims.contains(RestrictedPlaintextCustodyDeclaration.NonClaim.COMPLIANCE));
        assertFalse(destroyResult.assuranceScope().toLowerCase(java.util.Locale.ROOT).contains("restore"));

        List<AesKeyUseAuditEventType> keyUseTypes = audit.readCommittedKeyUses().stream()
                .map(event -> event.type())
                .toList();
        assertEquals(3, keyUseTypes.stream()
                .filter(AesKeyUseAuditEventType.KEY_USED_FOR_DECRYPT::equals)
                .count());
        assertEquals(1, keyUseTypes.stream()
                .filter(AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT::equals)
                .count());
        KeyDestructionTombstone terminal = custody.findTombstone(DESTROYING).orElseThrow();
        assertTrue(audit.containsCommittedDestruction(new KeyAuditEvent(
                KeyAuditEventType.KEY_DESTROYED,
                DESTROYING,
                DESTROY_CALLER,
                terminal.completedAt(),
                DESTROY_OPERATION,
                terminal.assuranceScope(),
                KeyDestructionAuditOutcome.SUCCESS)));
    }

    private void startAdmittedDecryptAndDurableDestroyingBoundary() throws Exception {
        destroyingObject = custodyRoot.resolve(DESTROYING.token() + ".aes256");
        assertEquals(32L, Files.size(destroyingObject));
        destroyingObjectIdentity = Files.readAttributes(
                destroyingObject, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey();
        destroyingObjectDigest = sha256(Files.readAllBytes(destroyingObject));
        publicationDurability.expectDestroyedObject(destroyingObject);
        destructionOrder.clear();

        blockingDecryption.armFor(DESTROYING);
        admittedDecrypt = executor.submit(() -> decrypt.execute(
                decryptRequest(DESTROYING, historicalEnvelopes.get(DESTROYING))));
        blockingDecryption.awaitEntered();

        destructionLifecycle = new ObservingLifecyclePort(custody);
        DestroyKeyUseCase destroyUseCase = new DestroyKeyUseCase(
                (caller, handle) -> {
                    assertEquals(DESTROY_CALLER, caller);
                    assertEquals(DESTROYING, handle);
                },
                destructionLifecycle,
                custody,
                audit,
                providerEntry,
                custody,
                nonceAuthority,
                Clock.fixed(DESTROYED_AT, ZoneOffset.UTC));
        destruction = executor.submit(() -> destroyUseCase.destroy(new DestroyKeyCommand(
                DESTROY_CALLER, DESTROYING, DESTROY_OPERATION)));
        destructionLifecycle.awaitDestroying();
        assertFalse(destruction.isDone());
    }

    private void composeUseCases(
            PlainFileKeyStoreAdapter selectedCustody,
            InProcessKeyUseAdmissionCoordinator selectedCoordinator) {
        coordinator = selectedCoordinator;
        providerEntry = providerEntry(coordinator);
        PolicyEnforcedAesOperationAdmissionUseCase orderedAdmission =
                admission(selectedCustody, providerEntry);
        AesGcmEncryptionPort realEncryption =
                new RestrictedLocalJcaAesGcmEncryptionAdapter(selectedCustody);
        AesGcmDecryptionPort realDecryption =
                new RestrictedLocalJcaAesGcmDecryptionAdapter(selectedCustody);
        blockingDecryption.delegate = realDecryption;
        encrypt = new EncryptContentUseCase(
                orderedAdmission,
                nonceAuthority,
                (handle, scheme, nonce, aad, plaintext) -> {
                    encryptionProviderCalls.get(handle).incrementAndGet();
                    return realEncryption.encrypt(handle, scheme, nonce, aad, plaintext);
                },
                audit,
                ignored -> {
                }, ENVELOPE_CODEC);
        decrypt = new DecryptContentUseCase(
                orderedAdmission,
                (handle, scheme, nonce, aad, ciphertext, tag) -> {
                    decryptionProviderCalls.get(handle).incrementAndGet();
                    return blockingDecryption.decrypt(handle, scheme, nonce, aad, ciphertext, tag);
                },
                audit,
                ignored -> {
                }, ENVELOPE_CODEC);
    }

    private PolicyEnforcedAesOperationAdmissionUseCase admission(
            PlainFileKeyStoreAdapter selectedCustody,
            LifecycleAdmittedAesProviderEntryPort selectedProviderEntry) {
        AesOperationAuthorizationPort authorization = new AesOperationAuthorizationPort() {
            @Override
            public void authorizeEncrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme encryptionScheme) {
                assertAuthorized(callerIdentity, keyHandle, encryptionScheme);
            }

            @Override
            public void authorizeDecrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme encryptionScheme) {
                assertAuthorized(callerIdentity, keyHandle, encryptionScheme);
            }
        };
        ActivePolicySnapshotPort activePolicy = () -> ALLOW_BOTH;
        return new PolicyEnforcedAesOperationAdmissionUseCase(
                authorization,
                selectedCustody,
                activePolicy,
                policyDenials,
                selectedProviderEntry,
                Clock.fixed(DESTROYED_AT, ZoneOffset.UTC));
    }

    private static LifecycleAdmittedAesProviderEntry providerEntry(
            InProcessKeyUseAdmissionCoordinator selectedCoordinator) {
        AesProviderEntryPort prohibitedLegacyEntry = new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("request callback must own complete encryption");
            }

            @Override
            public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("request callback must own complete decryption");
            }
        };
        return new LifecycleAdmittedAesProviderEntry(selectedCoordinator, prohibitedLegacyEntry);
    }

    private static void assertAuthorized(
            String callerIdentity,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme) {
        assertEquals(CALLER, callerIdentity);
        assertTrue(HANDLES.contains(keyHandle));
        assertEquals(KmsEncryptionScheme.AES_256_GCM, encryptionScheme);
    }

    private EncryptContentUseCase.Request encryptRequest(KeyHandle handle, byte[] plaintext) {
        return new EncryptContentUseCase.Request(
                CALLER,
                nextEvaluationId(),
                handle,
                KmsEncryptionScheme.AES_256_GCM,
                plaintext);
    }

    private DecryptContentUseCase.Request decryptRequest(KeyHandle handle, byte[] envelope) {
        return new DecryptContentUseCase.Request(
                CALLER,
                nextEvaluationId(),
                handle,
                KmsEncryptionScheme.AES_256_GCM,
                envelope);
    }

    private PolicyEvaluationId nextEvaluationId() {
        ByteBuffer value = ByteBuffer.allocate(16)
                .putLong(0x5245513030380000L)
                .putLong(Integer.toUnsignedLong(evaluationSequence.incrementAndGet()));
        return new PolicyEvaluationId(
                Base64.getUrlEncoder().withoutPadding().encodeToString(value.array()));
    }

    private byte[] createHistoricalEnvelope(KeyHandle handle, int index) {
        byte[] nonce = sequence(12, 0x61 + index * 0x10);
        byte[] plaintext = plaintexts.get(handle);
        byte[] aad = ENVELOPE_CODEC.canonicalAad(handle, plaintext.length);
        AesGcmEncryptionResult encrypted = new RestrictedLocalJcaAesGcmEncryptionAdapter(custody)
                .encrypt(handle, KmsEncryptionScheme.AES_256_GCM, nonce, aad, plaintext);
        byte[] encoded = ENVELOPE_CODEC.encode(new AuditEnvelope(
                handle, nonce, encrypted.ciphertext(), encrypted.tag()));
        Arrays.fill(nonce, (byte) 0);
        Arrays.fill(aad, (byte) 0);
        return encoded;
    }

    private void installExhaustedAuthority(NonceTransitionDurability durability) throws Exception {
        RecoveredCustodiedKey recovered = custody.recoverCommitted(EXHAUSTED);
        Path directory = Files.createDirectory(
                nonceAuthority.authorityDirectory(EXHAUSTED),
                PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        NonceAuthority immutableAuthority = new NonceAuthority(
                EXHAUSTED,
                recovered.secretCustodyContext().orElseThrow().nonceFixedField());
        NonceAuthorityState terminalAuthorityState = new NonceAuthorityState(
                immutableAuthority,
                State.CLOSED,
                TERMINAL_COUNTER,
                UUID.fromString("12345678-1234-4234-9234-123456789abc"));
        exhaustedAuthorityPath = directory.resolve(
                serializeNonceAuthorityStateBasename(terminalAuthorityState));
        durability.writeAndForce(
                exhaustedAuthorityPath, NonceCodec.encode(immutableAuthority), FILE_MODE);
        durability.forceDirectory(directory);
        durability.forceDirectory(nonceAuthorityRoot);
        exhaustedAuthorityDigest = sha256(Files.readAllBytes(exhaustedAuthorityPath));
    }

    private byte[] finalRecoveryFrame() throws IOException {
        byte[] journal = Files.readAllBytes(custodyRoot.resolve(".custody-recovery-index-v1"));
        ByteBuffer cursor = ByteBuffer.wrap(journal);
        byte[] last = null;
        while (cursor.hasRemaining()) {
            int bodyLength = cursor.getInt();
            last = new byte[Integer.BYTES + bodyLength];
            ByteBuffer.wrap(last).putInt(bodyLength);
            cursor.get(last, Integer.BYTES, bodyLength);
        }
        return java.util.Objects.requireNonNull(last, "terminal recovery frame");
    }

    private boolean noProviderScopedCopyOfDestroyedSecretRemains() {
        try (var paths = Files.list(custodyRoot)) {
            return paths
                    .filter(path -> path.getFileName().toString().endsWith(".aes256"))
                    .noneMatch(path -> destroyingObjectDigest.equals(fileDigest(path)));
        } catch (IOException failure) {
            throw new AssertionError("Cannot inspect restricted-local custody", failure);
        }
    }

    private static String fileDigest(Path path) {
        try {
            return sha256(Files.readAllBytes(path));
        } catch (IOException failure) {
            throw new AssertionError("Cannot hash custody object", failure);
        }
    }

    private static boolean contains(byte[] bytes, byte[] candidate) {
        if (candidate.length == 0 || candidate.length > bytes.length) {
            return false;
        }
        outer:
        for (int offset = 0; offset <= bytes.length - candidate.length; offset++) {
            for (int index = 0; index < candidate.length; index++) {
                if (bytes[offset + index] != candidate[index]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static KeyMetadata enabledMetadata(String label, Instant createdAt) {
        return new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                label,
                KeyLifecycleState.PENDING_AUDIT,
                KeyOrigin.GENERATED,
                createdAt);
    }

    private static KeyHandle handle(int suffix) {
        ByteBuffer value = ByteBuffer.allocate(16)
                .putLong(0x5245513030384b45L)
                .putLong(suffix);
        return new KeyHandle(Base64.getUrlEncoder().withoutPadding().encodeToString(value.array()));
    }

    private static byte[] sequence(int length, int start) {
        byte[] value = new byte[length];
        for (int index = 0; index < length; index++) {
            value[index] = (byte) (start + index);
        }
        return value;
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 unavailable", unavailable);
        }
    }

    private static String serializeNonceAuthorityStateBasename(
            NonceAuthorityState authorityState) throws ReflectiveOperationException {
        return String.class.cast(invokeNonceAuthoritySerializer(
                "serializeStateBasename",
                new Class<?>[]{NonceAuthorityState.class},
                authorityState));
    }

    private static NonceAuthorityState parseNonceAuthorityStateBasename(
            NonceAuthority authority,
            String basename) throws ReflectiveOperationException {
        return NonceAuthorityState.class.cast(invokeNonceAuthoritySerializer(
                "parseStateBasename",
                new Class<?>[]{NonceAuthority.class, String.class},
                authority,
                basename));
    }

    private static Object invokeNonceAuthoritySerializer(
            String methodName,
            Class<?>[] parameterTypes,
            Object... arguments) throws ReflectiveOperationException {
        Class<?> serializerType = Class.forName(
                "com.magrathea.trustengine.infrastructure.kms.nonce.NonceAuthoritySerializer");
        var constructor = serializerType.getDeclaredConstructor();
        if (!constructor.trySetAccessible()) {
            throw new IllegalStateException("Nonce Authority v1 serializer is inaccessible");
        }
        Object serializer = constructor.newInstance();
        var method = serializerType.getDeclaredMethod(methodName, parameterTypes);
        if (!method.trySetAccessible()) {
            throw new IllegalStateException("Nonce Authority v1 serializer method is inaccessible");
        }
        return method.invoke(serializer, arguments);
    }

    private static ExternallyGovernedNonceDeploymentAttestation nonceAuthorityAttestation(
            Path exactRoot,
            NonceTransitionDurability boundary) throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(
                exactRoot, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        long device = ((Number) Files.getAttribute(
                exactRoot, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
        Instant now = Instant.now();
        return new ExternallyGovernedNonceDeploymentAttestation(
                "TEST-ONLY REQ008 restricted-local Nonce Authority v1 fixture",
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

    private static <T> T get(Future<T> future)
            throws InterruptedException, ExecutionException, TimeoutException {
        return future.get(10, TimeUnit.SECONDS);
    }

    @Override
    public void close() throws Exception {
        blockingDecryption.release();
        executor.shutdownNow();
        executor.awaitTermination(10, TimeUnit.SECONDS);
        for (byte[] bytes : secrets.values()) {
            Arrays.fill(bytes, (byte) 0);
        }
        for (byte[] bytes : plaintexts.values()) {
            Arrays.fill(bytes, (byte) 0);
        }
        for (byte[] bytes : historicalEnvelopes.values()) {
            Arrays.fill(bytes, (byte) 0);
        }
        if (root != null && Files.exists(root)) {
            try (var paths = Files.walk(root)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private final class ObservingLifecyclePort implements KeyDestructionLifecyclePort {
        private final PlainFileKeyStoreAdapter delegate;
        private final CountDownLatch destroyingCommitted = new CountDownLatch(1);
        private boolean nonceWasClosedBeforeDestroyingIntent;
        private boolean directoryWasForcedBeforeTombstone;

        private ObservingLifecyclePort(PlainFileKeyStoreAdapter delegate) {
            this.delegate = delegate;
        }

        @Override
        public KeyMetadata appendDestroyingIntent(
                KeyHandle keyHandle,
                DestructionOperationId operationId,
                String callerIdentity,
                Instant requestedAt) {
            assertEquals(
                    com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort.AuthorityStatus
                            .LIFECYCLE_CLOSED,
                    nonceAuthority.recover(
                            keyHandle,
                            delegate.recoverCommitted(keyHandle)
                                    .secretCustodyContext().orElseThrow()));
            nonceWasClosedBeforeDestroyingIntent = true;
            KeyMetadata metadata = delegate.appendDestroyingIntent(
                    keyHandle, operationId, callerIdentity, requestedAt);
            destroyingCommitted.countDown();
            return metadata;
        }

        @Override
        public KeyDestructionTombstone appendDestroyedTombstone(
                KeyHandle keyHandle,
                DestructionOperationId operationId,
                String callerIdentity,
                Instant requestedAt,
                Instant completedAt,
                KeyMaterialDestructionReceipt receipt) {
            int force = destructionOrder.indexOf("custody-directory-fsync");
            int tombstone = destructionOrder.indexOf("index-record-2");
            assertTrue(force >= 0);
            assertEquals(-1, tombstone);
            assertFalse(Files.exists(destroyingObject, LinkOption.NOFOLLOW_LINKS));
            directoryWasForcedBeforeTombstone = true;
            return delegate.appendDestroyedTombstone(
                    keyHandle,
                    operationId,
                    callerIdentity,
                    requestedAt,
                    completedAt,
                    receipt);
        }

        @Override
        public Optional<KeyDestructionTombstone> findTombstone(KeyHandle keyHandle) {
            return delegate.findTombstone(keyHandle);
        }

        @Override
        public Optional<KeyDestructionTombstone> findTombstoneByOperationId(
                DestructionOperationId operationId) {
            return delegate.findTombstoneByOperationId(operationId);
        }

        @Override
        public Optional<KeyDestructionRecoveryState> findDestructionRecovery(KeyHandle keyHandle) {
            return delegate.findDestructionRecovery(keyHandle);
        }

        private void awaitDestroying() throws InterruptedException {
            assertTrue(destroyingCommitted.await(10, TimeUnit.SECONDS));
        }
    }

    private static final class ObservingPublicationDurability
            implements CustodyPublicationDurability {
        private final CustodyPublicationDurability delegate =
                new FileChannelCustodyPublicationDurability();
        private final List<String> order;
        private Path expectedDestroyedObject;
        private Path unlinkedPath;
        private long unlinkedSize;
        private Object unlinkedIdentity;
        private String unlinkedDigest;

        private ObservingPublicationDurability(List<String> order) {
            this.order = order;
        }

        private void expectDestroyedObject(Path expected) {
            expectedDestroyedObject = expected;
        }

        @Override
        public void writeAndForce(Path pending, byte[] completeContent) throws IOException {
            delegate.writeAndForce(pending, completeContent);
        }

        @Override
        public void publishAtomicallyWithoutReplacement(Path pending, Path destination)
                throws IOException {
            delegate.publishAtomicallyWithoutReplacement(pending, destination);
        }

        @Override
        public void unlinkAfterClosingCapabilities(Path target) throws IOException {
            assertEquals(expectedDestroyedObject, target);
            unlinkedPath = target;
            unlinkedSize = Files.size(target);
            unlinkedIdentity = Files.readAttributes(
                    target, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey();
            unlinkedDigest = sha256(Files.readAllBytes(target));
            delegate.unlinkAfterClosingCapabilities(target);
            order.add("unlink");
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
            if (expectedDestroyedObject != null) {
                order.add("custody-directory-fsync");
            }
        }
    }

    private static final class ObservingRecoveryIndexDurability
            implements RecoveryIndexDurability {
        private final RecoveryIndexDurability delegate = new FileChannelRecoveryIndexDurability();
        private final List<String> order;

        private ObservingRecoveryIndexDurability(List<String> order) {
            this.order = order;
        }

        @Override
        public void appendAndForce(FileChannel channel, byte[] completeFrame) throws IOException {
            delegate.appendAndForce(channel, completeFrame);
            int recordType = Byte.toUnsignedInt(completeFrame[18]);
            if (recordType == 1 || recordType == 2) {
                order.add("index-record-" + recordType);
            }
        }
    }

    private static final class BlockingDecryptionPort implements AesGcmDecryptionPort {
        private volatile AesGcmDecryptionPort delegate;
        private volatile KeyHandle blockedHandle;
        private volatile CountDownLatch entered = new CountDownLatch(0);
        private volatile CountDownLatch release = new CountDownLatch(0);

        private void armFor(KeyHandle handle) {
            blockedHandle = handle;
            entered = new CountDownLatch(1);
            release = new CountDownLatch(1);
        }

        private void awaitEntered() throws InterruptedException {
            assertTrue(entered.await(10, TimeUnit.SECONDS));
        }

        private void release() {
            release.countDown();
        }

        @Override
        public byte[] decrypt(
                KeyHandle keyHandle,
                KmsEncryptionScheme encryptionScheme,
                byte[] nonce,
                byte[] canonicalAad,
                byte[] ciphertext,
                byte[] tag) {
            if (keyHandle.equals(blockedHandle)) {
                entered.countDown();
                try {
                    if (!release.await(10, TimeUnit.SECONDS)) {
                        throw new AssertionError("Timed out waiting to release admitted decryption");
                    }
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError("Admitted decryption interrupted", interrupted);
                }
            }
            return delegate.decrypt(
                    keyHandle, encryptionScheme, nonce, canonicalAad, ciphertext, tag);
        }
    }

    private static final class ReservedHandleProbe extends RuntimeException {
        private ReservedHandleProbe() {
            super("terminal handle remained reserved");
        }
    }
}
