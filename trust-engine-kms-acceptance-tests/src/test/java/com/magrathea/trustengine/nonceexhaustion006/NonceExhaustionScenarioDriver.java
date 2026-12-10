package com.magrathea.trustengine.nonceexhaustion006;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.encryption.ActivePolicySnapshotPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmDecryptionPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmEncryptionPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmEncryptionResult;
import com.magrathea.trustengine.application.kms.encryption.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.encryption.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.encryption.DecryptContentUseCase;
import com.magrathea.trustengine.application.kms.encryption.EncryptContentUseCase;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
import com.magrathea.trustengine.application.kms.encryption.LifecycleAdmittedAesProviderEntry;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.encryption.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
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
import com.magrathea.trustengine.infrastructure.kms.encryption.NonceCodec;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmDecryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmEncryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.nonce.RestrictedLocalNonceAuthorityAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalPolicyDenialAuditOutboxAdapter;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.EncryptionNonceExhaustedException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityState;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityState.State;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.encryption.NonceHighWater;
import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort.AuditEnvelope;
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
import java.nio.ByteBuffer;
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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/** Real restricted-local composition for REQ-KMS-ENCRYPTION-006. */
final class NonceExhaustionScenarioDriver implements AutoCloseable {
    private static final long TERMINAL_COUNTER = 4_294_967_296L;
    private static final String CALLER = "data-service";
    private static final KeyHandle HANDLE = new KeyHandle("ZXhoYXVzdGVkLWFlcy1rZXkwMDE");
    private static final byte[] SECRET = sequence(32, 0x21);
    private static final byte[] FIXED_FIELD = sequence(8, 0x51);
    private static final byte[] HISTORICAL_PLAINTEXT =
            "historically-valid".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    private static final Instant CREATED_AT = Instant.parse("2026-07-19T12:00:00Z");
    private static final Instant AUDITED_AT = Instant.parse("2026-07-19T12:01:00Z");
    private static final PolicyEvaluationId ENCRYPT_EVALUATION =
            new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwNg");
    private static final PolicyEvaluationId DECRYPT_EVALUATION =
            new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwNw");
    private static final Set<PosixFilePermission> DIRECTORY_MODE =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_MODE =
            PosixFilePermissions.fromString("rw-------");
    private static final PolicySnapshot ALLOW_BOTH = new PolicySnapshot(
            new PolicyId("cG9saWN5LTAwMDAwMDAwMw"),
            new PolicyVersion(1),
            List.of(
                    new PolicyRule(
                            new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwNA"),
                            PolicyEffect.ALLOW,
                            PolicyOperation.ENCRYPT),
                    new PolicyRule(
                            new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwNQ"),
                            PolicyEffect.ALLOW,
                            PolicyOperation.DECRYPT)));

    private final AtomicInteger successorTokenCalls = new AtomicInteger();
    private final AtomicInteger authorityReserveAttempts = new AtomicInteger();
    private final AtomicInteger authorityRecoveryCalls = new AtomicInteger();
    private final AtomicInteger encryptionProviderCalls = new AtomicInteger();
    private final AtomicInteger decryptionProviderCalls = new AtomicInteger();
    private final AtomicInteger encryptionReleaseCalls = new AtomicInteger();
    private final AtomicInteger decryptionReleaseCalls = new AtomicInteger();
    private final AtomicInteger encryptAuthorizationCalls = new AtomicInteger();
    private final AtomicInteger decryptAuthorizationCalls = new AtomicInteger();
    private final AtomicInteger policySnapshotCalls = new AtomicInteger();
    private final List<String> order = new ArrayList<>();

    private Path root;
    private Path custodyRoot;
    private Path authorityPath;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalNonceAuthorityAdapter realAuthority;
    private ObservingNonceDurability durability;
    private NonceAuthorityPort observedAuthority;
    private ObservingAdmission admission;
    private EncryptContentUseCase encryptContent;
    private DecryptContentUseCase decryptContent;
    private RestrictedLocalKeyAuditOutboxAdapter terminalAudit;
    private byte[] historicalEnvelope;
    private byte[] decrypted;
    private Throwable encryptOutcome;
    private AuthoritySnapshot authorityBefore;
    private CustodySnapshot custodyBefore;

    void initializeExhaustedEnabledKey() throws Exception {
        root = Files.createTempDirectory("magrathea-nonce-exhaustion-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(root, DIRECTORY_MODE);
        String owner = Files.getOwner(root, LinkOption.NOFOLLOW_LINKS).getName();

        custodyRoot = root.resolve("custody");
        PlainFileKeyStoreConfiguration custodyConfiguration = new PlainFileKeyStoreConfiguration(
                custodyRoot,
                true,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                owner);
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                custodyConfiguration, () -> HANDLE.token());
        KeyMetadata pending = new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                "nonce-exhaustion-key",
                KeyLifecycleState.PENDING_AUDIT,
                KeyOrigin.GENERATED,
                CREATED_AT);
        CustodiedKey stored = custody.storeRawSecretForAcceptance(
                pending, SECRET, FIXED_FIELD, 0L);
        assertEquals(HANDLE, stored.keyHandle());
        custody.commitMetadataTransition(HANDLE, pending.completeAuditBackedActivation());
        RecoveredCustodiedKey committed = custody.recoverCommitted(HANDLE);
        assertEquals(KeyLifecycleState.ENABLED, committed.metadata().state());

        historicalEnvelope = createHistoricalEnvelope(
                committed.secretCustodyContext().orElseThrow().nonceFixedField());

        Path nonceRoot = Files.createDirectory(
                root.resolve("nonce-authority-v1"),
                PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        Path authorityDirectory = Files.createDirectory(
                nonceRoot.resolve(
                        NonceAuthorityStateValidationAdapter.encodeDirectoryBasename(HANDLE)),
                PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        NonceAuthority immutableAuthority = new NonceAuthority(
                HANDLE, committed.secretCustodyContext().orElseThrow().nonceFixedField());
        NonceAuthorityState terminal = new NonceAuthorityState(
                immutableAuthority,
                State.CLOSED,
                TERMINAL_COUNTER,
                UUID.fromString("12345678-1234-4234-9234-123456789abc"));
        authorityPath = authorityDirectory.resolve(
                NonceAuthorityStateValidationAdapter.encode(terminal));

        LinuxRenameat2NonceTransitionDurability nativeDurability =
                new LinuxRenameat2NonceTransitionDurability();
        durability = new ObservingNonceDurability(nativeDurability);
        durability.writeAndForce(authorityPath, NonceCodec.encode(immutableAuthority), FILE_MODE);
        durability.forceDirectory(authorityDirectory);
        durability.forceDirectory(nonceRoot);
        NonceStorageQualification qualification =
                NonceStorageQualification.fromExternalGovernedAttestation(
                        attestation(nonceRoot, durability), durability);
        realAuthority = new RestrictedLocalNonceAuthorityAdapter(
                nonceRoot,
                new KmsOsAccountIdentity(owner),
                durability,
                qualification,
                () -> {
                    successorTokenCalls.incrementAndGet();
                    return UUID.randomUUID();
                },
                16);
        observedAuthority = observe(realAuthority);

        terminalAudit = new RestrictedLocalKeyAuditOutboxAdapter(
                root.resolve("terminal-audit"),
                Clock.fixed(AUDITED_AT, ZoneOffset.UTC),
                new FileChannelAuditOutboxDurability());
        RestrictedLocalPolicyDenialAuditOutboxAdapter policyDenials =
                new RestrictedLocalPolicyDenialAuditOutboxAdapter(root.resolve("policy-denials"));
        admission = new ObservingAdmission();
        RecoverableKeyCustodyPort observedCustody = observedCustody();
        AesOperationAuthorizationPort authorization = authorization();
        ActivePolicySnapshotPort activePolicy = () -> {
            assertTrue(admission.active);
            policySnapshotCalls.incrementAndGet();
            order.add("configured-policy");
            return ALLOW_BOTH;
        };
        AesProviderEntryPort prohibitedLegacyEntry = new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Callback operation must own bounded encryption");
            }

            @Override
            public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Callback operation must own bounded decryption");
            }
        };
        PolicyEnforcedAesOperationAdmissionUseCase orderedAdmission =
                new PolicyEnforcedAesOperationAdmissionUseCase(
                        authorization,
                        observedCustody,
                        activePolicy,
                        policyDenials,
                        new LifecycleAdmittedAesProviderEntry(admission, prohibitedLegacyEntry),
                        Clock.fixed(AUDITED_AT, ZoneOffset.UTC));

        AesGcmEncryptionPort realEncryption =
                new RestrictedLocalJcaAesGcmEncryptionAdapter(custody);
        AesGcmEncryptionPort observedEncryption =
                (keyHandle, scheme, nonce, aad, plaintext) -> {
                    encryptionProviderCalls.incrementAndGet();
                    order.add("encryption-provider");
                    return realEncryption.encrypt(keyHandle, scheme, nonce, aad, plaintext);
                };
        encryptContent = new EncryptContentUseCase(
                orderedAdmission,
                observedAuthority,
                observedEncryption,
                terminalAudit,
                keyHandle -> encryptionReleaseCalls.incrementAndGet(),
                new AuditEnvelopeCodecAdapter());

        AesGcmDecryptionPort realDecryption =
                new RestrictedLocalJcaAesGcmDecryptionAdapter(custody);
        AesGcmDecryptionPort observedDecryption =
                (keyHandle, scheme, nonce, aad, ciphertext, tag) -> {
                    assertTrue(admission.active);
                    decryptionProviderCalls.incrementAndGet();
                    order.add("decryption-provider-authenticated");
                    return realDecryption.decrypt(keyHandle, scheme, nonce, aad, ciphertext, tag);
                };
        decryptContent = new DecryptContentUseCase(
                orderedAdmission,
                observedDecryption,
                terminalAudit,
                keyHandle -> {
                    assertTrue(admission.active);
                    decryptionReleaseCalls.incrementAndGet();
                    order.add("decryption-release");
                }, new AuditEnvelopeCodecAdapter());

        durability.resetAndObserve();
        authorityBefore = authoritySnapshot();
        custodyBefore = custodySnapshot();
    }

    void assertDurableTerminalAuthority() {
        AuthoritySnapshot current = authoritySnapshot();
        assertEquals(State.CLOSED, current.state().state());
        assertEquals(TERMINAL_COUNTER, current.state().nextCounter());
        assertEquals(authorityBefore, current);
    }

    void assertBothOperationsEligible() {
        RecoveredCustodiedKey recovered = custody.recoverCommitted(HANDLE);
        assertEquals(KeyLifecycleState.ENABLED, recovered.metadata().state());
        assertTrue(recovered.metadata().permitsEncryption());
        assertTrue(recovered.metadata().permitsDecryption());
        assertEquals(
                0x5152535455565758L,
                recovered.secretCustodyContext().orElseThrow().nonceFixedField().value());
    }

    void requestLaterEncrypt() {
        order.clear();
        try {
            encryptContent.execute(new EncryptContentUseCase.Request(
                    CALLER,
                    ENCRYPT_EVALUATION,
                    HANDLE,
                    KmsEncryptionScheme.AES_256_GCM,
                    "must-not-encrypt".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (Throwable failure) {
            encryptOutcome = failure;
        }
    }

    void assertExactPermanentExhaustion() {
        EncryptionNonceExhaustedException exhausted = assertInstanceOf(
                EncryptionNonceExhaustedException.class, encryptOutcome);
        assertEquals("ENCRYPTION_NONCE_EXHAUSTED", exhausted.code());
        assertEquals(1, authorityReserveAttempts.get());
        assertEquals(0, durability.renameCalls);
        assertEquals(0, durability.writeCalls);
        assertEquals(0, durability.forceCalls);
        assertEquals(0, successorTokenCalls.get(),
                "terminal CLOSED authority must be classified before successor allocation");
        assertEquals(authorityBefore, authoritySnapshot());
        assertEquals(List.of(
                        "authorization-ENCRYPT",
                        "lease-admitted",
                        "custody-recovered",
                        "configured-policy",
                        "authority-reserve",
                        "lease-released"),
                order);
    }

    void assertEncryptionProviderNotInvoked() {
        assertEquals(0, encryptionProviderCalls.get());
        assertEquals(0, encryptionReleaseCalls.get());
        assertTrue(terminalAudit.readCommittedKeyUses().isEmpty());
    }

    void assertKeyAndCustodyUnchanged() {
        assertCustodyUnchanged();
        RecoveredCustodiedKey recovered = custody.recoverCommitted(HANDLE);
        assertEquals(HANDLE, recovered.keyHandle());
        assertEquals(KeyLifecycleState.ENABLED, recovered.metadata().state());
        assertEquals(Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                recovered.metadata().usages());
        assertEquals(
                0x5152535455565758L,
                recovered.secretCustodyContext().orElseThrow().nonceFixedField().value());
        assertEquals(List.of(HANDLE), custody.recoverAllCommitted().stream()
                .map(RecoveredCustodiedKey::keyHandle)
                .toList());
        assertEquals(authorityBefore, authoritySnapshot());
    }

    void decryptHistoricalEnvelope() {
        int authorityAttemptsBeforeDecrypt = authorityReserveAttempts.get();
        int recoveryCallsBeforeDecrypt = authorityRecoveryCalls.get();
        order.clear();
        decrypted = decryptContent.execute(new DecryptContentUseCase.Request(
                CALLER,
                DECRYPT_EVALUATION,
                HANDLE,
                KmsEncryptionScheme.AES_256_GCM,
                historicalEnvelope));
        assertEquals(authorityAttemptsBeforeDecrypt, authorityReserveAttempts.get());
        assertEquals(recoveryCallsBeforeDecrypt, authorityRecoveryCalls.get());
    }

    void assertHistoricalDecryptionSucceededWithoutAllocatorAccess() {
        assertArrayEquals(HISTORICAL_PLAINTEXT, decrypted);
        assertEquals(1, decryptionProviderCalls.get());
        assertEquals(1, decryptionReleaseCalls.get());
        assertEquals(1, encryptAuthorizationCalls.get());
        assertEquals(1, decryptAuthorizationCalls.get());
        assertEquals(2, policySnapshotCalls.get());
        assertEquals(0, authorityRecoveryCalls.get());
        assertEquals(0, durability.renameCalls);
        assertEquals(0, durability.writeCalls);
        assertEquals(0, durability.forceCalls);
        assertEquals(authorityBefore, authoritySnapshot());
        assertCustodyUnchanged();
        assertEquals(KeyLifecycleState.ENABLED,
                custody.recoverCommitted(HANDLE).metadata().state());
        assertEquals(List.of(AesKeyUseAuditEventType.KEY_USED_FOR_DECRYPT),
                terminalAudit.readCommittedKeyUses().stream()
                        .map(event -> event.type())
                        .toList());
        assertEquals(List.of(
                        "authorization-DECRYPT",
                        "lease-admitted",
                        "custody-recovered",
                        "configured-policy",
                        "decryption-provider-authenticated",
                        "decryption-release",
                        "lease-released"),
                order);
        assertFalse(admission.active);
    }

    private byte[] createHistoricalEnvelope(NonceFixedField fixedField) {
        byte[] nonce = NonceCodec.encodeNonce(fixedField, 0L);
        byte[] aad = new AuditEnvelopeCodecAdapter().canonicalAad(
                HANDLE, HISTORICAL_PLAINTEXT.length);
        AesGcmEncryptionResult encrypted = new RestrictedLocalJcaAesGcmEncryptionAdapter(custody)
                .encrypt(
                        HANDLE,
                        KmsEncryptionScheme.AES_256_GCM,
                        nonce,
                        aad,
                        HISTORICAL_PLAINTEXT);
        byte[] encoded = new AuditEnvelopeCodecAdapter().encode(new AuditEnvelope(
                HANDLE, nonce, encrypted.ciphertext(), encrypted.tag()));
        Arrays.fill(nonce, (byte) 0);
        Arrays.fill(aad, (byte) 0);
        return encoded;
    }

    private NonceAuthorityPort observe(RestrictedLocalNonceAuthorityAdapter delegate) {
        return new NonceAuthorityPort() {
            @Override
            public void initialize(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                throw new AssertionError("An exhausted authority must not be reinitialized");
            }

            @Override
            public Reservation reserve(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                authorityReserveAttempts.incrementAndGet();
                order.add("authority-reserve");
                return delegate.reserve(keyHandle, custodyContext);
            }

            @Override
            public AuthorityStatus recover(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                authorityRecoveryCalls.incrementAndGet();
                return delegate.recover(keyHandle, custodyContext);
            }

            @Override
            public AuthorityStatus recoverLifecycleClosure(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                authorityRecoveryCalls.incrementAndGet();
                return delegate.recoverLifecycleClosure(keyHandle, custodyContext);
            }

            @Override
            public void close(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                throw new AssertionError("Exhaustion must not trigger lifecycle closure");
            }
        };
    }

    private RecoverableKeyCustodyPort observedCustody() {
        return new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                assertTrue(admission.active);
                assertEquals(HANDLE, keyHandle);
                order.add("custody-recovered");
                return custody.recoverCommitted(keyHandle);
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return custody.recoverAllCommitted();
            }
        };
    }

    private AesOperationAuthorizationPort authorization() {
        return new AesOperationAuthorizationPort() {
            @Override
            public void authorizeEncrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme encryptionScheme) {
                assertAuthorization(callerIdentity, keyHandle, encryptionScheme);
                encryptAuthorizationCalls.incrementAndGet();
                order.add("authorization-ENCRYPT");
            }

            @Override
            public void authorizeDecrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme encryptionScheme) {
                assertAuthorization(callerIdentity, keyHandle, encryptionScheme);
                decryptAuthorizationCalls.incrementAndGet();
                order.add("authorization-DECRYPT");
            }
        };
    }

    private static void assertAuthorization(
            String callerIdentity,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme) {
        assertEquals(CALLER, callerIdentity);
        assertEquals(HANDLE, keyHandle);
        assertEquals(KmsEncryptionScheme.AES_256_GCM, encryptionScheme);
    }

    private AuthoritySnapshot authoritySnapshot() {
        try {
            byte[] bytes = Files.readAllBytes(authorityPath);
            Object fileKey = Files.readAttributes(
                    authorityPath,
                    BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS).fileKey();
            NonceAuthority parsedAuthority = NonceCodec.parse(ByteBuffer.wrap(bytes));
            NonceAuthorityState state = NonceAuthorityStateValidationAdapter.decode(
                    parsedAuthority, authorityPath.getFileName().toString());
            try (var entries = Files.list(authorityPath.getParent())) {
                assertEquals(List.of(authorityPath), entries.toList());
            }
            return new AuthoritySnapshot(
                    authorityPath.getFileName().toString(),
                    HexFormat.of().formatHex(bytes),
                    String.valueOf(fileKey),
                    state);
        } catch (IOException failure) {
            throw new AssertionError("Cannot inspect durable Nonce Authority v1 state", failure);
        }
    }

    private CustodySnapshot custodySnapshot() {
        try {
            Map<String, String> hashes = new LinkedHashMap<>();
            Map<String, String> identities = new LinkedHashMap<>();
            try (var paths = Files.walk(custodyRoot)) {
                for (Path path : paths.filter(Files::isRegularFile).sorted().toList()) {
                    String relative = custodyRoot.relativize(path).toString();
                    hashes.put(relative, sha256(Files.readAllBytes(path)));
                    identities.put(relative, String.valueOf(Files.readAttributes(
                            path,
                            BasicFileAttributes.class,
                            LinkOption.NOFOLLOW_LINKS).fileKey()));
                }
            }
            return new CustodySnapshot(Map.copyOf(hashes), Map.copyOf(identities));
        } catch (IOException failure) {
            throw new AssertionError("Cannot inspect restricted-local custody", failure);
        }
    }

    private void assertCustodyUnchanged() {
        assertEquals(custodyBefore, custodySnapshot());
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 is unavailable", unavailable);
        }
    }

    private static ExternallyGovernedNonceDeploymentAttestation attestation(
            Path exactRoot, NonceTransitionDurability boundary) throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(
                exactRoot, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        long device = ((Number) Files.getAttribute(
                exactRoot, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
        Instant now = Instant.now();
        return new ExternallyGovernedNonceDeploymentAttestation(
                "TEST-ONLY nonce exhaustion restricted-local fixture",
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

    private static byte[] sequence(int length, int start) {
        byte[] value = new byte[length];
        for (int index = 0; index < length; index++) {
            value[index] = (byte) (start + index);
        }
        return value;
    }

    @Override
    public void close() throws Exception {
        if (decrypted != null) {
            Arrays.fill(decrypted, (byte) 0);
        }
        if (historicalEnvelope != null) {
            Arrays.fill(historicalEnvelope, (byte) 0);
        }
        if (root != null && Files.exists(root)) {
            try (var paths = Files.walk(root)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private final class ObservingAdmission implements KeyUseAdmissionPort {
        private final InProcessKeyUseAdmissionCoordinator delegate =
                new InProcessKeyUseAdmissionCoordinator();
        private boolean active;

        @Override
        public Admission admitCryptographicUse(KeyHandle keyHandle) {
            Admission lease = delegate.admitCryptographicUse(keyHandle);
            active = true;
            order.add("lease-admitted");
            return () -> {
                assertTrue(active);
                active = false;
                lease.close();
                order.add("lease-released");
            };
        }

        @Override
        public void commitIntentCloseAndDrain(KeyHandle keyHandle, Runnable durableIntentCommit) {
            delegate.commitIntentCloseAndDrain(keyHandle, durableIntentCommit);
        }
    }

    private static final class ObservingNonceDurability implements NonceTransitionDurability {
        private final NonceTransitionDurability delegate;
        private boolean observe;
        private int writeCalls;
        private int renameCalls;
        private int forceCalls;

        private ObservingNonceDurability(NonceTransitionDurability delegate) {
            this.delegate = delegate;
        }

        private void resetAndObserve() {
            writeCalls = 0;
            renameCalls = 0;
            forceCalls = 0;
            observe = true;
        }

        @Override
        public void writeAndForce(
                Path path, byte[] bytes, Set<PosixFilePermission> permissions) throws IOException {
            delegate.writeAndForce(path, bytes, permissions);
            if (observe) {
                writeCalls++;
            }
        }

        @Override
        public void renameNoReplace(Path source, Path target) throws IOException {
            delegate.renameNoReplace(source, target);
            if (observe) {
                renameCalls++;
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
            if (observe) {
                forceCalls++;
            }
        }

        @Override
        public String boundaryIdentity() {
            return delegate.boundaryIdentity();
        }

        @Override
        public boolean providesRenameat2NoReplace() {
            return delegate.providesRenameat2NoReplace();
        }
    }

    private record AuthoritySnapshot(
            String filename,
            String immutableBytes,
            String fileIdentity,
            NonceAuthorityState state) {
    }

    private record CustodySnapshot(
            Map<String, String> fileHashes,
            Map<String, String> fileIdentities) {
    }
}
