package com.magrathea.trustengine.canonicaldecryption;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.key.ActivePolicySnapshotPort;
import com.magrathea.trustengine.application.kms.key.AesGcmDecryptionPort;
import com.magrathea.trustengine.application.kms.key.AesGcmEncryptionResult;
import com.magrathea.trustengine.application.kms.key.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.key.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.key.CustodiedKey;
import com.magrathea.trustengine.application.kms.key.DecryptContentUseCase;
import com.magrathea.trustengine.application.kms.key.DecryptContentUseCase.Request;
import com.magrathea.trustengine.application.kms.key.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.key.KeyUseAdmissionPort;
import com.magrathea.trustengine.application.kms.key.LifecycleAdmittedAesProviderEntry;
import com.magrathea.trustengine.application.kms.key.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.key.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.key.RecoveredCustodiedKey;
import com.magrathea.trustengine.infrastructure.kms.key.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.key.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.key.ProvisionalPlaintextJcaAcceptanceProbe;
import com.magrathea.trustengine.infrastructure.kms.key.RestrictedLocalJcaAesGcmDecryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.RestrictedLocalJcaAesGcmEncryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.RestrictedLocalPolicyDenialAuditOutboxAdapter;
import com.magrathea.trustengine.application.kms.key.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditOutcome;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.MagraeadEnvelope;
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
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/** Real restricted-local validation driver; Cucumber glue only delegates to it. */
final class CanonicalDecryptionScenarioDriver implements AutoCloseable {
    private static final String CALLER = "data-service";
    private static final KeyHandle HANDLE = new KeyHandle("a2V5LWhhbmRsZS0wMDAwMQ");
    private static final byte[] SECRET = sequence(32, 0x21);
    private static final byte[] FIXED_FIELD = sequence(8, 0x51);
    private static final byte[] NONCE = sequence(12, 0x61);
    private static final Instant CREATED_AT = Instant.parse("2026-07-19T11:00:00Z");
    private static final Instant AUDITED_AT = Instant.parse("2026-07-19T11:01:00Z");
    private static final PolicyEvaluationId EVALUATION_ID =
            new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwNA");
    private static final PolicyEvaluationId REPEAT_EVALUATION_ID =
            new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwNQ");
    private static final PolicySnapshot ALLOW_DECRYPT = new PolicySnapshot(
            new PolicyId("cG9saWN5LTAwMDAwMDAwMg"),
            new PolicyVersion(1),
            List.of(new PolicyRule(
                    new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwMw"),
                    PolicyEffect.ALLOW,
                    PolicyOperation.DECRYPT)));

    private final List<String> order = new ArrayList<>();
    private Path root;
    private Path magnnonceSentinel;
    private byte[] magnnonceBefore;
    private Object magnnonceIdentity;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalKeyAuditOutboxAdapter audit;
    private ObservingAdmission admission;
    private DecryptContentUseCase useCase;
    private Request request;
    private MagraeadEnvelope envelope;
    private byte[] expectedPlaintext;
    private byte[] result;
    private byte[] providerAad;
    private boolean authorized;
    private boolean policyAllowed;
    private boolean provisionalCapabilityValidated;
    private boolean strictParseObserved;
    private boolean requestOwnershipValidated;
    private int authorizationCalls;
    private int custodyReads;
    private int providerCalls;
    private int releaseAuthorizations;

    void authorizeEnabledDecrypt() {
        authorized = true;
    }

    void allowConfiguredPolicy() {
        policyAllowed = true;
    }

    void buildValidEnvelope(String plaintext) {
        assertEquals("hello-world", plaintext);
        expectedPlaintext = plaintext.getBytes(StandardCharsets.UTF_8);
        try {
            initializeRealFixture();
        } catch (Exception failure) {
            throw new AssertionError("Cannot initialize canonical decryption fixture", failure);
        }
    }

    void selectProvisionalProviderCapability() {
        assertNotNull(custody);
        ProvisionalPlaintextJcaAcceptanceProbe.verifyContainedUntilFinalAuthentication(
                custody, HANDLE, envelope, expectedPlaintext);
        provisionalCapabilityValidated = true;
    }

    void decrypt() {
        assertTrue(authorized && policyAllowed && provisionalCapabilityValidated);
        result = useCase.execute(request);
        order.add("caller-received-plaintext");
    }

    void assertStrictParsingAndCanonicalAad() {
        assertTrue(strictParseObserved);
        assertTrue(requestOwnershipValidated);
        byte[] expectedAad = manualCanonicalAad(HANDLE, expectedPlaintext.length);
        assertArrayEquals(expectedAad, providerAad);
        assertArrayEquals(expectedAad, envelope.canonicalAad());
        assertEquals(1, providerCalls);
    }

    void assertProvisionalPlaintextWithheld() {
        assertTrue(provisionalCapabilityValidated);
        assertInOrder("provider-final-authenticated", "response-release-authorized");
        assertEquals(1, releaseAuthorizations);
    }

    void assertFinalAuthenticationBeforeRelease() {
        assertInOrder(
                "authorization",
                "lease-admitted",
                "custody-recovered",
                "policy-snapshot",
                "strict-parse-and-canonical-aad",
                "provider-final-authenticated",
                "terminal-audit-fsync",
                "response-release-authorized",
                "lease-released",
                "caller-received-plaintext");
        assertFalse(admission.active);
        assertEquals(1, authorizationCalls);
        assertEquals(1, custodyReads);
        assertMagnonceUnchanged();
    }

    void assertExactPlaintext(String plaintext) {
        assertEquals("hello-world", plaintext);
        assertArrayEquals(expectedPlaintext, result);
        AesKeyUseAuditEvent expectedEvent = new AesKeyUseAuditEvent(
                HANDLE,
                CALLER,
                PolicyOperation.DECRYPT,
                KmsEncryptionScheme.AES_256_GCM,
                AUDITED_AT);
        assertEquals(List.of(expectedEvent), audit.readCommittedKeyUses());
        RestrictedLocalKeyAuditOutboxAdapter reopened =
                new RestrictedLocalKeyAuditOutboxAdapter(root.resolve("terminal-audit"));
        assertEquals(List.of(expectedEvent), reopened.readCommittedKeyUses());
        assertEquals(AesKeyUseAuditEventType.KEY_USED_FOR_DECRYPT, expectedEvent.type());
        assertEquals(AesKeyUseAuditOutcome.SUCCESS, expectedEvent.outcome());

        byte[] fresh = useCase.execute(new Request(
                CALLER,
                REPEAT_EVALUATION_ID,
                HANDLE,
                KmsEncryptionScheme.AES_256_GCM,
                envelope.encode()));
        assertArrayEquals(expectedPlaintext, fresh);
        assertEquals(2, providerCalls);
        assertEquals(2, releaseAuthorizations);
        assertEquals(List.of(expectedEvent, expectedEvent), audit.readCommittedKeyUses());
        assertMagnonceUnchanged();
        assertFalse(admission.active);
        Arrays.fill(fresh, (byte) 0);
    }

    private void initializeRealFixture() throws Exception {
        root = Files.createTempDirectory("magrathea-canonical-decryption-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"));
        String owner = Files.getOwner(root, LinkOption.NOFOLLOW_LINKS).getName();

        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                root.resolve("custody"),
                true,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                owner);
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, () -> HANDLE.token());
        KeyMetadata pending = new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                "canonical-decryption-key",
                KeyLifecycleState.PENDING_AUDIT,
                KeyOrigin.GENERATED,
                CREATED_AT);
        CustodiedKey stored = custody.storeRawSecretForAcceptance(
                pending, SECRET, FIXED_FIELD, 0L);
        assertEquals(HANDLE, stored.keyHandle());
        custody.commitMetadataTransition(HANDLE, pending.completeAuditBackedActivation());

        byte[] aad = MagraeadEnvelope.canonicalAad(HANDLE, expectedPlaintext.length);
        AesGcmEncryptionResult encrypted = new RestrictedLocalJcaAesGcmEncryptionAdapter(custody)
                .encrypt(
                        HANDLE,
                        KmsEncryptionScheme.AES_256_GCM,
                        NONCE,
                        aad,
                        expectedPlaintext);
        envelope = new MagraeadEnvelope(
                HANDLE, NONCE, encrypted.ciphertext(), encrypted.tag());
        assertArrayEquals(aad, envelope.canonicalAad());
        Arrays.fill(aad, (byte) 0);

        Path magnnonceDirectory = Files.createDirectory(
                root.resolve("magnonce"),
                PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwx------")));
        magnnonceSentinel = Files.write(
                magnnonceDirectory.resolve("decrypt-must-not-touch.authority"),
                "MAGNONCE-SENTINEL".getBytes(StandardCharsets.US_ASCII));
        Files.setPosixFilePermissions(
                magnnonceSentinel, PosixFilePermissions.fromString("rw-------"));
        magnnonceBefore = Files.readAllBytes(magnnonceSentinel);
        magnnonceIdentity = Files.readAttributes(
                magnnonceSentinel, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey();

        ObservingAuditDurability durability = new ObservingAuditDurability();
        audit = new RestrictedLocalKeyAuditOutboxAdapter(
                root.resolve("terminal-audit"),
                Clock.fixed(AUDITED_AT, ZoneOffset.UTC),
                durability);
        RestrictedLocalPolicyDenialAuditOutboxAdapter policyDenials =
                new RestrictedLocalPolicyDenialAuditOutboxAdapter(root.resolve("policy-denials"));

        admission = new ObservingAdmission();
        RecoverableKeyCustodyPort observedCustody = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                assertTrue(admission.active);
                assertEquals(HANDLE, keyHandle);
                custodyReads++;
                order.add("custody-recovered");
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
                throw new AssertionError("ENCRYPT admission is outside the selected scenario");
            }

            @Override
            public void authorizeDecrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme encryptionScheme) {
                assertEquals(CALLER, callerIdentity);
                assertEquals(HANDLE, keyHandle);
                assertEquals(KmsEncryptionScheme.AES_256_GCM, encryptionScheme);
                authorizationCalls++;
                order.add("authorization");
            }
        };
        ActivePolicySnapshotPort activePolicy = () -> {
            assertTrue(admission.active);
            order.add("policy-snapshot");
            return ALLOW_DECRYPT;
        };
        AesProviderEntryPort prohibitedLegacyEntry = new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Legacy provider entry must not carry this request");
            }

            @Override
            public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Callback operation must own complete decryption");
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

        AesGcmDecryptionPort realDecryption =
                new RestrictedLocalJcaAesGcmDecryptionAdapter(custody);
        AesGcmDecryptionPort observedDecryption =
                (keyHandle, scheme, nonce, canonicalAad, ciphertext, tag) -> {
                    assertTrue(admission.active);
                    assertEquals(HANDLE, keyHandle);
                    assertEquals(KmsEncryptionScheme.AES_256_GCM, scheme);
                    assertArrayEquals(envelope.nonce(), nonce);
                    assertArrayEquals(envelope.ciphertext(), ciphertext);
                    assertArrayEquals(envelope.tag(), tag);
                    assertArrayEquals(envelope.canonicalAad(), canonicalAad);
                    strictParseObserved = true;
                    providerAad = canonicalAad.clone();
                    order.add("strict-parse-and-canonical-aad");
                    providerCalls++;
                    byte[] plaintext = realDecryption.decrypt(
                            keyHandle, scheme, nonce, canonicalAad, ciphertext, tag);
                    order.add("provider-final-authenticated");
                    return plaintext;
                };
        useCase = new DecryptContentUseCase(
                orderedAdmission,
                observedDecryption,
                audit,
                keyHandle -> {
                    assertTrue(admission.active);
                    assertEquals(HANDLE, keyHandle);
                    assertEquals(releaseAuthorizations + 1, audit.readCommittedKeyUses().size());
                    releaseAuthorizations++;
                    order.add("response-release-authorized");
                });

        byte[] submitted = envelope.encode();
        request = new Request(
                CALLER,
                EVALUATION_ID,
                HANDLE,
                KmsEncryptionScheme.AES_256_GCM,
                submitted);
        Arrays.fill(submitted, (byte) 0x7f);
        byte[] accessorCopy = request.envelope();
        accessorCopy[0] ^= 0x01;
        assertArrayEquals(envelope.encode(), request.envelope());
        requestOwnershipValidated = true;
        Arrays.fill(accessorCopy, (byte) 0);
        order.clear();
        durability.observeOperation = true;
    }

    private void assertMagnonceUnchanged() {
        try {
            assertArrayEquals(magnnonceBefore, Files.readAllBytes(magnnonceSentinel));
            assertEquals(magnnonceIdentity, Files.readAttributes(
                    magnnonceSentinel,
                    BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS).fileKey());
            try (var entries = Files.list(magnnonceSentinel.getParent())) {
                assertEquals(List.of(magnnonceSentinel), entries.toList());
            }
        } catch (IOException failure) {
            throw new AssertionError("MAGNONCE sentinel inspection failed", failure);
        }
    }

    private static byte[] manualCanonicalAad(KeyHandle keyHandle, int ciphertextLength) {
        byte[] handle = keyHandle.token().getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(18 + handle.length)
                .put("MAGRAEAD".getBytes(StandardCharsets.US_ASCII))
                .put((byte) 1)
                .put((byte) 1)
                .putShort((short) 0)
                .putShort((short) handle.length)
                .put(handle)
                .putInt(ciphertextLength)
                .array();
    }

    private void assertInOrder(String... expected) {
        int previous = -1;
        for (String event : expected) {
            int current = order.indexOf(event);
            assertTrue(current > previous, () -> "Missing or unordered " + event + " in " + order);
            previous = current;
        }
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
        if (result != null) {
            Arrays.fill(result, (byte) 0);
        }
        if (providerAad != null) {
            Arrays.fill(providerAad, (byte) 0);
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

    private final class ObservingAuditDurability implements AuditOutboxDurability {
        private final AuditOutboxDurability delegate = new FileChannelAuditOutboxDurability();
        private boolean observeOperation;

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (observeOperation) {
                assertTrue(admission.active);
                order.add("terminal-audit-fsync");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }
}
