package com.magrathea.trustengine.canonicalencryption;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.encryption.ActivePolicySnapshotPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmEncryptionPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmEncryptionResult;
import com.magrathea.trustengine.application.kms.encryption.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.encryption.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.encryption.DurableNonceEncryptionProviderEntry;
import com.magrathea.trustengine.application.kms.encryption.EncryptContentUseCase;
import com.magrathea.trustengine.application.kms.encryption.EncryptContentUseCase.Request;
import com.magrathea.trustengine.application.kms.encryption.EncryptionAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.encryption.EncryptionPlaintextBoundaryException;
import com.magrathea.trustengine.application.kms.encryption.EncryptionProviderFailureException;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
import com.magrathea.trustengine.application.kms.encryption.NonceAwareEncryptionProviderEntryPort;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.encryption.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.encryption.CanonicalEncryptionSecurityRegressionProbe;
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
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalEncryptionAcceptanceProbe;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmEncryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.nonce.RestrictedLocalNonceAuthorityAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalPolicyDenialAuditOutboxAdapter;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditOutcome;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.AuditEnvelope;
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
import java.util.UUID;

/** Real restricted-local scenario validation adapter; Cucumber glue only delegates to it. */
final class CanonicalEncryptionScenarioDriver implements AutoCloseable {
    private static final String CALLER = "data-service";
    private static final KeyHandle HANDLE = new KeyHandle("a2V5LWhhbmRsZS0wMDAwMQ");
    private static final byte[] SECRET = sequence(32, 0x21);
    private static final byte[] FIXED_FIELD = sequence(8, 0x51);
    private static final Instant CREATED_AT = Instant.parse("2026-07-19T10:00:00Z");
    private static final Instant AUDITED_AT = Instant.parse("2026-07-19T10:01:00Z");
    private static final PolicyEvaluationId EVALUATION_ID =
            new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwMg");
    private static final PolicyEvaluationId OVERSIZED_EVALUATION_ID =
            new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwMw");
    private static final PolicySnapshot ALLOW_ENCRYPT = new PolicySnapshot(
            new PolicyId("cG9saWN5LTAwMDAwMDAwMQ"),
            new PolicyVersion(1),
            List.of(new PolicyRule(
                    new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwMg"),
                    PolicyEffect.ALLOW,
                    PolicyOperation.ENCRYPT)));

    private final List<String> order = new ArrayList<>();
    private Path root;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalNonceAuthorityAdapter realAuthority;
    private RestrictedLocalKeyAuditOutboxAdapter realAudit;
    private ObservingAdmission admission;
    private PolicyEnforcedAesOperationAdmissionUseCase orderedAdmission;
    private NonceAuthorityPort observedAuthority;
    private AesGcmEncryptionPort observedEncryption;
    private EncryptContentUseCase useCase;
    private byte[] plaintext;
    private byte[] encoded;
    private byte[] providerAad;
    private byte[] providerNonce;
    private int authorizationCalls;
    private int custodyReads;
    private int reservationCalls;
    private int providerCalls;
    private int responseReleases;
    private boolean authorized;
    private boolean policyAllows;
    private boolean handleContract;
    private boolean noCallerAad;

    void authorizeEnabledEncrypt() {
        authorized = true;
    }

    void allowConfiguredPolicy() {
        policyAllows = true;
    }

    void assertHandleContract() {
        byte[] exact = HANDLE.token().getBytes(StandardCharsets.UTF_8);
        assertTrue(exact.length >= 1 && exact.length <= 255);
        assertArrayEquals(exact, new String(exact, StandardCharsets.UTF_8)
                .getBytes(StandardCharsets.UTF_8));
        handleContract = true;
    }

    void assertNoHandleTransformation() {
        assertTrue(handleContract);
        assertEquals("a2V5LWhhbmRsZS0wMDAwMQ", HANDLE.token());
        assertArrayEquals(
                HANDLE.token().getBytes(StandardCharsets.UTF_8),
                new KeyHandle(HANDLE.token()).token().getBytes(StandardCharsets.UTF_8));
    }

    void noCallerAad() {
        noCallerAad = true;
    }

    void supplyPlaintext(String description, int length) {
        plaintext = switch (description) {
            case "empty plaintext" -> new byte[0];
            case "UTF-8 bytes hello-world" -> "hello-world".getBytes(StandardCharsets.UTF_8);
            case "maximum admitted input" -> sequence(length, 0x31);
            default -> throw new AssertionError("Unexpected plaintext description: " + description);
        };
        assertEquals(length, plaintext.length);
    }

    void encrypt() throws Exception {
        assertTrue(authorized && policyAllows && handleContract && noCallerAad);
        assertNotNull(plaintext);
        initializeRealComposition();
        encoded = useCase.execute(new Request(
                CALLER,
                EVALUATION_ID,
                HANDLE,
                KmsEncryptionScheme.AES_256_GCM,
                plaintext));
    }

    void assertProviderShape() {
        AuditEnvelope envelope = envelope();
        assertEquals(12, envelope.nonce().length);
        assertEquals(16, envelope.tag().length);
        assertArrayEquals(providerNonce, envelope.nonce());
        assertEquals(1, providerCalls);
    }

    void assertExactFraming() {
        AuditEnvelope envelope = envelope();
        byte[] handle = HANDLE.token().getBytes(StandardCharsets.UTF_8);
        ByteBuffer exact = ByteBuffer.wrap(encoded);
        byte[] magic = new byte[8];
        exact.get(magic);
        assertArrayEquals("MAGRAEAD".getBytes(StandardCharsets.US_ASCII), magic);
        assertEquals(1, Byte.toUnsignedInt(exact.get()));
        assertEquals(1, Byte.toUnsignedInt(exact.get()));
        assertEquals(0, Short.toUnsignedInt(exact.getShort()));
        assertEquals(handle.length, Short.toUnsignedInt(exact.getShort()));
        byte[] encodedHandle = new byte[handle.length];
        exact.get(encodedHandle);
        assertArrayEquals(handle, encodedHandle);
        byte[] nonce = new byte[12];
        exact.get(nonce);
        assertArrayEquals(envelope.nonce(), nonce);
        assertEquals(plaintext.length, Integer.toUnsignedLong(exact.getInt()));
        byte[] ciphertext = new byte[plaintext.length];
        exact.get(ciphertext);
        assertArrayEquals(envelope.ciphertext(), ciphertext);
        byte[] tag = new byte[16];
        exact.get(tag);
        assertArrayEquals(envelope.tag(), tag);
        assertFalse(exact.hasRemaining());
    }

    void assertCiphertextLength() {
        assertEquals(plaintext.length, envelope().ciphertext().length);
    }

    void assertEnvelopeBound() {
        assertTrue(encoded.length <= 1_048_877);
    }

    void assertCanonicalAad() {
        byte[] expected = manualCanonicalAad(HANDLE, plaintext.length);
        assertArrayEquals(expected, providerAad);
        assertArrayEquals(expected, envelope().canonicalAad());
        byte[] independentlyRecovered = RestrictedLocalEncryptionAcceptanceProbe
                .authenticateAndDecrypt(
                        SECRET,
                        envelope().nonce(),
                        expected,
                        envelope().ciphertext(),
                        envelope().tag());
        assertArrayEquals(plaintext, independentlyRecovered);
        Arrays.fill(independentlyRecovered, (byte) 0);
    }

    void assertNonceAndCallerAadExcluded() {
        byte[] expected = manualCanonicalAad(HANDLE, plaintext.length);
        assertEquals(18 + HANDLE.token().getBytes(StandardCharsets.UTF_8).length, expected.length);
        assertFalse(contains(expected, envelope().nonce()));
        assertTrue(noCallerAad);
    }

    void assertNoSecretReturned() {
        assertFalse(contains(encoded, SECRET));
        assertEquals(AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT,
                realAudit.readCommittedKeyUses().getFirst().type());
        assertEquals(AesKeyUseAuditOutcome.SUCCESS,
                realAudit.readCommittedKeyUses().getFirst().outcome());
    }

    void assertOversizedRejectedWithoutEffects() {
        int beforeAuthorization = authorizationCalls;
        int beforeCustody = custodyReads;
        int beforeReservations = reservationCalls;
        int beforeProvider = providerCalls;
        int beforeAudit = realAudit.readCommittedKeyUses().size();
        int beforeRelease = responseReleases;
        List<String> beforeOrder = List.copyOf(order);

        EncryptionPlaintextBoundaryException rejected = assertThrows(
                EncryptionPlaintextBoundaryException.class,
                () -> useCase.execute(new Request(
                        CALLER,
                        OVERSIZED_EVALUATION_ID,
                        HANDLE,
                        KmsEncryptionScheme.AES_256_GCM,
                        new byte[1_048_577])));
        assertEquals("ENCRYPTION_PLAINTEXT_OUT_OF_BOUNDS", rejected.code());
        assertEquals(beforeAuthorization, authorizationCalls);
        assertEquals(beforeCustody, custodyReads);
        assertEquals(beforeReservations, reservationCalls);
        assertEquals(beforeProvider, providerCalls);
        assertEquals(beforeAudit, realAudit.readCommittedKeyUses().size());
        assertEquals(beforeRelease, responseReleases);
        assertEquals(beforeOrder, order);
    }

    void assertDurableOrderAndLease() {
        assertInOrder(
                "authorization",
                "lease-admitted",
                "custody-recovered",
                "policy-snapshot",
                "reservation-directory-fsync",
                "provider-complete",
                "terminal-audit-fsync",
                "response-release",
                "lease-released");
        assertFalse(admission.active);
        assertEquals(1, reservationCalls);
        assertEquals(1, responseReleases);
    }

    void assertCorrectedSecurityBoundaries() throws Exception {
        if (plaintext.length != 0) {
            return;
        }
        CanonicalEncryptionSecurityRegressionProbe.verifyCorrectedBoundaries(
                root, custody, realAudit, HANDLE);

        int providerBefore = providerCalls;
        int reservationBefore = reservationCalls;
        int releaseBefore = responseReleases;
        FailingAuditDurability failureBoundary = new FailingAuditDurability();
        Path failedAuditDirectory = root.resolve("force-failed-terminal-audit");
        RestrictedLocalKeyAuditOutboxAdapter forceFailedAudit =
                new RestrictedLocalKeyAuditOutboxAdapter(
                        failedAuditDirectory,
                        Clock.fixed(AUDITED_AT.plusSeconds(1), ZoneOffset.UTC),
                        failureBoundary);
        failureBoundary.failNextForce = true;
        EncryptContentUseCase forceFailedUseCase = new EncryptContentUseCase(
                orderedAdmission,
                observedAuthority,
                observedEncryption,
                forceFailedAudit,
                keyHandle -> responseReleases++);
        assertThrows(
                EncryptionAuditCommitFailureException.class,
                () -> forceFailedUseCase.execute(new Request(
                        CALLER,
                        EVALUATION_ID,
                        HANDLE,
                        KmsEncryptionScheme.AES_256_GCM,
                        "burned-nonce".getBytes(StandardCharsets.UTF_8))));
        assertEquals(providerBefore + 1, providerCalls);
        assertEquals(reservationBefore + 1, reservationCalls);
        assertEquals(releaseBefore, responseReleases);
        RestrictedLocalKeyAuditOutboxAdapter reopenedUnacknowledged =
                new RestrictedLocalKeyAuditOutboxAdapter(failedAuditDirectory);
        assertEquals(1, reopenedUnacknowledged.readCommittedKeyUses().size());
        assertFalse(admission.active);
        assertSoleAuthorityCounter(2);
        assertMalformedProviderResultsWithheld();
    }

    private void assertMalformedProviderResultsWithheld() throws Exception {
        byte[] faultPlaintext = "provider-shape".getBytes(StandardCharsets.UTF_8);
        int reservationsBefore = reservationCalls;
        int providersBefore = providerCalls;
        int auditsBefore = realAudit.readCommittedKeyUses().size();
        int releasesBefore = responseReleases;
        int[] malformedProviderCalls = {0};

        EncryptionProviderFailureException malformedNonce = assertThrows(
                EncryptionProviderFailureException.class,
                () -> faultUseCase(
                        authorityReturningNonceLength(11),
                        (keyHandle, scheme, nonce, aad, input) -> {
                            throw new AssertionError("Malformed nonce must prevent provider entry");
                        }).execute(faultRequest(faultPlaintext)));
        assertEquals(EncryptionProviderFailureException.CODE, malformedNonce.code());

        EncryptionProviderFailureException malformedCiphertext = assertThrows(
                EncryptionProviderFailureException.class,
                () -> faultUseCase(
                        observedAuthority,
                        (keyHandle, scheme, nonce, aad, input) -> {
                            malformedProviderCalls[0]++;
                            return new AesGcmEncryptionResult(
                                    new byte[input.length + 1], new byte[16]);
                        }).execute(faultRequest(faultPlaintext)));
        assertEquals(EncryptionProviderFailureException.CODE, malformedCiphertext.code());

        EncryptionProviderFailureException malformedTag = assertThrows(
                EncryptionProviderFailureException.class,
                () -> faultUseCase(
                        observedAuthority,
                        (keyHandle, scheme, nonce, aad, input) -> {
                            malformedProviderCalls[0]++;
                            return new AesGcmEncryptionResult(
                                    new byte[input.length], new byte[15]);
                        }).execute(faultRequest(faultPlaintext)));
        assertEquals(EncryptionProviderFailureException.CODE, malformedTag.code());

        assertEquals(2, malformedProviderCalls[0]);
        assertEquals(reservationsBefore + 3, reservationCalls);
        assertEquals(providersBefore, providerCalls);
        assertEquals(auditsBefore, realAudit.readCommittedKeyUses().size());
        assertEquals(releasesBefore, responseReleases);
        assertFalse(admission.active);
        assertSoleAuthorityCounter(5);
        Arrays.fill(faultPlaintext, (byte) 0);
    }

    private EncryptContentUseCase faultUseCase(
            NonceAuthorityPort authority, AesGcmEncryptionPort provider) {
        return new EncryptContentUseCase(
                orderedAdmission,
                authority,
                provider,
                (callerIdentity, keyHandle, scheme) -> {
                    throw new AssertionError("Malformed provider output must prevent terminal audit");
                },
                keyHandle -> {
                    throw new AssertionError("Malformed provider output must prevent release");
                });
    }

    private static Request faultRequest(byte[] plaintext) {
        return new Request(
                CALLER,
                EVALUATION_ID,
                HANDLE,
                KmsEncryptionScheme.AES_256_GCM,
                plaintext);
    }

    private NonceAuthorityPort authorityReturningNonceLength(int nonceLength) {
        return new NonceAuthorityPort() {
            @Override
            public void initialize(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                observedAuthority.initialize(keyHandle, custodyContext);
            }

            @Override
            public Reservation reserve(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                Reservation durable = observedAuthority.reserve(keyHandle, custodyContext);
                return new Reservation(
                        durable.selectedCounter(), Arrays.copyOf(durable.nonce(), nonceLength));
            }

            @Override
            public AuthorityStatus recover(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                return observedAuthority.recover(keyHandle, custodyContext);
            }

            @Override
            public AuthorityStatus recoverLifecycleClosure(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                return observedAuthority.recoverLifecycleClosure(keyHandle, custodyContext);
            }

            @Override
            public void close(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                observedAuthority.close(keyHandle, custodyContext);
            }
        };
    }

    private void assertSoleAuthorityCounter(long counter) throws IOException {
        try (var paths = Files.walk(root.resolve("magnonce"))) {
            List<String> authorities = paths
                    .filter(Files::isRegularFile)
                    .map(path -> path.getFileName().toString())
                    .filter(name -> name.endsWith(".authority"))
                    .toList();
            assertEquals(1, authorities.size());
            String expectedCounter = "-OPEN-%010d-".formatted(counter);
            assertTrue(authorities.getFirst().contains(expectedCounter),
                    () -> "burned successor was not preserved: " + authorities);
        }
    }

    private void initializeRealComposition() throws Exception {
        root = Files.createTempDirectory("magrathea-canonical-encryption-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"));
        String owner = Files.getOwner(root, LinkOption.NOFOLLOW_LINKS).getName();

        Path custodyDirectory = root.resolve("custody");
        PlainFileKeyStoreConfiguration custodyConfiguration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                owner);
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                custodyConfiguration, () -> HANDLE.token());
        KeyMetadata pending = new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(KmsKeyUsage.ENCRYPT),
                "canonical-encryption-key",
                KeyLifecycleState.PENDING_AUDIT,
                KeyOrigin.GENERATED,
                CREATED_AT);
        CustodiedKey stored = custody.storeRawSecretForAcceptance(
                pending, SECRET, FIXED_FIELD, 0L);
        assertEquals(HANDLE, stored.keyHandle());
        custody.commitMetadataTransition(HANDLE, pending.completeAuditBackedActivation());
        RecoveredCustodiedKey committed = custody.recoverCommitted(HANDLE);
        assertEquals(KeyLifecycleState.ENABLED, committed.metadata().state());

        Path nonceRoot = root.resolve("magnonce");
        Files.createDirectory(
                nonceRoot,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        LinuxRenameat2NonceTransitionDurability nativeRename =
                new LinuxRenameat2NonceTransitionDurability();
        ObservingMagnonceDurability nonceDurability =
                new ObservingMagnonceDurability(nativeRename);
        NonceStorageQualification qualification =
                NonceStorageQualification.fromExternalGovernedAttestation(
                        attestation(nonceRoot, nonceDurability), nonceDurability);
        realAuthority = new RestrictedLocalNonceAuthorityAdapter(
                nonceRoot,
                new KmsOsAccountIdentity(owner),
                nonceDurability,
                qualification,
                UUID::randomUUID,
                16);
        RecoveredSecretCustodyContext context = committed.secretCustodyContext().orElseThrow();
        realAuthority.initialize(HANDLE, context);

        ObservingAuditDurability auditDurability = new ObservingAuditDurability();
        realAudit = new RestrictedLocalKeyAuditOutboxAdapter(
                root.resolve("terminal-audit"),
                Clock.fixed(AUDITED_AT, ZoneOffset.UTC),
                auditDurability);
        RestrictedLocalPolicyDenialAuditOutboxAdapter policyDenials =
                new RestrictedLocalPolicyDenialAuditOutboxAdapter(root.resolve("policy-denials"));

        order.clear();
        nonceDurability.observeOperation = true;
        auditDurability.observeOperation = true;
        admission = new ObservingAdmission();
        RecoverableKeyCustodyPort observedCustody = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                assertTrue(admission.active);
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
                assertEquals(CALLER, callerIdentity);
                assertEquals(HANDLE, keyHandle);
                assertEquals(KmsEncryptionScheme.AES_256_GCM, encryptionScheme);
                authorizationCalls++;
                order.add("authorization");
            }

            @Override
            public void authorizeDecrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Decryption is outside REQ-KMS-ENCRYPTION-001");
            }
        };
        ActivePolicySnapshotPort activePolicy = () -> {
            assertTrue(admission.active);
            order.add("policy-snapshot");
            return ALLOW_ENCRYPT;
        };
        NonceAwareEncryptionProviderEntryPort legacyEncryptionEntry =
                (keyHandle, scheme, nonce) -> {
                    throw new AssertionError("Legacy provider-entry API must not carry this request");
                };
        AesProviderEntryPort legacyDecryptionEntry = new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Legacy provider-entry API must not carry this request");
            }

            @Override
            public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Decryption is outside REQ-KMS-ENCRYPTION-001");
            }
        };
        DurableNonceEncryptionProviderEntry lifecycleBoundary =
                new DurableNonceEncryptionProviderEntry(
                        admission,
                        observedCustody,
                        realAuthority,
                        legacyEncryptionEntry,
                        legacyDecryptionEntry);
        orderedAdmission = new PolicyEnforcedAesOperationAdmissionUseCase(
                        authorization,
                        observedCustody,
                        activePolicy,
                        policyDenials,
                        lifecycleBoundary,
                        Clock.fixed(AUDITED_AT, ZoneOffset.UTC));

        AesGcmEncryptionPort realEncryption =
                new RestrictedLocalJcaAesGcmEncryptionAdapter(custody);
        observedEncryption = (keyHandle, scheme, nonce, aad, input) -> {
            assertTrue(admission.active);
            providerCalls++;
            providerNonce = nonce.clone();
            providerAad = aad.clone();
            var result = realEncryption.encrypt(keyHandle, scheme, nonce, aad, input);
            order.add("provider-complete");
            return result;
        };
        observedAuthority = new NonceAuthorityPort() {
                    @Override
                    public void initialize(
                            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                        realAuthority.initialize(keyHandle, custodyContext);
                    }

                    @Override
                    public Reservation reserve(
                            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                        assertTrue(admission.active);
                        reservationCalls++;
                        return realAuthority.reserve(keyHandle, custodyContext);
                    }

                    @Override
                    public AuthorityStatus recover(
                            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                        return realAuthority.recover(keyHandle, custodyContext);
                    }

                    @Override
                    public AuthorityStatus recoverLifecycleClosure(
                            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                        return realAuthority.recoverLifecycleClosure(keyHandle, custodyContext);
                    }

                    @Override
                    public void close(
                            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                        realAuthority.close(keyHandle, custodyContext);
                    }
                };
        useCase = new EncryptContentUseCase(
                orderedAdmission,
                observedAuthority,
                observedEncryption,
                (callerIdentity, keyHandle, scheme) -> {
                    assertTrue(admission.active);
                    realAudit.commitSuccessfulEncrypt(callerIdentity, keyHandle, scheme);
                },
                keyHandle -> {
                    assertTrue(admission.active);
                    assertEquals(1, realAudit.readCommittedKeyUses().size());
                    responseReleases++;
                    order.add("response-release");
                });
    }

    private AuditEnvelope envelope() {
        return AuditEnvelope.parse(encoded);
    }

    private static byte[] manualCanonicalAad(KeyHandle keyHandle, int length) {
        byte[] handle = keyHandle.token().getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(18 + handle.length)
                .put("MAGRAEAD".getBytes(StandardCharsets.US_ASCII))
                .put((byte) 1)
                .put((byte) 1)
                .putShort((short) 0)
                .putShort((short) handle.length)
                .put(handle)
                .putInt(length)
                .array();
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

    private void assertInOrder(String... expected) {
        int previous = -1;
        for (String event : expected) {
            int current = order.indexOf(event);
            assertTrue(current > previous, () -> "Missing or unordered " + event + " in " + order);
            previous = current;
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
                "TEST-ONLY canonical encryption restricted-local fixture",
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

    private final class ObservingMagnonceDurability implements NonceTransitionDurability {
        private final NonceTransitionDurability delegate;
        private boolean observeOperation;

        private ObservingMagnonceDurability(NonceTransitionDurability delegate) {
            this.delegate = delegate;
        }

        @Override
        public void writeAndForce(
                Path path,
                byte[] bytes,
                Set<java.nio.file.attribute.PosixFilePermission> permissions) throws IOException {
            delegate.writeAndForce(path, bytes, permissions);
        }

        @Override
        public void renameNoReplace(Path source, Path target) throws IOException {
            delegate.renameNoReplace(source, target);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
            if (observeOperation && directory.getParent() != null
                    && directory.getParent().getFileName().toString().equals("magnonce")) {
                assertTrue(admission.active);
                order.add("reservation-directory-fsync");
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

    private static final class FailingAuditDurability implements AuditOutboxDurability {
        private final AuditOutboxDurability delegate = new FileChannelAuditOutboxDurability();
        private boolean failNextForce;

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            if (failNextForce) {
                failNextForce = false;
                throw new IOException("Injected canonical v4 force acknowledgement failure");
            }
            delegate.forceFile(channel);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private final class ObservingAuditDurability implements AuditOutboxDurability {
        private final AuditOutboxDurability delegate =
                new FileChannelAuditOutboxDurability();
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
