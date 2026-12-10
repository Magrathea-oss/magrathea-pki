package com.magrathea.trustengine.canonicaldecrypt;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.encryption.ActivePolicySnapshotPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmDecryptionPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmEncryptionResult;
import com.magrathea.trustengine.application.kms.encryption.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.encryption.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.encryption.DecryptContentUseCase;
import com.magrathea.trustengine.application.kms.encryption.DecryptContentUseCase.Request;
import com.magrathea.trustengine.application.kms.encryption.DecryptionAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.encryption.DecryptionFailedException;
import com.magrathea.trustengine.application.kms.encryption.DecryptionResponseReleasePort;
import com.magrathea.trustengine.application.kms.encryption.DecryptionTerminalAuditPort;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionClosedException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
import com.magrathea.trustengine.application.kms.encryption.LifecycleAdmittedAesProviderEntry;
import com.magrathea.trustengine.application.kms.encryption.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.encryption.AuditEnvelopeCodecAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmDecryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmEncryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalPolicyDenialAuditOutboxAdapter;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditOutcome;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** Real restricted-local validation driver; Cucumber glue only delegates to it. */
final class CanonicalDecryptionScenarioDriver implements AutoCloseable {
    private static final String CALLER = "data-service";
    private static final AuditEnvelopeCodecAdapter ENVELOPE_CODEC =
            new AuditEnvelopeCodecAdapter();
    private static final KeyHandle HANDLE = new KeyHandle("a2V5LWhhbmRsZS0wMDAwMQ");
    private static final KeyHandle OTHER_HANDLE =
            new KeyHandle("b3RoZXIta2V5LWhhbmRsZTAwMQ");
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
    private Path nonceAuthoritySentinel;
    private byte[] nonceAuthorityBefore;
    private Object nonceAuthorityIdentity;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalKeyAuditOutboxAdapter audit;
    private ObservingAdmission admission;
    private PolicyEnforcedAesOperationAdmissionUseCase orderedAdmission;
    private DecryptContentUseCase useCase;
    private Request request;
    private AuditEnvelope envelope;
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
        ProvisionalPlaintextBoundaryProbe.verifyContainedUntilFinalAuthentication(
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
        byte[] expectedAad = ENVELOPE_CODEC.canonicalAad(
                envelope.keyHandle(), envelope.ciphertext().length);
        assertArrayEquals(expectedAad, providerAad);
        assertArrayEquals(expectedAad, ENVELOPE_CODEC.canonicalAad(
                envelope.keyHandle(), envelope.ciphertext().length));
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
        assertNonceAuthorityUnchanged();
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
                ENVELOPE_CODEC.encode(envelope)));
        assertArrayEquals(expectedPlaintext, fresh);
        assertEquals(2, providerCalls);
        assertEquals(2, releaseAuthorizations);
        assertEquals(List.of(expectedEvent, expectedEvent), audit.readCommittedKeyUses());
        assertNonceAuthorityUnchanged();
        assertFalse(admission.active);
        Arrays.fill(fresh, (byte) 0);
        assertCoverageEvidence();
    }

    private void assertCoverageEvidence() {
        try {
            assertRealBoundaryEnvelope(new byte[0], sequence(12, 0x11), "empty");
            assertRealBoundaryEnvelope(sequence(1_048_576, 0x31), sequence(12, 0x41), "maximum");
            assertProviderApplicationFailures();
            assertTerminalFailureSemantics();
            assertLifecycleClosureDrainsDecrypt();
            assertNonceAuthorityUnchanged();
        } catch (Exception failure) {
            throw new AssertionError("REQ-KMS-ENCRYPTION-002 coverage probe failed", failure);
        }
    }

    private void assertRealBoundaryEnvelope(
            byte[] plaintext, byte[] nonce, String probeName) throws Exception {
        byte[] aad = ENVELOPE_CODEC.canonicalAad(HANDLE, plaintext.length);
        AesGcmEncryptionResult encrypted = new RestrictedLocalJcaAesGcmEncryptionAdapter(custody)
                .encrypt(
                        HANDLE,
                        KmsEncryptionScheme.AES_256_GCM,
                        nonce,
                        aad,
                        plaintext);
        AuditEnvelope boundaryEnvelope = new AuditEnvelope(
                HANDLE, nonce, encrypted.ciphertext(), encrypted.tag());
        Path auditDirectory = root.resolve(probeName + "-boundary-audit");
        RestrictedLocalKeyAuditOutboxAdapter boundaryAudit =
                new RestrictedLocalKeyAuditOutboxAdapter(
                        auditDirectory,
                        Clock.fixed(AUDITED_AT.plusSeconds(10), ZoneOffset.UTC),
                        new FileChannelAuditOutboxDurability());
        List<String> boundaryOrder = new ArrayList<>();
        AtomicInteger releases = new AtomicInteger();
        AesGcmDecryptionPort realProvider =
                new RestrictedLocalJcaAesGcmDecryptionAdapter(custody);
        DecryptContentUseCase boundaryUseCase = new DecryptContentUseCase(
                orderedAdmission,
                (keyHandle, scheme, exactNonce, canonicalAad, ciphertext, tag) -> {
                    byte[] authenticated = realProvider.decrypt(
                            keyHandle, scheme, exactNonce, canonicalAad, ciphertext, tag);
                    boundaryOrder.add("provider-final-authenticated");
                    return authenticated;
                },
                (callerIdentity, keyHandle, scheme) -> {
                    boundaryAudit.commitSuccessfulDecrypt(callerIdentity, keyHandle, scheme);
                    boundaryOrder.add("terminal-v4-audit-durable");
                },
                keyHandle -> {
                    assertEquals(1, boundaryAudit.readCommittedKeyUses().size());
                    releases.incrementAndGet();
                    boundaryOrder.add("response-release");
                }, ENVELOPE_CODEC);

        byte[] output = boundaryUseCase.execute(new Request(
                CALLER,
                EVALUATION_ID,
                HANDLE,
                KmsEncryptionScheme.AES_256_GCM,
                ENVELOPE_CODEC.encode(boundaryEnvelope)));
        boundaryOrder.add("caller-received-complete-plaintext");

        assertArrayEquals(plaintext, output);
        assertEquals(1, releases.get());
        assertEquals(
                List.of(
                        "provider-final-authenticated",
                        "terminal-v4-audit-durable",
                        "response-release",
                        "caller-received-complete-plaintext"),
                boundaryOrder);
        assertEquals(
                boundaryAudit.readCommittedKeyUses(),
                new RestrictedLocalKeyAuditOutboxAdapter(auditDirectory)
                        .readCommittedKeyUses());
        assertV4DecryptEvent(auditDirectory, AUDITED_AT.plusSeconds(10));
        assertFalse(admission.active);
        assertNonceAuthorityUnchanged();
        Arrays.fill(plaintext, (byte) 0);
        Arrays.fill(nonce, (byte) 0);
        Arrays.fill(aad, (byte) 0);
        Arrays.fill(output, (byte) 0);
    }

    private void assertProviderApplicationFailures() {
        AuditEnvelope faultEnvelope = syntheticEnvelope(3, 0x21);
        assertEnvelopeFailuresBeforeProvider(faultEnvelope);
        List<ProviderFailureMode> modes = List.of(
                ProviderFailureMode.NULL_RESULT,
                ProviderFailureMode.WRONG_LENGTH,
                ProviderFailureMode.TYPED_FAILURE,
                ProviderFailureMode.RUNTIME_FAILURE);
        for (ProviderFailureMode mode : modes) {
            ApplicationProbeFixture fixture = new ApplicationProbeFixture();
            AtomicInteger audits = new AtomicInteger();
            AtomicInteger releases = new AtomicInteger();
            AtomicReference<byte[]> providerOwned = new AtomicReference<>();
            AesGcmDecryptionPort provider = (keyHandle, scheme, nonce, aad, ciphertext, tag) -> {
                return switch (mode) {
                    case NULL_RESULT -> null;
                    case WRONG_LENGTH -> {
                        byte[] malformed = new byte[ciphertext.length + 1];
                        Arrays.fill(malformed, (byte) 0x5a);
                        providerOwned.set(malformed);
                        yield malformed;
                    }
                    case TYPED_FAILURE -> throw new DecryptionFailedException();
                    case RUNTIME_FAILURE ->
                            throw new IllegalStateException("PRIVATE_PROVIDER_DIAGNOSTIC");
                };
            };
            DecryptContentUseCase faultUseCase = fixture.useCase(
                    provider,
                    (callerIdentity, keyHandle, scheme) -> audits.incrementAndGet(),
                    keyHandle -> releases.incrementAndGet());

            DecryptionFailedException failure = assertThrows(
                    DecryptionFailedException.class,
                    () -> faultUseCase.execute(faultRequest(faultEnvelope)));
            assertSanitizedDecryptionFailure(failure);
            assertEquals(0, audits.get(), () -> "Unexpected audit for " + mode);
            assertEquals(0, releases.get(), () -> "Unexpected release for " + mode);
            assertEquals(1, fixture.leaseAdmissions.get());
            assertEquals(1, fixture.leaseReleases.get());
            assertFalse(fixture.active.get());
            if (providerOwned.get() != null) {
                assertAllZero(providerOwned.get());
            }
        }
        assertNonceAuthorityUnchanged();
    }

    private void assertEnvelopeFailuresBeforeProvider(AuditEnvelope faultEnvelope) {
        byte[] malformed = ENVELOPE_CODEC.encode(faultEnvelope);
        malformed[0] ^= 0x01;
        byte[] wrongHandle = ENVELOPE_CODEC.encode(new AuditEnvelope(
                OTHER_HANDLE,
                faultEnvelope.nonce(),
                faultEnvelope.ciphertext(),
                faultEnvelope.tag()));
        for (byte[] submitted : List.of(malformed, wrongHandle)) {
            ApplicationProbeFixture fixture = new ApplicationProbeFixture();
            AtomicInteger providerCalls = new AtomicInteger();
            AtomicInteger audits = new AtomicInteger();
            AtomicInteger releases = new AtomicInteger();
            DecryptContentUseCase parsingUseCase = fixture.useCase(
                    (keyHandle, scheme, nonce, aad, ciphertext, tag) -> {
                        providerCalls.incrementAndGet();
                        return new byte[ciphertext.length];
                    },
                    (callerIdentity, keyHandle, scheme) -> audits.incrementAndGet(),
                    keyHandle -> releases.incrementAndGet());

            DecryptionFailedException failure = assertThrows(
                    DecryptionFailedException.class,
                    () -> parsingUseCase.execute(new Request(
                            CALLER,
                            EVALUATION_ID,
                            HANDLE,
                            KmsEncryptionScheme.AES_256_GCM,
                            submitted)));
            assertSanitizedDecryptionFailure(failure);
            assertEquals(0, providerCalls.get());
            assertEquals(0, audits.get());
            assertEquals(0, releases.get());
            assertReleased(fixture);
            Arrays.fill(submitted, (byte) 0);
        }
    }

    private void assertTerminalFailureSemantics() throws Exception {
        AuditEnvelope faultEnvelope = syntheticEnvelope(3, 0x51);
        assertTerminalCommitFailure(faultEnvelope);
        assertTerminalForceUncertainty(faultEnvelope);
        assertResponseReleaseFailure(faultEnvelope);
        assertNonceAuthorityUnchanged();
    }

    private void assertTerminalCommitFailure(AuditEnvelope faultEnvelope) {
        ApplicationProbeFixture fixture = new ApplicationProbeFixture();
        AtomicReference<byte[]> providerOwned = new AtomicReference<>();
        AtomicInteger releases = new AtomicInteger();
        DecryptContentUseCase commitFailed = fixture.useCase(
                exactLengthProvider(providerOwned),
                (callerIdentity, keyHandle, scheme) -> {
                    throw new IllegalStateException("PRIVATE_AUDIT_COMMIT_DIAGNOSTIC");
                },
                keyHandle -> releases.incrementAndGet());

        DecryptionAuditCommitFailureException failure = assertThrows(
                DecryptionAuditCommitFailureException.class,
                () -> commitFailed.execute(faultRequest(faultEnvelope)));
        assertSanitizedAuditFailure(failure);
        assertEquals(0, releases.get());
        assertAllZero(providerOwned.get());
        assertReleased(fixture);
    }

    private void assertTerminalForceUncertainty(AuditEnvelope faultEnvelope)
            throws Exception {
        Path auditDirectory = root.resolve("force-uncertain-decrypt-audit");
        FailAfterForceAuditDurability durability = new FailAfterForceAuditDurability();
        RestrictedLocalKeyAuditOutboxAdapter forceUncertainAudit =
                new RestrictedLocalKeyAuditOutboxAdapter(
                        auditDirectory,
                        Clock.fixed(AUDITED_AT.plusSeconds(20), ZoneOffset.UTC),
                        durability);
        durability.failAfterNextForce = true;
        ApplicationProbeFixture fixture = new ApplicationProbeFixture();
        AtomicReference<byte[]> providerOwned = new AtomicReference<>();
        AtomicInteger releases = new AtomicInteger();
        DecryptContentUseCase forceUncertain = fixture.useCase(
                exactLengthProvider(providerOwned),
                forceUncertainAudit,
                keyHandle -> releases.incrementAndGet());

        DecryptionAuditCommitFailureException failure = assertThrows(
                DecryptionAuditCommitFailureException.class,
                () -> forceUncertain.execute(faultRequest(faultEnvelope)));
        assertSanitizedAuditFailure(failure);
        assertEquals(0, releases.get());
        assertAllZero(providerOwned.get());
        assertReleased(fixture);
        assertV4DecryptEvent(auditDirectory, AUDITED_AT.plusSeconds(20));
    }

    private void assertResponseReleaseFailure(AuditEnvelope faultEnvelope) throws Exception {
        Path auditDirectory = root.resolve("response-failed-decrypt-audit");
        RestrictedLocalKeyAuditOutboxAdapter durableAudit =
                new RestrictedLocalKeyAuditOutboxAdapter(
                        auditDirectory,
                        Clock.fixed(AUDITED_AT.plusSeconds(30), ZoneOffset.UTC),
                        new FileChannelAuditOutboxDurability());
        ApplicationProbeFixture fixture = new ApplicationProbeFixture();
        AtomicReference<byte[]> providerOwned = new AtomicReference<>();
        AtomicInteger releaseAttempts = new AtomicInteger();
        DecryptContentUseCase responseFailed = fixture.useCase(
                exactLengthProvider(providerOwned),
                durableAudit,
                keyHandle -> {
                    releaseAttempts.incrementAndGet();
                    throw new IllegalStateException("PRIVATE_RESPONSE_RELEASE_DIAGNOSTIC");
                });

        DecryptionFailedException failure = assertThrows(
                DecryptionFailedException.class,
                () -> responseFailed.execute(faultRequest(faultEnvelope)));
        assertSanitizedDecryptionFailure(failure);
        assertEquals(1, releaseAttempts.get());
        assertAllZero(providerOwned.get());
        assertReleased(fixture);
        assertV4DecryptEvent(auditDirectory, AUDITED_AT.plusSeconds(30));
    }

    private void assertLifecycleClosureDrainsDecrypt() throws Exception {
        AuditEnvelope lifecycleEnvelope = syntheticEnvelope(3, 0x71);
        ApplicationProbeFixture fixture = new ApplicationProbeFixture();
        CountDownLatch providerEntered = new CountDownLatch(1);
        CountDownLatch providerMayFinish = new CountDownLatch(1);
        CountDownLatch closureIntentCommitted = new CountDownLatch(1);
        AtomicInteger providerCalls = new AtomicInteger();
        AtomicInteger audits = new AtomicInteger();
        AtomicInteger releases = new AtomicInteger();
        DecryptContentUseCase drainingUseCase = fixture.useCase(
                (keyHandle, scheme, nonce, aad, ciphertext, tag) -> {
                    providerCalls.incrementAndGet();
                    providerEntered.countDown();
                    try {
                        if (!providerMayFinish.await(5, TimeUnit.SECONDS)) {
                            throw new AssertionError("Timed out waiting to finish admitted decrypt");
                        }
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw new AssertionError("Admitted decrypt provider was interrupted", interrupted);
                    }
                    return sequence(ciphertext.length, 0x13);
                },
                (callerIdentity, keyHandle, scheme) -> audits.incrementAndGet(),
                keyHandle -> releases.incrementAndGet());
        ExecutorService workers = Executors.newFixedThreadPool(2);
        try {
            Future<byte[]> decrypt = workers.submit(
                    () -> drainingUseCase.execute(faultRequest(lifecycleEnvelope)));
            assertTrue(providerEntered.await(5, TimeUnit.SECONDS));
            Future<?> closure = workers.submit(() -> fixture.coordinator
                    .commitIntentCloseAndDrain(HANDLE, closureIntentCommitted::countDown));
            assertTrue(closureIntentCommitted.await(5, TimeUnit.SECONDS));
            assertThrows(TimeoutException.class, () -> closure.get(100, TimeUnit.MILLISECONDS));

            providerMayFinish.countDown();
            byte[] completed = decrypt.get(5, TimeUnit.SECONDS);
            closure.get(5, TimeUnit.SECONDS);
            assertArrayEquals(sequence(3, 0x13), completed);
            assertEquals(1, audits.get());
            assertEquals(1, releases.get());
            assertReleased(fixture);
            Arrays.fill(completed, (byte) 0);

            int custodyCallsBeforeDeniedAdmission = fixture.custodyCalls.get();
            KeyUseAdmissionClosedException denied = assertThrows(
                    KeyUseAdmissionClosedException.class,
                    () -> drainingUseCase.execute(faultRequest(lifecycleEnvelope)));
            assertEquals(HANDLE, denied.keyHandle());
            assertEquals(custodyCallsBeforeDeniedAdmission, fixture.custodyCalls.get());
            assertEquals(1, providerCalls.get());
        } finally {
            providerMayFinish.countDown();
            workers.shutdownNow();
            assertTrue(workers.awaitTermination(5, TimeUnit.SECONDS));
        }
        assertNonceAuthorityUnchanged();
    }

    private AesGcmDecryptionPort exactLengthProvider(AtomicReference<byte[]> providerOwned) {
        return (keyHandle, scheme, nonce, aad, ciphertext, tag) -> {
            byte[] plaintext = sequence(ciphertext.length, 0x22);
            providerOwned.set(plaintext);
            return plaintext;
        };
    }

    private static Request faultRequest(AuditEnvelope envelope) {
        return new Request(
                CALLER,
                EVALUATION_ID,
                HANDLE,
                KmsEncryptionScheme.AES_256_GCM,
                ENVELOPE_CODEC.encode(envelope));
    }

    private static AuditEnvelope syntheticEnvelope(int ciphertextLength, int start) {
        return new AuditEnvelope(
                HANDLE,
                sequence(12, start),
                sequence(ciphertextLength, start + 16),
                sequence(16, start + 32));
    }

    private static void assertSanitizedDecryptionFailure(DecryptionFailedException failure) {
        assertEquals(DecryptionFailedException.CODE, failure.code());
        assertEquals(null, failure.getMessage());
        assertEquals(null, failure.getCause());
    }

    private static void assertSanitizedAuditFailure(
            DecryptionAuditCommitFailureException failure) {
        assertEquals(DecryptionAuditCommitFailureException.CODE, failure.code());
        assertEquals("Decryption audit commitment failed", failure.getMessage());
        assertEquals(null, failure.getCause());
    }

    private static void assertReleased(ApplicationProbeFixture fixture) {
        assertEquals(1, fixture.leaseAdmissions.get());
        assertEquals(1, fixture.leaseReleases.get());
        assertFalse(fixture.active.get());
    }

    private static void assertAllZero(byte[] value) {
        assertNotNull(value);
        for (byte current : value) {
            assertEquals(0, current);
        }
    }

    private void assertV4DecryptEvent(Path auditDirectory, Instant timestamp)
            throws IOException {
        AesKeyUseAuditEvent expected = new AesKeyUseAuditEvent(
                HANDLE,
                CALLER,
                PolicyOperation.DECRYPT,
                KmsEncryptionScheme.AES_256_GCM,
                timestamp);
        RestrictedLocalKeyAuditOutboxAdapter reopened =
                new RestrictedLocalKeyAuditOutboxAdapter(auditDirectory);
        List<AesKeyUseAuditEvent> committed = reopened.readCommittedKeyUses();
        assertEquals(List.of(expected), committed);
        assertEquals(AesKeyUseAuditEventType.KEY_USED_FOR_DECRYPT, committed.getFirst().type());
        assertEquals(AesKeyUseAuditOutcome.SUCCESS, committed.getFirst().outcome());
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

        byte[] aad = ENVELOPE_CODEC.canonicalAad(HANDLE, expectedPlaintext.length);
        AesGcmEncryptionResult encrypted = new RestrictedLocalJcaAesGcmEncryptionAdapter(custody)
                .encrypt(
                        HANDLE,
                        KmsEncryptionScheme.AES_256_GCM,
                        NONCE,
                        aad,
                        expectedPlaintext);
        envelope = new AuditEnvelope(
                HANDLE, NONCE, encrypted.ciphertext(), encrypted.tag());
        assertArrayEquals(aad, ENVELOPE_CODEC.canonicalAad(
                envelope.keyHandle(), envelope.ciphertext().length));
        Arrays.fill(aad, (byte) 0);

        Path nonceAuthorityDirectory = Files.createDirectory(
                root.resolve("nonce-authority-v1"),
                PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwx------")));
        nonceAuthoritySentinel = Files.write(
                nonceAuthorityDirectory.resolve("decrypt-must-not-touch.authority"),
                "NONCE-AUTHORITY-SENTINEL".getBytes(StandardCharsets.US_ASCII));
        Files.setPosixFilePermissions(
                nonceAuthoritySentinel, PosixFilePermissions.fromString("rw-------"));
        nonceAuthorityBefore = Files.readAllBytes(nonceAuthoritySentinel);
        nonceAuthorityIdentity = Files.readAttributes(
                nonceAuthoritySentinel,
                BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS).fileKey();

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
        orderedAdmission = new PolicyEnforcedAesOperationAdmissionUseCase(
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
                    assertArrayEquals(
                            ENVELOPE_CODEC.canonicalAad(
                                    envelope.keyHandle(), envelope.ciphertext().length), canonicalAad);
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
                }, ENVELOPE_CODEC);

        byte[] submitted = ENVELOPE_CODEC.encode(envelope);
        request = new Request(
                CALLER,
                EVALUATION_ID,
                HANDLE,
                KmsEncryptionScheme.AES_256_GCM,
                submitted);
        Arrays.fill(submitted, (byte) 0x7f);
        byte[] accessorCopy = request.envelope();
        accessorCopy[0] ^= 0x01;
        assertArrayEquals(ENVELOPE_CODEC.encode(envelope), request.envelope());
        requestOwnershipValidated = true;
        Arrays.fill(accessorCopy, (byte) 0);
        order.clear();
        durability.observeOperation = true;
    }

    private void assertNonceAuthorityUnchanged() {
        try {
            assertArrayEquals(
                    nonceAuthorityBefore, Files.readAllBytes(nonceAuthoritySentinel));
            assertEquals(nonceAuthorityIdentity, Files.readAttributes(
                    nonceAuthoritySentinel,
                    BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS).fileKey());
            try (var entries = Files.list(nonceAuthoritySentinel.getParent())) {
                assertEquals(List.of(nonceAuthoritySentinel), entries.toList());
            }
        } catch (IOException failure) {
            throw new AssertionError("Nonce Authority sentinel inspection failed", failure);
        }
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

    private enum ProviderFailureMode {
        NULL_RESULT,
        WRONG_LENGTH,
        TYPED_FAILURE,
        RUNTIME_FAILURE
    }

    private final class ApplicationProbeFixture {
        private final InProcessKeyUseAdmissionCoordinator coordinator =
                new InProcessKeyUseAdmissionCoordinator();
        private final AtomicBoolean active = new AtomicBoolean();
        private final AtomicInteger custodyCalls = new AtomicInteger();
        private final AtomicInteger leaseAdmissions = new AtomicInteger();
        private final AtomicInteger leaseReleases = new AtomicInteger();
        private final PolicyEnforcedAesOperationAdmissionUseCase probeAdmission;

        private ApplicationProbeFixture() {
            KeyMetadata metadata = new KeyMetadata(
                    KmsKeyAlgorithm.AES_256,
                    Set.of(KmsKeyUsage.DECRYPT),
                    "canonical-decryption-probe",
                    KeyLifecycleState.ENABLED,
                    KeyOrigin.GENERATED,
                    CREATED_AT);
            RecoverableKeyCustodyPort probeCustody = new RecoverableKeyCustodyPort() {
                @Override
                public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                    custodyCalls.incrementAndGet();
                    return new RecoveredCustodiedKey(keyHandle, new byte[0], metadata);
                }

                @Override
                public List<RecoveredCustodiedKey> recoverAllCommitted() {
                    return List.of();
                }
            };
            AesOperationAuthorizationPort probeAuthorization = new AesOperationAuthorizationPort() {
                @Override
                public void authorizeEncrypt(
                        String callerIdentity,
                        KeyHandle keyHandle,
                        KmsEncryptionScheme encryptionScheme) {
                    throw new AssertionError("Encryption is outside the decryption probe");
                }

                @Override
                public void authorizeDecrypt(
                        String callerIdentity,
                        KeyHandle keyHandle,
                        KmsEncryptionScheme encryptionScheme) {
                    assertEquals(CALLER, callerIdentity);
                    assertEquals(HANDLE, keyHandle);
                    assertEquals(KmsEncryptionScheme.AES_256_GCM, encryptionScheme);
                }
            };
            KeyUseAdmissionPort observedAdmission = new KeyUseAdmissionPort() {
                @Override
                public Admission admitCryptographicUse(KeyHandle keyHandle) {
                    Admission lease = coordinator.admitCryptographicUse(keyHandle);
                    leaseAdmissions.incrementAndGet();
                    active.set(true);
                    return () -> {
                        active.set(false);
                        lease.close();
                        leaseReleases.incrementAndGet();
                    };
                }

                @Override
                public void commitIntentCloseAndDrain(
                        KeyHandle keyHandle, Runnable durableIntentCommit) {
                    coordinator.commitIntentCloseAndDrain(keyHandle, durableIntentCommit);
                }
            };
            AesProviderEntryPort prohibitedLegacyEntry = new AesProviderEntryPort() {
                @Override
                public void enterEncrypt(
                        KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                    throw new AssertionError("Legacy provider entry is prohibited");
                }

                @Override
                public void enterDecrypt(
                        KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                    throw new AssertionError("Callback must own decryption");
                }
            };
            probeAdmission = new PolicyEnforcedAesOperationAdmissionUseCase(
                    probeAuthorization,
                    probeCustody,
                    () -> ALLOW_DECRYPT,
                    new RestrictedLocalPolicyDenialAuditOutboxAdapter(
                            root.resolve("probe-policy-denials-" + System.identityHashCode(this))),
                    new LifecycleAdmittedAesProviderEntry(
                            observedAdmission, prohibitedLegacyEntry),
                    Clock.fixed(AUDITED_AT, ZoneOffset.UTC));
        }

        private DecryptContentUseCase useCase(
                AesGcmDecryptionPort provider,
                DecryptionTerminalAuditPort terminalAudit,
                DecryptionResponseReleasePort responseRelease) {
            return new DecryptContentUseCase(
                    probeAdmission, provider, terminalAudit, responseRelease, ENVELOPE_CODEC);
        }
    }

    private static final class FailAfterForceAuditDurability
            implements AuditOutboxDurability {
        private final AuditOutboxDurability delegate = new FileChannelAuditOutboxDurability();
        private boolean failAfterNextForce;

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (failAfterNextForce) {
                failAfterNextForce = false;
                throw new IOException("Injected post-force acknowledgement failure");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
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
