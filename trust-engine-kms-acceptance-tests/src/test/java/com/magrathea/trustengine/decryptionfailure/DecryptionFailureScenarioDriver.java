package com.magrathea.trustengine.decryptionfailure;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.encryption.AesGcmDecryptionPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmEncryptionResult;
import com.magrathea.trustengine.application.kms.encryption.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.encryption.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.encryption.DecryptContentUseCase;
import com.magrathea.trustengine.application.kms.encryption.DecryptContentUseCase.Request;
import com.magrathea.trustengine.application.kms.encryption.DecryptionFailedException;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.encryption.LifecycleAdmittedAesProviderEntry;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.encryption.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.encryption.ProvisionalPlaintextJcaAcceptanceProbe;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmDecryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmEncryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalPolicyDenialAuditOutboxAdapter;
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
import java.lang.management.ManagementFactory;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** Real admission, parsing, and restricted-local provider driver for REQ-KMS-ENCRYPTION-004. */
final class DecryptionFailureScenarioDriver implements AutoCloseable {
    private static final String CALLER = "data-service";
    private static final KeyHandle HANDLE = new KeyHandle("a2V5LWhhbmRsZS0wMDAwMQ");
    private static final KeyHandle OTHER_HANDLE =
            new KeyHandle("b3RoZXIta2V5LWhhbmRsZTAwMQ");
    private static final byte[] SECRET = sequence(32, 0x21);
    private static final byte[] OTHER_SECRET = sequence(32, 0x61);
    private static final byte[] FIXED_FIELD = sequence(8, 0x41);
    private static final byte[] NONCE = sequence(12, 0x51);
    private static final byte[] PLAINTEXT = "hello-world".getBytes(StandardCharsets.UTF_8);
    private static final int MAX_ENVELOPE_LENGTH = 1_048_877;
    private static final ThreadAllocationProbe THREAD_ALLOCATIONS = threadAllocationProbe();
    private static final Instant CREATED_AT = Instant.parse("2026-07-19T16:00:00Z");
    private static final PolicyEvaluationId EVALUATION_ID =
            new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwNg");
    private static final PolicySnapshot ALLOW_DECRYPT = new PolicySnapshot(
            new PolicyId("cG9saWN5LTAwMDAwMDAwMw"),
            new PolicyVersion(1),
            List.of(new PolicyRule(
                    new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwNA"),
                    PolicyEffect.ALLOW,
                    PolicyOperation.DECRYPT)));

    private final List<Attempt> attempts = new ArrayList<>();
    private final List<ObservedFailure> observed = new ArrayList<>();
    private final AtomicInteger authorizationCalls = new AtomicInteger();
    private final AtomicInteger custodyCalls = new AtomicInteger();
    private final AtomicInteger policyCalls = new AtomicInteger();
    private final InProcessKeyUseAdmissionCoordinator admissions =
            new InProcessKeyUseAdmissionCoordinator();
    private Path root;
    private PlainFileKeyStoreAdapter custody;
    private PolicyEnforcedAesOperationAdmissionUseCase admission;
    private AuditEnvelope validEnvelope;
    private boolean admissionAllowed;
    private boolean attempted;

    void allowAdmission() {
        try {
            initializeFixture();
            admissionAllowed = true;
        } catch (Exception failure) {
            throw new AssertionError("Cannot initialize decryption failure fixture", failure);
        }
    }

    void submit(String failureCondition) {
        assertTrue(admissionAllowed);
        byte[] valid = validEnvelope.encode();
        int handleLength = HANDLE.token().getBytes(StandardCharsets.UTF_8).length;
        int nonceOffset = 14 + handleLength;
        int ciphertextLengthOffset = nonceOffset + 12;
        int ciphertextOffset = ciphertextLengthOffset + Integer.BYTES;
        int tagOffset = ciphertextOffset + PLAINTEXT.length;

        switch (failureCondition) {
            case "an otherwise valid envelope authenticated under a different AES-256 key while carrying the requested handle" ->
                    attempts.add(providerAttempt(encryptWith(OTHER_SECRET, HANDLE, NONCE, PLAINTEXT)));
            case "one altered byte in the ASCII MAGRAEAD magic header" ->
                    attempts.add(parserAttempt(changed(valid, 0)));
            case "an unsupported formatVersion" ->
                    attempts.add(parserAttempt(replaced(valid, 8, (byte) 2)));
            case "an unsupported schemeId" ->
                    attempts.add(parserAttempt(replaced(valid, 9, (byte) 2)));
            case "nonzero or unknown flags" ->
                    attempts.add(parserAttempt(replaced(valid, 11, (byte) 1)));
            case "an embedded KeyHandle different from the requested exact opaque KeyHandle" ->
                    attempts.add(parserAttempt(new AuditEnvelope(
                            OTHER_HANDLE,
                            validEnvelope.nonce(),
                            validEnvelope.ciphertext(),
                            validEnvelope.tag()).encode()));
            case "malformed UTF-8 or a non-canonical KeyHandle encoding" ->
                    attempts.add(parserAttempt(rawEnvelope(
                            new byte[] {(byte) 0x80}, NONCE, new byte[0], new byte[16])));
            case "a keyHandleLength greater than 255 bytes" ->
                    attempts.add(parserAttempt(withUnsignedShort(valid, 12, 256)));
            case "one altered nonce byte" ->
                    attempts.add(providerAttempt(changed(valid, nonceOffset)));
            case "one altered ciphertext byte" ->
                    attempts.add(providerAttempt(changed(valid, ciphertextOffset)));
            case "one altered authentication-tag byte" ->
                    attempts.add(providerAttempt(changed(valid, tagOffset)));
            case "truncation within any fixed field, handle, ciphertext, or tag" -> {
                for (int length = 0; length < valid.length; length++) {
                    attempts.add(parserAttempt(Arrays.copyOf(valid, length)));
                }
            }
            case "bytes trailing after the exact total implied by the fields" ->
                    attempts.add(parserAttempt(Arrays.copyOf(valid, valid.length + 1)));
            case "ciphertextLength greater than 1,048,576" ->
                    attempts.add(parserAttempt(withUnsignedInt(
                            valid, ciphertextLengthOffset, 1_048_577L)));
            case "a total envelope length greater than 1,048,877" -> {
                byte[] oversized = new byte[MAX_ENVELOPE_LENGTH + 1];
                System.arraycopy(valid, 0, oversized, 0, valid.length);
                attempts.add(parserAttempt(oversized));
            }
            case "a declared ciphertextLength inconsistent with the exact remaining ciphertext and tag bytes" ->
                    attempts.add(parserAttempt(withUnsignedInt(
                            valid, ciphertextLengthOffset, PLAINTEXT.length + 1L)));
            case "a declared length whose checked conversion or checked total cannot be represented safely" -> {
                attempts.add(parserAttempt(withUnsignedInt(
                        valid, ciphertextLengthOffset, 0xffff_ffffL)));
                attempts.add(parserAttempt(withUnsignedShort(valid, 12, 0xffff)));
            }
            case "an AEADBadTagException or equivalent provider authentication failure" ->
                    attempts.add(new Attempt(valid, ProviderMode.EQUIVALENT_AUTHENTICATION_FAILURE, 1));
            default -> throw new AssertionError("Unrecognized failure condition: " + failureCondition);
        }
        assertFalse(attempts.isEmpty());
    }

    void attemptParseAndAuthenticate() {
        assertTrue(admissionAllowed);
        AesGcmDecryptionPort realProvider = new RestrictedLocalJcaAesGcmDecryptionAdapter(custody);
        for (Attempt attempt : attempts) {
            AtomicInteger providerCalls = new AtomicInteger();
            AtomicInteger audits = new AtomicInteger();
            AtomicInteger releases = new AtomicInteger();
            AtomicReference<byte[]> provisional = new AtomicReference<>();
            AesGcmDecryptionPort observedProvider =
                    (keyHandle, scheme, nonce, aad, ciphertext, tag) -> {
                        providerCalls.incrementAndGet();
                        if (attempt.providerMode()
                                == ProviderMode.EQUIVALENT_AUTHENTICATION_FAILURE) {
                            byte[] privateProvisional = PLAINTEXT.clone();
                            provisional.set(privateProvisional);
                            Arrays.fill(privateProvisional, (byte) 0);
                            throw new IllegalStateException(
                                    "PRIVATE_PROVIDER_MECHANISM_NATIVE_DIAGNOSTIC");
                        }
                        return realProvider.decrypt(
                                keyHandle, scheme, nonce, aad, ciphertext, tag);
                    };
            DecryptContentUseCase useCase = new DecryptContentUseCase(
                    admission,
                    observedProvider,
                    (caller, handle, scheme) -> audits.incrementAndGet(),
                    handle -> releases.incrementAndGet());

            int authorizationBefore = authorizationCalls.get();
            int custodyBefore = custodyCalls.get();
            int policyBefore = policyCalls.get();
            byte[] submittedInput = attempt.input();
            long allocationBefore = allocatedBytes();
            Request request = new Request(
                    CALLER,
                    EVALUATION_ID,
                    HANDLE,
                    KmsEncryptionScheme.AES_256_GCM,
                    submittedInput);
            long requestCaptureAllocation = allocatedBytes() - allocationBefore;
            int largestRetainedArray = largestRetainedByteArray(request);
            DecryptionFailedException failure = assertThrows(
                    DecryptionFailedException.class,
                    () -> useCase.execute(request));
            observed.add(new ObservedFailure(
                    failure,
                    providerCalls.get(),
                    audits.get(),
                    releases.get(),
                    provisional.get(),
                    submittedInput.length,
                    requestCaptureAllocation,
                    largestRetainedArray));
            Arrays.fill(submittedInput, (byte) 0);
            assertEquals(authorizationBefore + 1, authorizationCalls.get());
            assertEquals(custodyBefore + 1, custodyCalls.get());
            assertEquals(policyBefore + 1, policyCalls.get());
            assertEquals(attempt.expectedProviderCalls(), providerCalls.get());
        }
        attempted = true;
    }

    void assertSingleCallerOutcome() {
        assertTrue(attempted);
        assertEquals(attempts.size(), observed.size());
        for (ObservedFailure failure : observed) {
            assertEquals(DecryptionFailedException.class, failure.failure().getClass());
            assertEquals(DecryptionFailedException.CODE, failure.failure().code());
        }
    }

    void assertNoPlaintextReleased() {
        for (ObservedFailure failure : observed) {
            assertEquals(0, failure.audits());
            assertEquals(0, failure.releases());
            if (failure.provisional() != null) {
                assertTrue(allZero(failure.provisional()));
            }
        }
        if (attempts.stream().anyMatch(
                attempt -> attempt.providerMode()
                        == ProviderMode.EQUIVALENT_AUTHENTICATION_FAILURE)) {
            ProvisionalPlaintextJcaAcceptanceProbe.verifyContainedUntilFinalAuthentication(
                    custody, HANDLE, validEnvelope, PLAINTEXT);
        }
    }

    void assertNoDiagnosticDetail() {
        for (ObservedFailure failure : observed) {
            assertNull(failure.failure().getMessage());
            assertNull(failure.failure().getCause());
            assertEquals(0, failure.failure().getSuppressed().length);
            assertEquals(0, failure.failure().getStackTrace().length);
            assertFalse(failure.failure().code().contains("PROVIDER"));
            assertFalse(failure.failure().code().contains("TAG"));
            assertFalse(failure.failure().code().contains("HANDLE"));
        }
    }

    void assertLengthsValidatedBeforeUnsafeUse() {
        assertTrue(attempted);
        for (int index = 0; index < attempts.size(); index++) {
            Attempt attempt = attempts.get(index);
            ObservedFailure failure = observed.get(index);
            if (attempt.expectedProviderCalls() == 0) {
                assertEquals(0, failure.providerCalls());
            }
            if (failure.submittedInputLength() > MAX_ENVELOPE_LENGTH) {
                assertTrue(
                        failure.requestCaptureAllocation() < failure.submittedInputLength(),
                        () -> "Oversized request capture allocated "
                                + failure.requestCaptureAllocation()
                                + " bytes for "
                                + failure.submittedInputLength()
                                + " attacker-controlled bytes");
                assertTrue(
                        failure.largestRetainedArray() <= MAX_ENVELOPE_LENGTH,
                        () -> "Request retained an oversized attacker-derived array of "
                                + failure.largestRetainedArray()
                                + " bytes");
            }
        }
    }

    void assertNoUncheckedLengthDrivenProviderEntry() {
        assertLengthsValidatedBeforeUnsafeUse();
    }

    void assertMalformedBeforeProviderAndAuthenticationUniform() {
        boolean hasParserFailure = attempts.stream()
                .anyMatch(attempt -> attempt.expectedProviderCalls() == 0);
        boolean hasProviderFailure = attempts.stream()
                .anyMatch(attempt -> attempt.expectedProviderCalls() == 1);
        if (hasParserFailure) {
            assertTrue(observed.stream().anyMatch(failure -> failure.providerCalls() == 0));
        }
        if (hasProviderFailure) {
            assertTrue(observed.stream().anyMatch(failure -> failure.providerCalls() == 1));
        }
        assertSingleCallerOutcome();
    }

    private void initializeFixture() throws Exception {
        root = Files.createTempDirectory("magrathea-decryption-failure-")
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
                Set.of(KmsKeyUsage.DECRYPT),
                "decryption-failure-key",
                KeyLifecycleState.PENDING_AUDIT,
                KeyOrigin.GENERATED,
                CREATED_AT);
        CustodiedKey stored = custody.storeRawSecretForAcceptance(
                pending, SECRET, FIXED_FIELD, 0L);
        assertEquals(HANDLE, stored.keyHandle());
        custody.commitMetadataTransition(HANDLE, pending.completeAuditBackedActivation());

        byte[] aad = AuditEnvelope.canonicalAad(HANDLE, PLAINTEXT.length);
        AesGcmEncryptionResult encrypted = new RestrictedLocalJcaAesGcmEncryptionAdapter(custody)
                .encrypt(
                        HANDLE,
                        KmsEncryptionScheme.AES_256_GCM,
                        NONCE,
                        aad,
                        PLAINTEXT);
        validEnvelope = new AuditEnvelope(
                HANDLE, NONCE, encrypted.ciphertext(), encrypted.tag());
        Arrays.fill(aad, (byte) 0);

        AesOperationAuthorizationPort authorization = new AesOperationAuthorizationPort() {
            @Override
            public void authorizeEncrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("ENCRYPT is outside REQ-KMS-ENCRYPTION-004");
            }

            @Override
            public void authorizeDecrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme encryptionScheme) {
                assertEquals(CALLER, callerIdentity);
                assertEquals(HANDLE, keyHandle);
                assertEquals(KmsEncryptionScheme.AES_256_GCM, encryptionScheme);
                authorizationCalls.incrementAndGet();
            }
        };
        AesProviderEntryPort prohibitedLegacyEntry = new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Legacy ENCRYPT provider entry is prohibited");
            }

            @Override
            public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
                throw new AssertionError("Decrypt callback must own provider entry");
            }
        };
        RecoverableKeyCustodyPort observedCustody = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                custodyCalls.incrementAndGet();
                return custody.recoverCommitted(keyHandle);
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return custody.recoverAllCommitted();
            }
        };
        admission = new PolicyEnforcedAesOperationAdmissionUseCase(
                authorization,
                observedCustody,
                () -> {
                    policyCalls.incrementAndGet();
                    return ALLOW_DECRYPT;
                },
                new RestrictedLocalPolicyDenialAuditOutboxAdapter(
                        root.resolve("policy-denials")),
                new LifecycleAdmittedAesProviderEntry(admissions, prohibitedLegacyEntry),
                Clock.fixed(CREATED_AT.plusSeconds(1), ZoneOffset.UTC));
    }

    private static AuditEnvelope encryptWith(
            byte[] secret, KeyHandle handle, byte[] nonce, byte[] plaintext) {
        try {
            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    javax.crypto.Cipher.ENCRYPT_MODE,
                    new javax.crypto.spec.SecretKeySpec(secret, "AES"),
                    new javax.crypto.spec.GCMParameterSpec(128, nonce));
            cipher.updateAAD(AuditEnvelope.canonicalAad(handle, plaintext.length));
            byte[] combined = cipher.doFinal(plaintext);
            return new AuditEnvelope(
                    handle,
                    nonce,
                    Arrays.copyOf(combined, plaintext.length),
                    Arrays.copyOfRange(combined, plaintext.length, combined.length));
        } catch (java.security.GeneralSecurityException failure) {
            throw new AssertionError("Cannot create wrong-key authentication fixture", failure);
        }
    }

    private static byte[] rawEnvelope(
            byte[] handle, byte[] nonce, byte[] ciphertext, byte[] tag) {
        return ByteBuffer.allocate(46 + handle.length + ciphertext.length)
                .put("MAGRAEAD".getBytes(StandardCharsets.US_ASCII))
                .put((byte) 1)
                .put((byte) 1)
                .putShort((short) 0)
                .putShort((short) handle.length)
                .put(handle)
                .put(nonce)
                .putInt(ciphertext.length)
                .put(ciphertext)
                .put(tag)
                .array();
    }

    private static byte[] changed(byte[] source, int offset) {
        byte[] changed = source.clone();
        changed[offset] ^= 0x01;
        return changed;
    }

    private static byte[] replaced(byte[] source, int offset, byte value) {
        byte[] changed = source.clone();
        changed[offset] = value;
        return changed;
    }

    private static byte[] withUnsignedShort(byte[] source, int offset, int value) {
        byte[] changed = source.clone();
        ByteBuffer.wrap(changed).putShort(offset, (short) value);
        return changed;
    }

    private static byte[] withUnsignedInt(byte[] source, int offset, long value) {
        byte[] changed = source.clone();
        ByteBuffer.wrap(changed).putInt(offset, (int) value);
        return changed;
    }

    private static Attempt parserAttempt(byte[] input) {
        return new Attempt(input, ProviderMode.REAL, 0);
    }

    private static Attempt providerAttempt(AuditEnvelope input) {
        return new Attempt(input.encode(), ProviderMode.REAL, 1);
    }

    private static Attempt providerAttempt(byte[] input) {
        return new Attempt(input, ProviderMode.REAL, 1);
    }

    private static ThreadAllocationProbe threadAllocationProbe() {
        try {
            Object platformBean = ManagementFactory.getThreadMXBean();
            Class<?> allocationType = Class.forName("com.sun.management.ThreadMXBean");
            if (!allocationType.isInstance(platformBean)
                    || !(boolean) invoke(
                            allocationType.getMethod("isThreadAllocatedMemorySupported"),
                            platformBean)) {
                throw new AssertionError("Thread allocation measurement is required");
            }
            Method enabled = allocationType.getMethod("isThreadAllocatedMemoryEnabled");
            if (!(boolean) invoke(enabled, platformBean)) {
                invoke(
                        allocationType.getMethod(
                                "setThreadAllocatedMemoryEnabled", boolean.class),
                        platformBean,
                        true);
            }
            return new ThreadAllocationProbe(
                    platformBean,
                    allocationType.getMethod("getThreadAllocatedBytes", long.class));
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("Thread allocation measurement is unavailable", failure);
        }
    }

    private static Object invoke(Method method, Object target, Object... arguments) {
        try {
            return method.invoke(target, arguments);
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("Thread allocation measurement failed", failure);
        }
    }

    private static long allocatedBytes() {
        return THREAD_ALLOCATIONS.currentThreadAllocatedBytes();
    }

    private static int largestRetainedByteArray(Request request) {
        int largest = 0;
        try {
            for (Field field : request.getClass().getDeclaredFields()) {
                if (field.getType() == byte[].class && !Modifier.isStatic(field.getModifiers())) {
                    field.setAccessible(true);
                    byte[] retained = (byte[]) field.get(request);
                    if (retained != null) {
                        largest = Math.max(largest, retained.length);
                    }
                }
            }
            return largest;
        } catch (IllegalAccessException failure) {
            throw new AssertionError("Cannot inspect request-owned byte arrays", failure);
        }
    }

    private static boolean allZero(byte[] value) {
        for (byte current : value) {
            if (current != 0) {
                return false;
            }
        }
        return true;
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
        for (Attempt attempt : attempts) {
            Arrays.fill(attempt.input(), (byte) 0);
        }
        if (root != null && Files.exists(root)) {
            try (var paths = Files.walk(root)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private record ThreadAllocationProbe(Object bean, Method allocatedBytes) {
        private long currentThreadAllocatedBytes() {
            return (long) invoke(
                    allocatedBytes,
                    bean,
                    Thread.currentThread().threadId());
        }
    }

    private enum ProviderMode {
        REAL,
        EQUIVALENT_AUTHENTICATION_FAILURE
    }

    private record Attempt(byte[] input, ProviderMode providerMode, int expectedProviderCalls) {
        private Attempt {
            input = input.clone();
        }

        @Override
        public byte[] input() {
            return input.clone();
        }
    }

    private record ObservedFailure(
            DecryptionFailedException failure,
            int providerCalls,
            int audits,
            int releases,
            byte[] provisional,
            int submittedInputLength,
            long requestCaptureAllocation,
            int largestRetainedArray) {
    }
}
