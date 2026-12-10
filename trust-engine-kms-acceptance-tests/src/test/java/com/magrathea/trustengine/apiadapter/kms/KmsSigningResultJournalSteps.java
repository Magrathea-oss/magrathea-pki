package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningCheckpoint;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningProtocolLock;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.signing.SigningAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.signing.SigningJournalCapacityExhaustedException;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningJournalKeyUnavailableException;
import com.magrathea.trustengine.application.kms.signing.SigningOperationAdmission;
import com.magrathea.trustengine.application.kms.signing.SigningOperationIdConflictException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.signing.SigningResultReplayUnavailableException;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.AuditedSigningScenarioContext;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;

import com.magrathea.trustengine.infrastructure.kms.signing.FixedWidthSigningRequestFingerprintCodecAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningProtocolLock;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;

import com.magrathea.trustengine.infrastructure.kms.signing.journal.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.SigningResultJournalDurability;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.application.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.ByteBuffer;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class KmsSigningResultJournalSteps {
    private static final byte[] ORIGINAL_CONTENT =
            "restricted-journal-original-content".getBytes(StandardCharsets.UTF_8);
    private static final String KEY_PROVIDER_CREDENTIAL =
            "credential://external-journal-key-provider/acceptance-secret";
    private static final String KEY_PROVIDER_DETAIL =
            "provider-specific unavailable AES/HMAC material detail";
    private static final String KEY_PROVIDER_CAUSE_MESSAGE =
            "external-key-provider-cause-message-fixture";
    private static final String KEY_PROVIDER_STACK_DETAIL =
            "ExternalKeyProviderSensitiveStackFixture";
    private static final long EXHAUSTED_JOURNAL_MAX_BYTES = 256L;
    private static final String CALLER_IDENTITY = "certificate-service-journal-fixture";
    private static final String KEY_HANDLE = "journal-key-handle-fixture";
    private static final SigningOperationId REPLAY_OPERATION_ID =
            new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
    private static final KeyHandle REPLAY_KEY_HANDLE =
            new KeyHandle("aGlzdG9yaWNhbC1yZXBsYXkta2V5");
    private static final byte[] REPLAY_CONTENT =
            "historical-result-replay-content".getBytes(StandardCharsets.UTF_8);
    private static final byte[] EXACT_SIGNATURE = {
        0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01
    };
    private static final List<String> FORBIDDEN_TEXT = List.of(
            "PRIVATE KEY",
            "SECRET KEY",
            "PROVIDER-SECRET-FIXTURE",
            "CREDENTIAL-FIXTURE",
            "TRANSPORT-CORRELATION-FIXTURE",
            "EXCEPTION-MESSAGE-FIXTURE",
            "STACK-TRACE-FIXTURE");

    private final AuditedSigningScenarioContext auditedSigningScenarioContext;
    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-signing-journal-" + UUID.randomUUID());
    private final Path externalKeyDirectory = fixtureRoot.resolve("external-journal-keys");
    private final Path journalDirectory = fixtureRoot.resolve("signing-result-journal");
    private final Path outboxDirectory = fixtureRoot.resolve("audit-outbox");
    private final Path custodyDirectory = fixtureRoot.resolve("key-custody");
    private final Path generationOutboxDirectory = fixtureRoot.resolve("generation-audit-outbox");

    private SigningResultJournalKeys expectedKeys;
    private SigningResultJournalKeyProvider keyProvider;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningResultJournalAdapter restrictedJournal;
    private SigningRequestBinding binding;
    private SigningTerminalResult exactResult;
    private byte[] rawContentDigest;
    private byte[] committedBytes;
    private RuntimeException integrityFailure;
    private Map<String, byte[]> journalBytesAfterTamper = Map.of();
    private RestrictedLocalSigningAuditOutboxAdapter signingAuditOutbox;
    private AuditedSignContentUseCase capacityExhaustionUseCase;
    private AuditedSignContentUseCase conflictContentUseCase;
    private AuditedSignContentUseCase keyUnavailableUseCase;
    private ContentSigningProviderPort signingProvider;
    private SigningOperationAdmission signingOperationAdmission;
    private byte[] originalContent;
    private KeyHandle alternateKeyHandle;
    private List<SigningAuditEvent> exactSigningEvents = List.of();
    private Map<String, byte[]> recordedJournalBytes = Map.of();
    private byte[] recordedOutboxBytes;
    private int authorizationInvocations;
    private RuntimeException signingFailure;
    private int providerInvocations;
    private int totalReplayScenarioProviderInvocations;
    private int auditDurabilityCalls;
    private int journalDurabilityCalls;
    private int protocolLockAcquisitions;
    private int protocolLockReleases;
    private int responseReleaseCheckpoints;
    private RestrictedLocalAuditedSigningProtocolLockAdapter signingProtocolLock;
    private RefusingAcceptanceKeyProvider refusingKeyProvider;
    private RotatingAcceptanceKeyProvider rotatingKeyProvider;
    private PlainFileKeyStoreAdapter replayCustody;
    private AuditedSignContentUseCase replayUnavailableUseCase;
    private SigningJournalEvent.SigningCommitted originalReplayOperation;
    private byte[] originalSuccessfulSignature;
    private byte[] replayedSignature;

    public KmsSigningResultJournalSteps(
            AuditedSigningScenarioContext auditedSigningScenarioContext) {
        this.auditedSigningScenarioContext = auditedSigningScenarioContext;
    }

    @Given("independent encryption and request-binding keys are supplied outside the journal, outbox, and custody directories")
    public void independentExternalKeysAreSupplied() throws IOException {
        Files.createDirectories(fixtureRoot);
        Files.createDirectory(
                externalKeyDirectory,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] requestBindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        for (int index = 0; index < SigningResultJournalKeys.KEY_BYTES; index++) {
            encryptionKey[index] = (byte) (0xa0 + index);
            requestBindingKey[index] = (byte) (0x40 + index);
        }
        assertFalse(Arrays.equals(encryptionKey, requestBindingKey));
        Path encryptionKeyPath = externalKeyDirectory.resolve("aes-256-gcm.key");
        Path requestBindingKeyPath = externalKeyDirectory.resolve("request-binding-hmac.key");
        Files.write(
                encryptionKeyPath,
                encryptionKey,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE);
        Files.write(
                requestBindingKeyPath,
                requestBindingKey,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE);
        Files.setPosixFilePermissions(
                encryptionKeyPath, PosixFilePermissions.fromString("rw-------"));
        Files.setPosixFilePermissions(
                requestBindingKeyPath, PosixFilePermissions.fromString("rw-------"));

        expectedKeys = new SigningResultJournalKeys("acceptance-key-v1", encryptionKey, requestBindingKey);
        keyProvider = new ExternalFixtureKeyProvider(
                "acceptance-key-v1", encryptionKeyPath, requestBindingKeyPath);
        assertNotEquals(journalDirectory, externalKeyDirectory);
        assertNotEquals(outboxDirectory, externalKeyDirectory);
        assertNotEquals(custodyDirectory, externalKeyDirectory);
        assertFalse(externalKeyDirectory.startsWith(journalDirectory));
        assertFalse(externalKeyDirectory.startsWith(outboxDirectory));
        assertFalse(externalKeyDirectory.startsWith(custodyDirectory));
    }

    @Given("the restricted signing-result journal has owner-only access and finite frame and total-capacity limits")
    public void restrictedJournalHasBoundedOwnerOnlyAccess() throws IOException {
        restrictedJournal = new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        assertEquals(
                PosixFilePermissions.fromString("rwx------"),
                Files.getPosixFilePermissions(journalDirectory, LinkOption.NOFOLLOW_LINKS));
        assertEquals(
                PosixFilePermissions.fromString("rw-------"),
                Files.getPosixFilePermissions(
                        restrictedJournal.journalPath(), LinkOption.NOFOLLOW_LINKS));
        assertTrue(Files.isRegularFile(
                restrictedJournal.journalPath(), LinkOption.NOFOLLOW_LINKS));
        assertFalse(Files.isSymbolicLink(journalDirectory));
        assertFalse(Files.isSymbolicLink(restrictedJournal.journalPath()));
        assertEquals(12, RestrictedLocalSigningResultJournalAdapter.GCM_NONCE_BYTES);
        assertTrue(RestrictedLocalSigningResultJournalAdapter.MAX_FRAME_BYTES > 0);
        assertTrue(RestrictedLocalSigningResultJournalAdapter.MAX_JOURNAL_BYTES
                > RestrictedLocalSigningResultJournalAdapter.MAX_FRAME_BYTES);
        assertTrue(RestrictedLocalSigningResultJournalAdapter.MAX_RECORDS > 0);
    }

    @When("an audited signContent result is durably committed")
    public void auditedSignContentResultIsCommitted() throws GeneralSecurityException {
        rawContentDigest = MessageDigest.getInstance("SHA-256").digest(ORIGINAL_CONTENT);
        byte[] fingerprint = hmac(expectedKeys.requestBindingKey(), ORIGINAL_CONTENT);
        binding = new SigningRequestBinding(
                new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"),
                CALLER_IDENTITY,
                new KeyHandle(KEY_HANDLE),
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                new FixedWidthSigningRequestFingerprintCodecAdapter().decode(fingerprint));
        exactResult = new SigningSuccessResult(EXACT_SIGNATURE);

        restrictedJournal.reserve(binding);
        restrictedJournal.commit(binding, exactResult);
        committedBytes = readRestrictedJournalBytes();
        assertTrue(committedBytes.length > 8);
        assertTrue(committedBytes.length
                <= RestrictedLocalSigningResultJournalAdapter.MAX_JOURNAL_BYTES);
    }

    @Then("reopening the journal authenticates and returns the exact terminal result")
    public void reopeningAuthenticatesAndReturnsExactResult() {
        RestrictedLocalSigningResultJournalAdapter reopened =
                new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        SigningTerminalResult reopenedResult = reopened.committedResult(binding);
        assertEquals(exactResult, reopenedResult);
        assertArrayEquals(
                EXACT_SIGNATURE,
                assertInstanceOf(SigningSuccessResult.class, reopenedResult).derSignature());
    }

    @Then("the raw journal bytes contain none of the original content, raw content digest, caller identity, KeyHandle, or exact signature bytes")
    public void rawBytesExcludeSensitiveRequestAndResultMaterial() {
        assertFalse(contains(committedBytes, ORIGINAL_CONTENT));
        assertFalse(contains(committedBytes, rawContentDigest));
        assertFalse(contains(committedBytes, CALLER_IDENTITY.getBytes(StandardCharsets.UTF_8)));
        assertFalse(contains(committedBytes, KEY_HANDLE.getBytes(StandardCharsets.UTF_8)));
        assertFalse(contains(committedBytes, EXACT_SIGNATURE));
    }

    @Then("the journal contains no private material, provider secret, credential, transport correlation data, exception message, or stack trace")
    public void journalExcludesForbiddenMaterial() throws IOException {
        assertFalse(contains(committedBytes, expectedKeys.encryptionKey()));
        assertFalse(contains(committedBytes, expectedKeys.requestBindingKey()));
        String rawText = new String(committedBytes, StandardCharsets.ISO_8859_1)
                .toUpperCase(Locale.ROOT);
        for (String forbidden : FORBIDDEN_TEXT) {
            assertFalse(rawText.contains(forbidden));
        }
        try (var files = Files.list(journalDirectory)) {
            Set<String> names = files.map(path -> path.getFileName().toString())
                    .collect(java.util.stream.Collectors.toUnmodifiableSet());
            assertEquals(5, names.size());
            assertTrue(names.contains(RestrictedLocalSigningResultJournalAdapter.FILE_NAME));
            assertEquals(1L, names.stream().filter(name -> name.endsWith(
                            RestrictedLocalSigningResultJournalAdapter.PRIMARY_SEGMENT_SUFFIX)
                    && !name.endsWith(
                            RestrictedLocalSigningResultJournalAdapter.PRIMARY_RESERVATION_SUFFIX)).count());
            assertEquals(1L, names.stream().filter(name -> name.endsWith(
                            RestrictedLocalSigningResultJournalAdapter.RECOVERY_SEGMENT_SUFFIX)
                    && !name.endsWith(
                            RestrictedLocalSigningResultJournalAdapter.RECOVERY_RESERVATION_SUFFIX)).count());
            assertEquals(1L, names.stream().filter(name -> name.endsWith(
                    RestrictedLocalSigningResultJournalAdapter.PRIMARY_RESERVATION_SUFFIX)).count());
            assertEquals(1L, names.stream().filter(name -> name.endsWith(
                    RestrictedLocalSigningResultJournalAdapter.RECOVERY_RESERVATION_SUFFIX)).count());
        }
        for (Path path : restrictedJournal.logicalJournalPaths()) {
            assertTrue(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS));
            assertFalse(Files.isSymbolicLink(path));
            assertEquals(
                    PosixFilePermissions.fromString("rw-------"),
                    Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS));
            assertEquals(1L, ((Number) Files.getAttribute(
                    path, "unix:nlink", LinkOption.NOFOLLOW_LINKS)).longValue());
            if (!path.equals(restrictedJournal.journalPath())) {
                assertEquals(
                        RestrictedLocalSigningResultJournalAdapter.SEGMENT_SLOT_BYTES,
                        Files.size(path));
            }
        }
        assertTrue(Files.isRegularFile(externalKeyDirectory.resolve("aes-256-gcm.key")));
        assertTrue(Files.isRegularFile(externalKeyDirectory.resolve("request-binding-hmac.key")));
    }

    @Then("changing one authenticated frame byte causes the typed error {string}")
    public void changingAuthenticatedFrameByteFailsClosed(String expectedReason) throws IOException {
        Path primarySegment = restrictedJournal.logicalJournalPaths().stream()
                .filter(path -> path.getFileName().toString().endsWith(
                                RestrictedLocalSigningResultJournalAdapter.PRIMARY_SEGMENT_SUFFIX)
                        && !path.getFileName().toString().endsWith(
                                RestrictedLocalSigningResultJournalAdapter.PRIMARY_RESERVATION_SUFFIX))
                .findFirst()
                .orElseThrow();
        try (FileChannel channel = FileChannel.open(
                primarySegment, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            long authenticatedByteOffset = Integer.BYTES + 16L;
            ByteBuffer original = ByteBuffer.allocate(1);
            channel.position(authenticatedByteOffset);
            assertEquals(1, channel.read(original));
            original.flip();
            byte changed = (byte) (original.get() ^ 0x01);
            channel.position(authenticatedByteOffset);
            while (channel.write(ByteBuffer.wrap(new byte[] {changed})) == 0) {
                // Complete the one-byte authenticated-frame mutation.
            }
            channel.force(true);
        }
        journalBytesAfterTamper = LogicalSigningJournalEvidence.snapshot(restrictedJournal);

        try {
            new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
            fail("An authenticated-frame mutation must fail closed");
        } catch (SigningJournalIntegrityException failure) {
            integrityFailure = failure;
        }
        SigningJournalIntegrityException typedFailure =
                assertInstanceOf(SigningJournalIntegrityException.class, integrityFailure);
        assertEquals(expectedReason, SigningJournalIntegrityException.REASON);
        assertEquals(expectedReason, typedFailure.reason());
        assertEquals(expectedReason, typedFailure.getMessage());
    }

    @Then("no signing provider is invoked after that integrity failure")
    public void noSigningProviderIsInvokedAfterIntegrityFailure() throws IOException {
        SigningJournalIntegrityException reopenFailure =
                assertInstanceOf(SigningJournalIntegrityException.class, integrityFailure);
        assertEquals(SigningJournalIntegrityException.REASON, reopenFailure.reason());

        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        custodyDirectory,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                binding.keyHandle()::token,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        var generatedKey = new GenerateKeyUseCase(
                        custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                        Clock.fixed(Instant.parse("2026-02-03T04:05:06Z"), ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        binding.callerIdentity(),
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "journal-integrity-attempt-key"));
        assertEquals(binding.keyHandle(), generatedKey.keyHandle());

        RestrictedLocalSigningAuditOutboxAdapter signingOutbox =
                new RestrictedLocalSigningAuditOutboxAdapter(outboxDirectory);
        JcaContentSigningAdapter realProvider = new JcaContentSigningAdapter(custody);
        ContentSigningProviderPort instrumentedProvider = (keyHandle, algorithm, content) -> {
            providerInvocations++;
            return realProvider.signContent(keyHandle, algorithm, content);
        };
        int[] authorizationInvocations = {0};
        AuditedSignContentUseCase useCase = KmsAcceptanceUseCaseFactory.auditedSigning(
                (callerIdentity, keyHandle) -> {
                    authorizationInvocations[0]++;
                    assertEquals(binding.callerIdentity(), callerIdentity);
                    assertEquals(binding.keyHandle(), keyHandle);
                },
                custody,
                keyProvider,
                restrictedJournal,
                signingOutbox,
                instrumentedProvider,
                new RestrictedLocalAuditedSigningProtocolLockAdapter(
                        journalDirectory.resolveSibling("signing-journal-lock")),
                Clock.fixed(Instant.parse("2026-02-03T04:05:07Z"), ZoneOffset.UTC));
        byte[] outboxBytesBeforeAttempt = Files.readAllBytes(signingOutbox.outboxPath());

        RuntimeException applicationFailure;
        try {
            useCase.signContent(
                    binding.callerIdentity(),
                    binding.operationId(),
                    binding.keyHandle(),
                    ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                    ORIGINAL_CONTENT);
            throw new AssertionError("A corrupted signing-result journal must block the exact operation");
        } catch (SigningJournalIntegrityException failure) {
            applicationFailure = failure;
        }

        SigningJournalIntegrityException typedFailure =
                assertInstanceOf(SigningJournalIntegrityException.class, applicationFailure);
        assertEquals(SigningJournalIntegrityException.REASON, typedFailure.reason());
        assertEquals(SigningJournalIntegrityException.REASON, typedFailure.getMessage());
        assertEquals(1, authorizationInvocations[0]);
        assertEquals(0, providerInvocations);
        LogicalSigningJournalEvidence.assertUnchanged(
                journalBytesAfterTamper, restrictedJournal);
        assertArrayEquals(outboxBytesBeforeAttempt, Files.readAllBytes(signingOutbox.outboxPath()));
        assertTrue(signingOutbox.readSigningCommitted().isEmpty());
    }

    @Given("SigningOperationId {string} is durably bound to caller {string}, KeyHandle {string}, SIGN_CONTENT, SHA_256_WITH_ECDSA, and content {string} with a committed terminal result")
    public void signingOperationIsDurablyBoundWithCommittedTerminalResult(
            String operationId,
            String callerIdentity,
            String keyHandle,
            String content) throws IOException {
        independentExternalKeysAreSupplied();
        restrictedJournal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingSigningResultJournalDurability());
        signingAuditOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                outboxDirectory, new ObservingAuditOutboxDurability());
        signingProtocolLock = new RestrictedLocalAuditedSigningProtocolLockAdapter(
                journalDirectory.resolveSibling("signing-journal-lock"));
        AuditedSigningProtocolLock observingProtocolLock = () -> {
            AuditedSigningProtocolLock.Lease realLease = signingProtocolLock.acquire();
            protocolLockAcquisitions++;
            return () -> {
                try {
                    realLease.close();
                } finally {
                    protocolLockReleases++;
                }
            };
        };

        PlainFileKeyStoreConfiguration custodyConfiguration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        List<String> acceptanceHandles = List.of(keyHandle, keyHandle + "-conflict");
        int[] nextHandle = {0};
        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                custodyConfiguration,
                () -> acceptanceHandles.get(nextHandle[0]++),
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        GenerateKeyUseCase generator = new GenerateKeyUseCase(
                custody,
                new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                Clock.fixed(Instant.parse("2026-02-03T04:05:06Z"), ZoneOffset.UTC));
        var originalKey = generator.generate(new GenerateKeyCommand(
                callerIdentity,
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "operation-conflict-original-key"));
        var alternateKey = generator.generate(new GenerateKeyCommand(
                callerIdentity,
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "operation-conflict-alternate-key"));
        assertEquals(new KeyHandle(keyHandle), originalKey.keyHandle());
        alternateKeyHandle = alternateKey.keyHandle();
        originalContent = content.getBytes(StandardCharsets.UTF_8);

        JcaContentSigningAdapter initialJcaProvider = new JcaContentSigningAdapter(custody);
        ContentSigningProviderPort initialProvider = (requestedHandle, algorithm, requestedContent) -> {
            providerInvocations++;
            return initialJcaProvider.signContent(requestedHandle, algorithm, requestedContent);
        };
        AuditedSignContentUseCase initialUseCase = KmsAcceptanceUseCaseFactory.auditedSigning(
                (requestedCaller, requestedHandle) -> {
                    assertEquals(callerIdentity, requestedCaller);
                    assertEquals(originalKey.keyHandle(), requestedHandle);
                },
                custody,
                keyProvider,
                restrictedJournal,
                signingAuditOutbox,
                initialProvider,
                observingProtocolLock,
                Clock.fixed(Instant.parse("2026-02-03T04:05:07Z"), ZoneOffset.UTC));
        byte[] exactSignature = initialUseCase.signContent(
                callerIdentity,
                new SigningOperationId(operationId),
                originalKey.keyHandle(),
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                originalContent);
        assertEquals(1, providerInvocations);

        SigningJournalEvent.SigningCommitted initialCommitted = restrictedJournal
                .findCommittedAuditedOperation(new SigningOperationId(operationId))
                .orElseThrow();
        binding = initialCommitted.binding();
        exactResult = new SigningSuccessResult(exactSignature);
        assertEquals(exactResult, initialCommitted.terminalResult());
        exactSigningEvents = signingAuditOutbox.readSigningCommitted();
        assertEquals(2, exactSigningEvents.size());
        Map<String, byte[]> exactJournalBytes =
                LogicalSigningJournalEvidence.snapshot(restrictedJournal);
        byte[] exactOutboxBytes = Files.readAllBytes(signingAuditOutbox.outboxPath());

        PlainFileKeyStoreAdapter reopenedCustody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                custodyConfiguration,
                () -> "unused-reopened-handle",
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        restrictedJournal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingSigningResultJournalDurability());
        signingAuditOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                outboxDirectory, new ObservingAuditOutboxDurability());
        JcaContentSigningAdapter reopenedJcaProvider = new JcaContentSigningAdapter(reopenedCustody);
        ContentSigningProviderPort observedProvider = (requestedHandle, algorithm, requestedContent) -> {
            providerInvocations++;
            return reopenedJcaProvider.signContent(requestedHandle, algorithm, requestedContent);
        };
        conflictContentUseCase = KmsAcceptanceUseCaseFactory.auditedSigning(
                (requestedCaller, requestedHandle) -> authorizationInvocations++,
                reopenedCustody,
                keyProvider,
                restrictedJournal,
                signingAuditOutbox,
                observedProvider,
                observingProtocolLock,
                Clock.fixed(Instant.parse("2026-02-03T04:05:08Z"), ZoneOffset.UTC),
                checkpoint -> {
                    if (checkpoint
                            == AuditedSigningCheckpoint.AFTER_RESPONSE_RELEASE_BEFORE_LOCK_RELEASE) {
                        responseReleaseCheckpoints++;
                    }
                });
        signingOperationAdmission = new SigningOperationAdmission(restrictedJournal);

        byte[] replayedSignature = conflictContentUseCase.signContent(
                binding.callerIdentity(),
                binding.operationId(),
                binding.keyHandle(),
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                originalContent);
        assertArrayEquals(exactSignature, replayedSignature);
        assertEquals(1, providerInvocations);
        LogicalSigningJournalEvidence.assertUnchanged(exactJournalBytes, restrictedJournal);
        assertArrayEquals(exactOutboxBytes, Files.readAllBytes(signingAuditOutbox.outboxPath()));
        assertEquals(initialCommitted, restrictedJournal
                .findCommittedAuditedOperation(binding.operationId())
                .orElseThrow());
        assertEquals(2, protocolLockAcquisitions);
        assertEquals(2, protocolLockReleases);
        assertEquals(1, responseReleaseCheckpoints);
        assertTrue(Files.isRegularFile(signingProtocolLock.lockFilePath()));
        assertNull(journal);

        providerInvocations = 0;
        authorizationInvocations = 0;
        journalDurabilityCalls = 0;
        auditDurabilityCalls = 0;
        protocolLockAcquisitions = 0;
        protocolLockReleases = 0;
        responseReleaseCheckpoints = 0;
    }

    @Given("a new audited signContent command has not been admitted")
    public void newAuditedSignContentCommandHasNotBeenAdmitted() throws IOException {
        independentExternalKeysAreSupplied();
        refusingKeyProvider = new RefusingAcceptanceKeyProvider(keyProvider);
        keyProvider = refusingKeyProvider;
        restrictedJournal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingSigningResultJournalDurability());
        signingAuditOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                outboxDirectory, new ObservingAuditOutboxDurability());

        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        custodyDirectory,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                () -> KEY_HANDLE,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        var generatedKey = new GenerateKeyUseCase(
                        custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                        Clock.fixed(Instant.parse("2026-02-03T04:05:06Z"), ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        CALLER_IDENTITY,
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "journal-key-unavailable-attempt-key"));
        assertEquals(new KeyHandle(KEY_HANDLE), generatedKey.keyHandle());

        JcaContentSigningAdapter realProvider = new JcaContentSigningAdapter(custody);
        signingProvider = (keyHandle, algorithm, content) -> {
            providerInvocations++;
            return realProvider.signContent(keyHandle, algorithm, content);
        };
        signingProtocolLock = new RestrictedLocalAuditedSigningProtocolLockAdapter(
                journalDirectory.resolveSibling("signing-journal-lock"));
        AuditedSigningProtocolLock observingProtocolLock = () -> {
            AuditedSigningProtocolLock.Lease realLease = signingProtocolLock.acquire();
            protocolLockAcquisitions++;
            return () -> {
                try {
                    realLease.close();
                } finally {
                    protocolLockReleases++;
                }
            };
        };
        keyUnavailableUseCase = KmsAcceptanceUseCaseFactory.auditedSigning(
                (callerIdentity, keyHandle) -> {
                    authorizationInvocations++;
                    assertEquals(CALLER_IDENTITY, callerIdentity);
                    assertEquals(new KeyHandle(KEY_HANDLE), keyHandle);
                },
                custody,
                keyProvider,
                restrictedJournal,
                signingAuditOutbox,
                signingProvider,
                observingProtocolLock,
                Clock.fixed(Instant.parse("2026-02-03T04:05:07Z"), ZoneOffset.UTC),
                checkpoint -> {
                    if (checkpoint
                            == AuditedSigningCheckpoint.AFTER_RESPONSE_RELEASE_BEFORE_LOCK_RELEASE) {
                        responseReleaseCheckpoints++;
                    }
                });

        assertTrue(restrictedJournal.findCommittedOperation(
                new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ")).isEmpty());
        assertTrue(signingAuditOutbox.readSigningCommitted().isEmpty());
        assertEquals(0, providerInvocations);
    }

    @Given("the external journal key provider cannot supply at least one required independent AES-256-GCM or request-binding HMAC key")
    public void externalJournalKeyProviderRefusesRequiredIndependentMaterial() {
        refusingKeyProvider.refuseCurrentMaterial();
    }

    @When("the caller attempts the new audited signContent command")
    public void callerAttemptsNewAuditedSignContentCommand() {
        try {
            keyUnavailableUseCase.signContent(
                    CALLER_IDENTITY,
                    new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"),
                    new KeyHandle(KEY_HANDLE),
                    ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                    ORIGINAL_CONTENT);
            fail("Unavailable independent journal keys must reject audited signing admission");
        } catch (RuntimeException failure) {
            signingFailure = failure;
            auditedSigningScenarioContext.recordFailure(failure);
        }
    }

    @Then("the stable typed signing error {string} is returned")
    public void stableTypedSigningErrorIsReturned(String expectedReason) {
        RuntimeException failure = auditedSigningScenarioContext.requireFailure();
        if (SigningResultReplayUnavailableException.REASON.equals(expectedReason)) {
            SigningResultReplayUnavailableException typedFailure = assertInstanceOf(
                    SigningResultReplayUnavailableException.class, failure);
            assertEquals(expectedReason, typedFailure.getMessage());
            assertEquals(expectedReason, typedFailure.reason());
            assertNull(typedFailure.getCause());
            assertEquals(0, typedFailure.getSuppressed().length);
            return;
        }
        if (SigningAuditCommitFailureException.REASON.equals(expectedReason)) {
            SigningAuditCommitFailureException typedFailure = assertInstanceOf(
                    SigningAuditCommitFailureException.class, failure);
            assertEquals(expectedReason, typedFailure.getMessage());
            assertEquals(expectedReason, typedFailure.reason());
            return;
        }
        SigningJournalKeyUnavailableException typedFailure = assertInstanceOf(
                SigningJournalKeyUnavailableException.class, failure);
        assertEquals(expectedReason, typedFailure.getMessage());
        assertEquals(expectedReason, typedFailure.reason());
    }

    @Then("the error occurs before any durable journal reservation or KEY_SIGNING_INTENT")
    public void keyUnavailableErrorPrecedesAdmissionDurability() throws IOException {
        assertTrue(restrictedJournal.findCommittedOperation(
                new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ")).isEmpty());
        assertTrue(signingAuditOutbox.readSigningCommitted().isEmpty());
        assertEquals(0, journalDurabilityCalls);
        assertEquals(0, auditDurabilityCalls);
        assertEquals(0, responseReleaseCheckpoints);
        assertEquals(1, refusingKeyProvider.currentRefusalInvocations);
        assertEquals(0, refusingKeyProvider.historicalLookupInvocations);
        assertEquals(1, protocolLockAcquisitions);
        assertEquals(1, protocolLockReleases);
        try (AuditedSigningProtocolLock.Lease ignored = signingProtocolLock.acquire()) {
            assertTrue(Files.isRegularFile(signingProtocolLock.lockFilePath()));
        }
    }

    @Then("the returned error contains no key material, provider credential, provider-specific detail, exception message, or stack trace")
    public void returnedKeyUnavailableErrorIsSanitized() {
        assertNull(signingFailure.getCause());
        assertEquals(0, signingFailure.getSuppressed().length);
        SigningJournalKeyUnavailableException typedFailure = assertInstanceOf(
                SigningJournalKeyUnavailableException.class, signingFailure);
        String exposedFailure = typedFailure.getClass().getName()
                + '\n' + typedFailure.getMessage()
                + '\n' + typedFailure.reason();
        for (String forbidden : List.of(
                KEY_PROVIDER_CREDENTIAL,
                KEY_PROVIDER_DETAIL,
                KEY_PROVIDER_CAUSE_MESSAGE,
                KEY_PROVIDER_STACK_DETAIL,
                java.util.HexFormat.of().formatHex(expectedKeys.encryptionKey()),
                java.util.HexFormat.of().formatHex(expectedKeys.requestBindingKey()))) {
            assertFalse(exposedFailure.contains(forbidden));
            assertTrue(Arrays.stream(signingFailure.getStackTrace())
                    .noneMatch(frame -> frame.toString().contains(forbidden)));
        }
    }

    @Given("an audited signContent operation has a committed exact successful result and matching KEY_USED_FOR_SIGN")
    public void exactSuccessfulAuditedSigningIsCommitted() throws IOException {
        Files.createDirectory(fixtureRoot);
        replayCustody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        custodyDirectory,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                REPLAY_KEY_HANDLE::token,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        var generated = new GenerateKeyUseCase(
                        replayCustody,
                        new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                        Clock.fixed(Instant.parse("2026-02-06T07:08:09Z"), ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "historical-replay-key"));
        assertEquals(REPLAY_KEY_HANDLE, generated.keyHandle());

        byte[] historicalEncryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] historicalBindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] currentEncryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] currentBindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        Arrays.fill(historicalEncryptionKey, (byte) 0x15);
        Arrays.fill(historicalBindingKey, (byte) 0x51);
        Arrays.fill(currentEncryptionKey, (byte) 0x26);
        Arrays.fill(currentBindingKey, (byte) 0x62);
        rotatingKeyProvider = new RotatingAcceptanceKeyProvider(
                new SigningResultJournalKeys(
                        "signing-result-key-v1",
                        historicalEncryptionKey,
                        historicalBindingKey),
                new SigningResultJournalKeys(
                        "signing-result-key-v2",
                        currentEncryptionKey,
                        currentBindingKey));
        keyProvider = rotatingKeyProvider;

        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingSigningResultJournalDurability());
        signingAuditOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                outboxDirectory, new ObservingAuditOutboxDurability());
        signingProtocolLock = new RestrictedLocalAuditedSigningProtocolLockAdapter(
                journalDirectory.resolveSibling("signing-journal-lock"));
        JcaContentSigningAdapter initialProvider = new JcaContentSigningAdapter(replayCustody);
        originalSuccessfulSignature = KmsAcceptanceUseCaseFactory.auditedSigning(
                        (caller, keyHandle) -> {
                            assertEquals(CALLER_IDENTITY, caller);
                            assertEquals(REPLAY_KEY_HANDLE, keyHandle);
                        },
                        replayCustody,
                        keyProvider,
                        journal,
                        signingAuditOutbox,
                        (keyHandle, algorithm, content) -> {
                            providerInvocations++;
                            totalReplayScenarioProviderInvocations++;
                            return initialProvider.signContent(keyHandle, algorithm, content);
                        },
                        signingProtocolLock,
                        Clock.fixed(Instant.parse("2026-02-06T07:08:10Z"), ZoneOffset.UTC))
                .signContent(
                        CALLER_IDENTITY,
                        REPLAY_OPERATION_ID,
                        REPLAY_KEY_HANDLE,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        REPLAY_CONTENT);
        assertEquals(1, providerInvocations);
        assertEquals(1, totalReplayScenarioProviderInvocations);
        originalReplayOperation = journal
                .findCommittedAuditedOperation(REPLAY_OPERATION_ID)
                .orElseThrow();
        assertArrayEquals(
                originalSuccessfulSignature,
                assertInstanceOf(
                                SigningSuccessResult.class,
                                originalReplayOperation.terminalResult())
                        .derSignature());
        exactSigningEvents = signingAuditOutbox.readSigningCommitted();
        assertEquals(2, exactSigningEvents.size());
        providerInvocations = 0;
        authorizationInvocations = 0;
        journalDurabilityCalls = 0;
        auditDurabilityCalls = 0;
        protocolLockAcquisitions = 0;
        protocolLockReleases = 0;
        responseReleaseCheckpoints = 0;
    }

    @Given("the required historical AES-{int}-GCM decryption key is unavailable from the test external journal key provider")
    public void historicalReplayKeyIsUnavailable(int aesBits) {
        assertEquals(256, aesBits);
        rotatingKeyProvider.rotateAndWithholdHistoricalKey();
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingSigningResultJournalDurability());
        signingAuditOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                outboxDirectory, new ObservingAuditOutboxDurability());
        signingProtocolLock = new RestrictedLocalAuditedSigningProtocolLockAdapter(
                journalDirectory.resolveSibling("signing-journal-lock"));
        replayUnavailableUseCase = replayUseCase();
    }

    @Given("the test key provider models only the external port boundary and makes no production key-custody claim")
    public void keyProviderIsAcceptanceBoundaryOnly() {
        assertEquals(KmsSigningResultJournalSteps.class,
                rotatingKeyProvider.getClass().getEnclosingClass());
        assertEquals("signing-result-key-v2",
                rotatingKeyProvider.currentKeys().keyIdentifier());
        assertFalse(Files.exists(externalKeyDirectory));
        assertFalse(journalDirectory.equals(custodyDirectory));
        assertFalse(outboxDirectory.equals(custodyDirectory));
    }

    @When("the KMS attempts exact result replay")
    public void kmsAttemptsExactResultReplay() {
        replayedSignature = null;
        try {
            replayedSignature = invokeReplay(replayUnavailableUseCase);
            fail("Unavailable historical keys must fail exact result replay closed");
        } catch (RuntimeException failure) {
            signingFailure = failure;
            auditedSigningScenarioContext.recordFailure(failure);
        }
    }

    @Then("the replay-unavailable error grants no permission to re-sign")
    public void replayUnavailableDoesNotAuthorizeResigning() throws IOException {
        SigningResultReplayUnavailableException typedFailure = assertInstanceOf(
                SigningResultReplayUnavailableException.class, signingFailure);
        assertEquals("signing-result-key-v1",
                rotatingKeyProvider.lastHistoricalLookupIdentifier());
        assertFalse(typedFailure.getMessage().contains(KEY_PROVIDER_DETAIL));
        assertFalse(typedFailure.getMessage().contains(KEY_PROVIDER_CREDENTIAL));
        assertEquals(0, providerInvocations);
        assertEquals(1, totalReplayScenarioProviderInvocations);
        assertEquals(0, journalDurabilityCalls);
        assertEquals(0, auditDurabilityCalls);
        assertEquals(0, responseReleaseCheckpoints);
        assertEquals(1, protocolLockAcquisitions);
        assertEquals(1, protocolLockReleases);
        assertTrue(Files.isRegularFile(signingProtocolLock.lockFilePath()));
        assertNull(replayedSignature);
        assertRecordedStoresUnchanged();
    }

    @When("the exact historical AES-{int}-GCM key is restored and the exact retry is repeated")
    public void historicalReplayKeyIsRestored(int aesBits) {
        assertEquals(256, aesBits);
        rotatingKeyProvider.restoreHistoricalKey();
        replayedSignature = invokeReplay(replayUnavailableUseCase);
    }

    @Then("the KMS returns signature bytes identical to the original successful result")
    public void originalSuccessfulSignatureIsReplayed() throws IOException {
        assertArrayEquals(originalSuccessfulSignature, replayedSignature);
        assertEquals(2, authorizationInvocations);
        assertEquals(
                originalReplayOperation,
                journal.findCommittedAuditedOperation(REPLAY_OPERATION_ID).orElseThrow());
        assertEquals(exactSigningEvents, signingAuditOutbox.readSigningCommitted());
        assertEquals(1, responseReleaseCheckpoints);
        assertEquals(2, protocolLockAcquisitions);
        assertEquals(2, protocolLockReleases);
        assertRecordedStoresUnchanged();
    }

    @Then("the signing provider remains uninvoked across both retries")
    public void providerRemainsUninvokedAcrossRetries() {
        assertEquals(0, providerInvocations);
        assertEquals(1, totalReplayScenarioProviderInvocations);
        assertEquals(0, journalDurabilityCalls);
        assertEquals(0, auditDurabilityCalls);
    }

    @Given("the encrypted signing-result journal cannot reserve the bounded terminal-result capacity for a new SigningOperationId")
    public void encryptedJournalCannotReserveTerminalResultCapacity() throws IOException {
        independentExternalKeysAreSupplied();
        restrictedJournal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, EXHAUSTED_JOURNAL_MAX_BYTES);
        signingAuditOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                outboxDirectory, new ObservingAuditOutboxDurability());

        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        custodyDirectory,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                () -> KEY_HANDLE,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        var generatedKey = new GenerateKeyUseCase(
                        custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                        Clock.fixed(Instant.parse("2026-02-03T04:05:06Z"), ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        CALLER_IDENTITY,
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "journal-capacity-attempt-key"));
        assertEquals(new KeyHandle(KEY_HANDLE), generatedKey.keyHandle());

        JcaContentSigningAdapter realProvider = new JcaContentSigningAdapter(custody);
        signingProvider = (keyHandle, algorithm, content) -> {
            providerInvocations++;
            return realProvider.signContent(keyHandle, algorithm, content);
        };
        signingProtocolLock = new RestrictedLocalAuditedSigningProtocolLockAdapter(
                journalDirectory.resolveSibling("signing-journal-lock"));
        AuditedSigningProtocolLock observingProtocolLock = () -> {
            AuditedSigningProtocolLock.Lease realLease = signingProtocolLock.acquire();
            protocolLockAcquisitions++;
            return () -> {
                try {
                    realLease.close();
                } finally {
                    protocolLockReleases++;
                }
            };
        };
        capacityExhaustionUseCase = KmsAcceptanceUseCaseFactory.auditedSigning(
                (callerIdentity, keyHandle) -> {
                    authorizationInvocations++;
                    assertEquals(CALLER_IDENTITY, callerIdentity);
                    assertEquals(new KeyHandle(KEY_HANDLE), keyHandle);
                },
                custody,
                keyProvider,
                restrictedJournal,
                signingAuditOutbox,
                signingProvider,
                observingProtocolLock,
                Clock.fixed(Instant.parse("2026-02-03T04:05:07Z"), ZoneOffset.UTC),
                checkpoint -> {
                    if (checkpoint
                            == AuditedSigningCheckpoint.AFTER_RESPONSE_RELEASE_BEFORE_LOCK_RELEASE) {
                        responseReleaseCheckpoints++;
                    }
                });

        assertNull(journal);
        assertEquals(
                EXHAUSTED_JOURNAL_MAX_BYTES,
                restrictedJournal.maximumJournalBytes());
        assertTrue(Files.size(restrictedJournal.journalPath())
                < EXHAUSTED_JOURNAL_MAX_BYTES);
        assertTrue(Files.size(restrictedJournal.journalPath())
                        + 4L * RestrictedLocalSigningResultJournalAdapter.SEGMENT_SLOT_BYTES
                > EXHAUSTED_JOURNAL_MAX_BYTES);
        assertTrue(signingAuditOutbox.readSigningCommitted().isEmpty());
    }

    @Given("both durable-store byte sequences are recorded")
    public void bothDurableStoreByteSequencesAreRecorded() throws IOException {
        recordedJournalBytes = restrictedJournal == null
                ? LogicalSigningJournalEvidence.snapshot(journal)
                : LogicalSigningJournalEvidence.snapshot(restrictedJournal);
        recordedOutboxBytes = Files.readAllBytes(activeOutboxPath());
        auditedSigningScenarioContext.recordDurableStoreUnchangedAssertion(() -> {
            try {
                assertRecordedStoresUnchanged();
            } catch (IOException failure) {
                throw new AssertionError("Cannot verify durable-store bytes", failure);
            }
        });
        journalDurabilityCalls = 0;
        auditDurabilityCalls = 0;
    }

    @When("the caller attempts audited signContent")
    public void callerAttemptsAuditedSignContent() {
        try {
            capacityExhaustionUseCase.signContent(
                    CALLER_IDENTITY,
                    new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"),
                    new KeyHandle(KEY_HANDLE),
                    ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                    ORIGINAL_CONTENT);
            fail("Capacity exhaustion must reject the audited signing command");
        } catch (SigningJournalCapacityExhaustedException failure) {
            signingFailure = failure;
        }
    }

    @When("a command reuses that SigningOperationId with a different caller")
    public void commandReusesOperationWithDifferentCaller() {
        attemptContentConflict(
                binding.callerIdentity() + "-conflict",
                binding.keyHandle(),
                originalContent);
    }

    @When("a command reuses that SigningOperationId with a different KeyHandle")
    public void commandReusesOperationWithDifferentKeyHandle() {
        attemptContentConflict(binding.callerIdentity(), alternateKeyHandle, originalContent);
    }

    @When("a command reuses that SigningOperationId with a different original content")
    public void commandReusesOperationWithDifferentOriginalContent() {
        attemptContentConflict(
                binding.callerIdentity(),
                binding.keyHandle(),
                "different-original-content".getBytes(StandardCharsets.UTF_8));
    }

    @When("a command reuses that SigningOperationId with a different operation type")
    public void commandReusesOperationWithDifferentOperationType() {
        AuditedSigningProtocolLock.Lease lease = signingProtocolLock.acquire();
        protocolLockAcquisitions++;
        try {
            try {
                signingOperationAdmission.rejectConflict(new SigningRequestBinding(
                        binding.operationId(),
                        binding.callerIdentity(),
                        binding.keyHandle(),
                        SigningOperationKind.SIGN_PREHASHED,
                        binding.signingScheme(),
                        binding.fingerprint()));
                fail("Conflicting operation type must be rejected by canonical admission");
            } catch (SigningOperationIdConflictException failure) {
                signingFailure = failure;
            }
        } finally {
            try {
                lease.close();
            } finally {
                protocolLockReleases++;
            }
        }
    }

    @Then("the typed signing error {string} is returned")
    public void typedSigningErrorIsReturned(String expectedReason) {
        if (SigningJournalCapacityExhaustedException.REASON.equals(expectedReason)) {
            SigningJournalCapacityExhaustedException typedFailure =
                    assertInstanceOf(SigningJournalCapacityExhaustedException.class, signingFailure);
            assertEquals(expectedReason, typedFailure.reason());
            assertEquals(expectedReason, typedFailure.getMessage());
            return;
        }
        SigningOperationIdConflictException typedFailure =
                assertInstanceOf(SigningOperationIdConflictException.class, signingFailure);
        assertEquals(SigningOperationIdConflictException.REASON, expectedReason);
        assertEquals(expectedReason, typedFailure.reason());
        assertEquals(expectedReason, typedFailure.getMessage());
        assertEquals(0, journalDurabilityCalls);
        assertEquals(0, auditDurabilityCalls);
        assertEquals(0, responseReleaseCheckpoints);
        assertEquals(1, protocolLockAcquisitions);
        assertEquals(1, protocolLockReleases);
    }

    @Then("no KEY_SIGNING_INTENT is committed")
    public void noSigningIntentIsCommitted() {
        assertTrue(signingAuditOutbox.readSigningCommitted().isEmpty());
    }

    @Then("the signing provider is not invoked")
    public void signingProviderIsNotInvoked() {
        assertEquals(0, providerInvocations);
    }

    @Then("both durable stores remain unchanged")
    public void bothDurableStoresRemainUnchanged() throws IOException {
        if (restrictedJournal == null) {
            LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, journal);
        } else {
            LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, restrictedJournal);
        }
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(signingAuditOutbox.outboxPath()));
        assertEquals(1, authorizationInvocations);
        if (capacityExhaustionUseCase != null) {
            assertEquals(0, auditDurabilityCalls);
            assertEquals(0, responseReleaseCheckpoints);
            assertEquals(1, protocolLockAcquisitions);
            assertEquals(1, protocolLockReleases);
            assertTrue(restrictedJournal.findCommittedOperation(
                    new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ")).isEmpty());
            RestrictedLocalSigningResultJournalAdapter reopened =
                    new RestrictedLocalSigningResultJournalAdapter(
                            journalDirectory, keyProvider, EXHAUSTED_JOURNAL_MAX_BYTES);
            assertEquals(EXHAUSTED_JOURNAL_MAX_BYTES, reopened.maximumJournalBytes());
            LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, reopened);
            try (AuditedSigningProtocolLock.Lease ignored = signingProtocolLock.acquire()) {
                assertTrue(Files.isRegularFile(signingProtocolLock.lockFilePath()));
            }
        }
    }

    @Then("the result-journal bytes are unchanged")
    public void resultJournalBytesAreUnchanged() throws IOException {
        assertNull(journal);
        LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, restrictedJournal);
        assertEquals(0, journalDurabilityCalls);
    }

    @Then("the audit-outbox bytes are unchanged")
    public void auditOutboxBytesAreUnchanged() throws IOException {
        assertArrayEquals(
                recordedOutboxBytes,
                Files.readAllBytes(signingAuditOutbox.outboxPath()));
        assertEquals(0, auditDurabilityCalls);
    }

    @Then("reopening both stores yields the original binding and result unchanged")
    public void reopeningBothStoresYieldsOriginalBindingAndResult() throws IOException {
        RestrictedLocalSigningResultJournalAdapter reopenedJournal =
                new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        SigningJournalEvent.SigningCommitted reopened = reopenedJournal
                .findCommittedOperation(binding.operationId())
                .orElseThrow(() -> new AssertionError("Committed signing operation is missing"));
        assertEquals(binding, reopened.binding());
        assertEquals(exactResult, reopened.terminalResult());
        assertEquals(exactResult, reopenedJournal.committedResult(binding));

        SigningJournalEvent.SigningCommitted reopenedAudited = reopenedJournal
                .findCommittedAuditedOperation(binding.operationId())
                .orElseThrow(() -> new AssertionError("Audited signing operation is missing"));
        assertEquals(binding, reopenedAudited.binding());
        assertEquals(exactResult, reopenedAudited.terminalResult());
        RestrictedLocalSigningAuditOutboxAdapter reopenedOutbox =
                new RestrictedLocalSigningAuditOutboxAdapter(outboxDirectory);
        assertEquals(exactSigningEvents, reopenedOutbox.readSigningCommitted());
        assertEquals(2, reopenedOutbox.readSigningCommitted().size());
        LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, reopenedJournal);
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(reopenedOutbox.outboxPath()));
        try (AuditedSigningProtocolLock.Lease ignored = signingProtocolLock.acquire()) {
            assertTrue(Files.isRegularFile(signingProtocolLock.lockFilePath()));
        }
    }

    private Path activeOutboxPath() {
        return signingAuditOutbox.outboxPath();
    }

    private AuditedSignContentUseCase replayUseCase() {
        JcaContentSigningAdapter prohibitedProvider = new JcaContentSigningAdapter(replayCustody);
        AuditedSigningProtocolLock observingProtocolLock = () -> {
            AuditedSigningProtocolLock.Lease realLease = signingProtocolLock.acquire();
            protocolLockAcquisitions++;
            return () -> {
                try {
                    realLease.close();
                } finally {
                    protocolLockReleases++;
                }
            };
        };
        return KmsAcceptanceUseCaseFactory.auditedSigning(
                (caller, keyHandle) -> {
                    authorizationInvocations++;
                    assertEquals(CALLER_IDENTITY, caller);
                    assertEquals(REPLAY_KEY_HANDLE, keyHandle);
                },
                replayCustody,
                keyProvider,
                journal,
                signingAuditOutbox,
                (keyHandle, algorithm, content) -> {
                    providerInvocations++;
                    totalReplayScenarioProviderInvocations++;
                    return prohibitedProvider.signContent(keyHandle, algorithm, content);
                },
                observingProtocolLock,
                Clock.fixed(Instant.parse("2026-02-06T07:08:11Z"), ZoneOffset.UTC),
                checkpoint -> {
                    if (checkpoint
                            == AuditedSigningCheckpoint.AFTER_RESPONSE_RELEASE_BEFORE_LOCK_RELEASE) {
                        responseReleaseCheckpoints++;
                    }
                });
    }

    private static byte[] invokeReplay(AuditedSignContentUseCase useCase) {
        return useCase.signContent(
                CALLER_IDENTITY,
                REPLAY_OPERATION_ID,
                REPLAY_KEY_HANDLE,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                REPLAY_CONTENT);
    }

    private void assertRecordedStoresUnchanged() throws IOException {
        if (restrictedJournal == null) {
            LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, journal);
        } else {
            LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, restrictedJournal);
        }
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(signingAuditOutbox.outboxPath()));
    }

    private void attemptContentConflict(
            String conflictingCaller,
            KeyHandle conflictingHandle,
            byte[] conflictingContent) {
        try {
            conflictContentUseCase.signContent(
                    conflictingCaller,
                    binding.operationId(),
                    conflictingHandle,
                    ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                    conflictingContent);
            fail("Conflicting operation identity must be rejected before provider entry");
        } catch (SigningOperationIdConflictException failure) {
            signingFailure = failure;
        }
    }

    private byte[] readRestrictedJournalBytes() {
        try {
            return LogicalSigningJournalEvidence.allBytes(restrictedJournal);
        } catch (IOException failure) {
            throw new AssertionError(failure);
        }
    }

    private static byte[] hmac(byte[] key, byte[] value) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(value);
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || needle.length > haystack.length) {
            return false;
        }
        outer:
        for (int offset = 0; offset <= haystack.length - needle.length; offset++) {
            for (int index = 0; index < needle.length; index++) {
                if (haystack[offset + index] != needle[index]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    @After("@REQ-KMS-KEY-AUDIT-009 or @REQ-KMS-KEY-AUDIT-010 or @REQ-KMS-KEY-AUDIT-011 or @REQ-KMS-KEY-AUDIT-013 or @REQ-KMS-KEY-AUDIT-015")
    public void removeFixture() throws IOException {
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(fixtureRoot)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }


    private final class ObservingSigningResultJournalDurability
            implements SigningResultJournalDurability {
        private final FileChannelSigningResultJournalDurability delegate =
                new FileChannelSigningResultJournalDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            journalDurabilityCalls++;
            delegate.forceFile(channel);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            journalDurabilityCalls++;
            delegate.forceDirectory(directory);
        }
    }

    private final class ObservingAuditOutboxDurability implements AuditOutboxDurability {
        private final FileChannelAuditOutboxDurability delegate =
                new FileChannelAuditOutboxDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            auditDurabilityCalls++;
            delegate.forceFile(channel);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            auditDurabilityCalls++;
            delegate.forceDirectory(directory);
        }
    }

    private static final class RotatingAcceptanceKeyProvider
            implements SigningResultJournalKeyProvider {
        private final SigningResultJournalKeys historicalKeys;
        private final SigningResultJournalKeys nextKeys;
        private SigningResultJournalKeys currentKeys;
        private boolean historicalAvailable = true;
        private String lastHistoricalLookupIdentifier;

        private RotatingAcceptanceKeyProvider(
                SigningResultJournalKeys historicalKeys,
                SigningResultJournalKeys nextKeys) {
            this.historicalKeys = historicalKeys;
            this.nextKeys = nextKeys;
            this.currentKeys = historicalKeys;
        }

        private void rotateAndWithholdHistoricalKey() {
            currentKeys = nextKeys;
            historicalAvailable = false;
        }

        private void restoreHistoricalKey() {
            historicalAvailable = true;
        }

        private String lastHistoricalLookupIdentifier() {
            return lastHistoricalLookupIdentifier;
        }

        @Override
        public SigningResultJournalKeys currentKeys() {
            return currentKeys;
        }

        @Override
        public SigningResultJournalKeys historicalKeysFor(String retainedKeyIdentifier) {
            lastHistoricalLookupIdentifier = retainedKeyIdentifier;
            if (historicalKeys.keyIdentifier().equals(retainedKeyIdentifier)) {
                if (!historicalAvailable) {
                    throw new IllegalStateException(
                            KEY_PROVIDER_DETAIL + ": " + KEY_PROVIDER_CREDENTIAL);
                }
                return historicalKeys;
            }
            return nextKeys.keyIdentifier().equals(retainedKeyIdentifier) ? nextKeys : null;
        }

        @Override
        public SigningResultJournalKeys keysFor(String keyIdentifier) {
            return historicalKeysFor(keyIdentifier);
        }
    }

    private static final class RefusingAcceptanceKeyProvider
            implements SigningResultJournalKeyProvider {
        private final SigningResultJournalKeyProvider delegate;
        private boolean refuseCurrentMaterial;
        private int currentRefusalInvocations;
        private int historicalLookupInvocations;

        private RefusingAcceptanceKeyProvider(SigningResultJournalKeyProvider delegate) {
            this.delegate = delegate;
        }

        private void refuseCurrentMaterial() {
            refuseCurrentMaterial = true;
        }

        @Override
        public SigningResultJournalKeys currentKeys() {
            if (!refuseCurrentMaterial) {
                return delegate.currentKeys();
            }
            currentRefusalInvocations++;
            RuntimeException sensitiveCause = new IllegalStateException(
                    KEY_PROVIDER_CAUSE_MESSAGE);
            sensitiveCause.setStackTrace(new StackTraceElement[] {
                new StackTraceElement(
                        KEY_PROVIDER_STACK_DETAIL, "load", "ExternalKeyProvider.java", 73)
            });
            throw new IllegalStateException(
                    KEY_PROVIDER_DETAIL + ": " + KEY_PROVIDER_CREDENTIAL,
                    sensitiveCause);
        }

        @Override
        public SigningResultJournalKeys keysFor(String keyIdentifier) {
            historicalLookupInvocations++;
            return delegate.keysFor(keyIdentifier);
        }
    }

    private record ExternalFixtureKeyProvider(
            String keyIdentifier,
            Path encryptionKeyPath,
            Path requestBindingKeyPath) implements SigningResultJournalKeyProvider {
        @Override
        public SigningResultJournalKeys currentKeys() {
            return load(keyIdentifier);
        }

        @Override
        public SigningResultJournalKeys keysFor(String requestedKeyIdentifier) {
            if (!keyIdentifier.equals(requestedKeyIdentifier)) {
                return null;
            }
            return load(requestedKeyIdentifier);
        }

        private SigningResultJournalKeys load(String requestedKeyIdentifier) {
            try {
                return new SigningResultJournalKeys(
                        requestedKeyIdentifier,
                        Files.readAllBytes(encryptionKeyPath),
                        Files.readAllBytes(requestBindingKeyPath));
            } catch (IOException failure) {
                throw new IllegalStateException("External acceptance key material is unavailable", failure);
            }
        }
    }
}
