package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.AuditedSigningScenarioContext;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.journal.EventSourcingSigningResultJournalAdapter;
import java.security.SecureRandom;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningSuccessResult;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public class KmsSigningResponseLossSteps {
    private static final String CALLER = "certificate-service";
    private static final KeyHandle KEY_HANDLE = new KeyHandle("cmVzcG9uc2UtbG9zcy1rZXk");
    private static final SigningOperationId OPERATION_ID =
            new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
    private static final byte[] CONTENT = "hello-world".getBytes(StandardCharsets.UTF_8);
    private static final Instant CREATED_AT = Instant.parse("2026-02-03T04:05:06Z");
    private static final Instant COMPLETED_AT = Instant.parse("2026-02-03T04:05:07Z");

    private final AuditedSigningScenarioContext auditedSigningScenarioContext;
    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-signing-response-loss-" + UUID.randomUUID());
    private final Path custodyDirectory = fixtureRoot.resolve("restricted-custody");
    private final Path generationOutboxDirectory = fixtureRoot.resolve("generation-audit-outbox");
    private final Path signingOutboxDirectory = fixtureRoot.resolve("signing-audit-outbox");
    private final Path journalDirectory = fixtureRoot.resolve("signing-result-journal");
    private final Path externalKeyDirectory = fixtureRoot.resolve("external-journal-keys");

    private PlainFileKeyStoreAdapter custody;
    private SigningResultJournalKeyProvider keyProvider;
    private EventSourcingSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter outbox;
    private SigningJournalEvent.SigningCommitted committedOperation;
    private List<SigningAuditEvent> committedEvents;
    private byte[] lostResponse;
    private Map<String, byte[]> recordedJournalBytes = Map.of();
    private byte[] recordedOutboxBytes;
    private byte[] replayedResponse;
    private int initialProviderInvocations;
    private int retryProviderInvocations;
    private int retryAuthorizations;
    private boolean responseDelivered;

    public KmsSigningResponseLossSteps(
            AuditedSigningScenarioContext auditedSigningScenarioContext) {
        this.auditedSigningScenarioContext = auditedSigningScenarioContext;
    }

    @Given("an audited signContent operation has a committed successful result and matching KEY_USED_FOR_SIGN")
    public void successfulAuditedSigningIsCommitted() throws IOException {
        Files.createDirectory(fixtureRoot);
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration,
                KEY_HANDLE::token,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        new GenerateKeyUseCase(
                        custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                        Clock.fixed(CREATED_AT, ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "response-loss-signing-key"));

        Files.createDirectory(
                externalKeyDirectory,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] requestBindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        for (int index = 0; index < SigningResultJournalKeys.KEY_BYTES; index++) {
            encryptionKey[index] = (byte) (0x31 + index);
            requestBindingKey[index] = (byte) (0x61 + index);
        }
        Path encryptionKeyPath = externalKeyDirectory.resolve("journal-aes.key");
        Path requestBindingKeyPath = externalKeyDirectory.resolve("request-binding-hmac.key");
        Files.write(encryptionKeyPath, encryptionKey, StandardOpenOption.CREATE_NEW);
        Files.write(requestBindingKeyPath, requestBindingKey, StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(encryptionKeyPath, PosixFilePermissions.fromString("rw-------"));
        Files.setPosixFilePermissions(requestBindingKeyPath, PosixFilePermissions.fromString("rw-------"));
        keyProvider = new ExternalReplayKeyProvider(
                "response-loss-key-v1", encryptionKeyPath, requestBindingKeyPath);
        journal = new EventSourcingSigningResultJournalAdapter(journalDirectory, keyProvider, new SecureRandom());
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);

        JcaContentSigningAdapter provider = new JcaContentSigningAdapter(custody);
        lostResponse = useCase(
                        journal,
                        outbox,
                        (keyHandle, algorithm, content) -> {
                            initialProviderInvocations++;
                            return provider.signContent(keyHandle, algorithm, content);
                        },
                        false)
                .signContent(
                        CALLER,
                        OPERATION_ID,
                        KEY_HANDLE,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        CONTENT);
        committedOperation = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        committedEvents = outbox.readSigningCommitted();
        assertEquals(1, initialProviderInvocations);
        assertEquals(2, committedEvents.size());
        assertInstanceOf(SigningIntentAuditEvent.class, committedEvents.getFirst());
        SigningSuccessAuditEvent terminal =
                assertInstanceOf(SigningSuccessAuditEvent.class, committedEvents.getLast());
        assertEquals(committedOperation.terminalResultCommitment(), terminal.terminalResultCommitment());
    }

    @Given("the caller did not receive the original response")
    public void callerDidNotReceiveOriginalResponse() {
        assertTrue(lostResponse.length > 0);
        assertEquals(false, responseDelivered);
    }

    @Given("the exact DER signature bytes and durable-store bytes are recorded")
    public void exactSignatureAndStoreBytesAreRecorded() throws IOException {
        assertArrayEquals(
                lostResponse,
                assertInstanceOf(SigningSuccessResult.class, committedOperation.terminalResult())
                        .derSignature());
        recordedJournalBytes = LogicalSigningJournalEvidence.snapshot(journal);
        recordedOutboxBytes = Files.readAllBytes(outbox.outboxPath());
    }

    @When("the same authorized caller retries the exact command with the same SigningOperationId")
    public void sameAuthorizedCallerRetriesAfterReopen() {
        if (journal == null) {
            return;
        }
        journal = new EventSourcingSigningResultJournalAdapter(journalDirectory, keyProvider, new SecureRandom());
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);
        replayedResponse = useCase(
                        journal,
                        outbox,
                        (keyHandle, algorithm, content) -> {
                            retryProviderInvocations++;
                            return fail("Response-loss replay must not invoke the signing provider");
                        },
                        true)
                .signContent(
                        CALLER,
                        OPERATION_ID,
                        KEY_HANDLE,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        CONTENT);
    }

    @Then("the KMS returns the exact recorded DER signature bytes")
    public void exactRecordedSignatureIsReturned() {
        assertEquals(1, retryAuthorizations, "the retry must be freshly authorized");
        assertArrayEquals(lostResponse, replayedResponse);
    }

    @Then("the signing provider is not invoked again")
    public void signingProviderIsNotInvokedAgain() {
        assertEquals(1, initialProviderInvocations);
        assertEquals(0, retryProviderInvocations);
    }

    @Then("exactly one KEY_SIGNING_INTENT and one KEY_USED_FOR_SIGN exist")
    public void exactlyOneIntentAndSuccessExist() {
        List<SigningAuditEvent> reopenedEvents = outbox.readSigningCommitted();
        assertEquals(1, reopenedEvents.stream().filter(SigningIntentAuditEvent.class::isInstance).count());
        assertEquals(1, reopenedEvents.stream().filter(SigningSuccessAuditEvent.class::isInstance).count());
        assertEquals(committedEvents, reopenedEvents);
    }

    @Then("neither durable store is changed")
    public void neitherStoreIsChanged() throws IOException {
        if (journal == null) {
            auditedSigningScenarioContext.assertDurableStoresUnchanged();
            return;
        }
        LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, journal);
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(outbox.outboxPath()));
        assertEquals(committedOperation,
                journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow());
    }

    @Then("reopening both stores preserves the same exact replay result")
    public void anotherReopenPreservesExactReplay() throws IOException {
        EventSourcingSigningResultJournalAdapter reopenedJournal =
                new EventSourcingSigningResultJournalAdapter(journalDirectory, keyProvider, new SecureRandom());
        RestrictedLocalSigningAuditOutboxAdapter reopenedOutbox =
                new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);
        int authorizationsBefore = retryAuthorizations;
        byte[] replayAfterAnotherReopen = useCase(
                        reopenedJournal,
                        reopenedOutbox,
                        (keyHandle, algorithm, content) -> {
                            retryProviderInvocations++;
                            return fail("Replay after another reopen must not invoke the provider");
                        },
                        true)
                .signContent(
                        CALLER,
                        OPERATION_ID,
                        KEY_HANDLE,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        CONTENT);

        assertEquals(authorizationsBefore + 1, retryAuthorizations);
        assertArrayEquals(lostResponse, replayAfterAnotherReopen);
        assertEquals(0, retryProviderInvocations);
        assertEquals(committedOperation,
                reopenedJournal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow());
        assertEquals(committedEvents, reopenedOutbox.readSigningCommitted());
        LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, reopenedJournal);
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(reopenedOutbox.outboxPath()));
    }

    private AuditedSignContentUseCase useCase(
            EventSourcingSigningResultJournalAdapter resultJournal,
            RestrictedLocalSigningAuditOutboxAdapter auditOutbox,
            com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort provider,
            boolean retry) {
        return new AuditedSignContentUseCase(
                (caller, keyHandle) -> {
                    assertEquals(CALLER, caller);
                    assertEquals(KEY_HANDLE, keyHandle);
                    if (retry) {
                        retryAuthorizations++;
                    }
                },
                custody,
                keyProvider,
                resultJournal,
                auditOutbox,
                provider,
                new RestrictedLocalAuditedSigningProtocolLockAdapter(
                        journalDirectory.resolveSibling("signing-journal-lock")),
                Clock.fixed(COMPLETED_AT, ZoneOffset.UTC));
    }

    @After("@REQ-KMS-KEY-AUDIT-008")
    public void removeFixture() throws IOException {
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(fixtureRoot)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private record ExternalReplayKeyProvider(
            String keyIdentifier,
            Path encryptionKeyPath,
            Path requestBindingKeyPath) implements SigningResultJournalKeyProvider {
        @Override
        public SigningResultJournalKeys currentKeys() {
            return load(keyIdentifier);
        }

        @Override
        public SigningResultJournalKeys keysFor(String requestedKeyIdentifier) {
            return keyIdentifier.equals(requestedKeyIdentifier) ? load(requestedKeyIdentifier) : null;
        }

        private SigningResultJournalKeys load(String requestedKeyIdentifier) {
            try {
                return new SigningResultJournalKeys(
                        requestedKeyIdentifier,
                        Files.readAllBytes(encryptionKeyPath),
                        Files.readAllBytes(requestBindingKeyPath));
            } catch (IOException failure) {
                throw new IllegalStateException("External replay journal keys are unavailable", failure);
            }
        }
    }
}
