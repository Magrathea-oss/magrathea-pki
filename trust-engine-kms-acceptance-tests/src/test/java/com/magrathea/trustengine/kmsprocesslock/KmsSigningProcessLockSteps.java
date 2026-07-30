package com.magrathea.trustengine.kmsprocesslock;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningCheckpoint;
import com.magrathea.trustengine.application.kms.signing.CommittedAuditedSigningOperation;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.signing.SigningJournalLockUnavailableException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.infrastructure.kms.audit.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalDurability;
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
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

public final class KmsSigningProcessLockSteps {
    private static final String CALLER_A = "certificate-service-process-a";
    private static final int EXPECTED_PROCESS_B_EXIT = 23;
    private static final Instant CREATED_AT = Instant.parse("2026-02-05T06:07:08Z");
    private static final Instant SIGNED_AT = Instant.parse("2026-02-05T06:07:09Z");

    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"),
            "magrathea-signing-process-lock-" + UUID.randomUUID());
    private final Path custodyDirectory = fixtureRoot.resolve("custody");
    private final Path generationOutboxDirectory = fixtureRoot.resolve("generation-outbox");
    private final Path journalDirectory = fixtureRoot.resolve("signing-journal");
    private final Path lockDirectory = fixtureRoot.resolve("signing-journal-lock");
    private final Path signingOutboxDirectory = fixtureRoot.resolve("signing-outbox");
    private final Path externalKeyDirectory = fixtureRoot.resolve("external-journal-keys");
    private final Path encryptionKeyPath = externalKeyDirectory.resolve("journal-aes.key");
    private final Path requestBindingKeyPath = externalKeyDirectory.resolve("request-hmac.key");
    private final CountDownLatch authorizationReached = new CountDownLatch(1);
    private final CountDownLatch intentCommitted = new CountDownLatch(1);
    private final CountDownLatch processAMayResume = new CountDownLatch(1);
    private final List<String> durableOrder = new ArrayList<>();

    private PlainFileKeyStoreAdapter custody;
    private GenerateKeyResult generatedKey;
    private SigningResultJournalKeyProvider keyProvider;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter outbox;
    private RestrictedLocalAuditedSigningProtocolLockAdapter protocolLock;
    private SigningOperationId operationA;
    private SigningOperationId operationB;
    private KeyHandle keyHandle;
    private byte[] contentA;
    private byte[] contentB;
    private ExecutorService processAExecutor;
    private Future<byte[]> processAFuture;
    private Process processB;
    private String processBOutput;
    private Map<String, String> processBEvidence = Map.of();
    private Map<String, byte[]> recordedJournalBytes = Map.of();
    private byte[] recordedOutboxBytes;
    private byte[] releasedSignature;
    private byte[] providerSignature;
    private long processAPid;
    private long processBPid;
    private int processAAuthorizations;
    private int processAProviderInvocations;
    private boolean protocolActive;
    private boolean responseReleaseGateObservedWhileLocked;
    private boolean lockReleasedAfterResponseGate;

    @Given("independent KMS processes A and B target the same new encrypted signing-result journal and new durable local audit outbox")
    public void independentProcessesTargetSameStores() throws IOException {
        Files.createDirectory(fixtureRoot);
        keyHandle = new KeyHandle("KH-001");
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        custodyDirectory,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                keyHandle::token,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        generatedKey = new GenerateKeyUseCase(
                        custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                        Clock.fixed(CREATED_AT, ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "process-lock-signing-key"));
        assertEquals(keyHandle, generatedKey.keyHandle());

        Files.createDirectory(
                externalKeyDirectory,
                PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwx------")));
        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] requestBindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        Arrays.fill(encryptionKey, (byte) 0x53);
        Arrays.fill(requestBindingKey, (byte) 0x2c);
        Files.write(encryptionKeyPath, encryptionKey, StandardOpenOption.CREATE_NEW);
        Files.write(requestBindingKeyPath, requestBindingKey, StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(
                encryptionKeyPath, PosixFilePermissions.fromString("rw-------"));
        Files.setPosixFilePermissions(
                requestBindingKeyPath, PosixFilePermissions.fromString("rw-------"));
        keyProvider = new ExternalProcessKeyProvider(
                "process-lock-journal-key-v1", encryptionKeyPath, requestBindingKeyPath);
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingJournalDurability());
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(
                signingOutboxDirectory, new ObservingAuditDurability());
        processAPid = ProcessHandle.current().pid();
    }

    @Given("both processes use the same owner-only signing-journal OS lock")
    public void bothProcessesUseSameOwnerOnlyLock() throws IOException {
        protocolLock = new RestrictedLocalAuditedSigningProtocolLockAdapter(lockDirectory);
        Path lockFile = protocolLock.lockFilePath();
        assertTrue(Files.isRegularFile(lockFile, LinkOption.NOFOLLOW_LINKS));
        assertFalse(Files.isSymbolicLink(lockFile));
        assertEquals(
                PosixFilePermissions.fromString("rw-------"),
                Files.getPosixFilePermissions(lockFile, LinkOption.NOFOLLOW_LINKS));
        assertEquals(
                1L,
                ((Number) Files.getAttribute(
                                lockFile, "unix:nlink", LinkOption.NOFOLLOW_LINKS))
                        .longValue());
        assertEquals(0L, Files.size(lockFile), "the lock file must contain no protocol state");
    }

    @Given("process A has audited signContent operation {string} for KeyHandle {string}, content {string}, and SHA_{int}_WITH_ECDSA")
    public void processAHasAuditedOperation(
            String operationToken,
            String expectedHandle,
            String content,
            int digestBits) {
        assertEquals(256, digestBits);
        operationA = new SigningOperationId(operationToken);
        assertEquals(expectedHandle, keyHandle.token());
        contentA = content.getBytes(StandardCharsets.UTF_8);
    }

    @Given("process B has audited signContent operation {string} for the same KeyHandle, content {string}, and SHA_{int}_WITH_ECDSA")
    public void processBHasDifferentAuditedOperation(
            String operationToken,
            String content,
            int digestBits) {
        assertEquals(256, digestBits);
        operationB = new SigningOperationId(operationToken);
        assertNotEquals(operationA, operationB);
        contentB = content.getBytes(StandardCharsets.UTF_8);
    }

    @When("process A acquires the exclusive OS lock before admission")
    public void processAAcquiresBeforeAdmission() throws InterruptedException {
        processAExecutor = Executors.newSingleThreadExecutor();
        durableOrder.clear();
        protocolActive = true;
        JcaContentSigningAdapter realProvider = new JcaContentSigningAdapter(custody);
        AuditedSignContentUseCase coordinator = new AuditedSignContentUseCase(
                (caller, requestedHandle) -> {
                    assertLockUnavailable();
                    processAAuthorizations++;
                    assertEquals(CALLER_A, caller);
                    assertEquals(keyHandle, requestedHandle);
                    authorizationReached.countDown();
                },
                custody,
                keyProvider,
                journal,
                outbox,
                (requestedHandle, algorithm, exactContent) -> {
                    assertEquals(List.of("reservation", "intent"), List.copyOf(durableOrder));
                    processAProviderInvocations++;
                    providerSignature = realProvider.signContent(
                            requestedHandle, algorithm, exactContent);
                    return providerSignature.clone();
                },
                protocolLock,
                Clock.fixed(SIGNED_AT, ZoneOffset.UTC),
                checkpoint -> {
                    if (checkpoint == AuditedSigningCheckpoint.AFTER_INTENT_COMMIT_BEFORE_PROVIDER) {
                        intentCommitted.countDown();
                        awaitResume();
                    }
                    if (checkpoint
                            == AuditedSigningCheckpoint.AFTER_RESPONSE_RELEASE_BEFORE_LOCK_RELEASE) {
                        assertEquals(
                                List.of("reservation", "intent", "result", "terminal-audit"),
                                List.copyOf(durableOrder));
                        assertLockUnavailable();
                        responseReleaseGateObservedWhileLocked = true;
                    }
                });
        processAFuture = processAExecutor.submit(() -> coordinator.signContent(
                CALLER_A,
                operationA,
                keyHandle,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                contentA));
        assertTrue(
                authorizationReached.await(10, TimeUnit.SECONDS),
                "process A did not reach authorization while owning the lock");
        assertEquals(1, processAAuthorizations);
    }

    @When("process A durably commits its journal reservation and KEY_SIGNING_INTENT, then pauses before provider invocation")
    public void processAPausesAfterDurableIntent() throws InterruptedException, IOException {
        if (!intentCommitted.await(10, TimeUnit.SECONDS)) {
            if (processAFuture.isDone()) {
                try {
                    processAFuture.get();
                } catch (ExecutionException failure) {
                    throw new AssertionError(
                            "process A failed before its durable-intent checkpoint",
                            failure.getCause());
                }
            }
            throw new AssertionError("process A did not pause after its durable intent");
        }
        assertFalse(processAFuture.isDone());
        assertEquals(0, processAProviderInvocations);
        assertEquals(5, journal.logicalJournalPaths().size());
        assertEquals(8L, Files.size(journal.journalPath()));
        assertEquals(1L, journal.logicalJournalPaths().stream()
                .filter(path -> path.getFileName().toString().endsWith(
                        RestrictedLocalSigningResultJournalAdapter.PRIMARY_RESERVATION_SUFFIX))
                .count());
        List<SigningAuditEvent> events = outbox.readSigningCommitted();
        assertEquals(1, events.size());
        assertEquals(operationA, assertInstanceOf(SigningIntentAuditEvent.class, events.getFirst())
                .eventId()
                .operationId());
    }

    @When("both durable-store byte sequences are recorded")
    public void bothStoreByteSequencesAreRecorded() throws IOException {
        recordedJournalBytes = snapshot(journal);
        recordedOutboxBytes = Files.readAllBytes(outbox.outboxPath());
    }

    @When("process B attempts its different valid SigningOperationId while process A is paused")
    public void processBAttemptsWhileProcessAIsPaused() throws Exception {
        String javaExecutable = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String testClassPath = System.getProperty(
                "surefire.test.class.path", System.getProperty("java.class.path"));
        ProcessBuilder builder = new ProcessBuilder(
                javaExecutable,
                "-cp",
                testClassPath,
                SigningProcessB.class.getName(),
                custodyDirectory.toString(),
                journalDirectory.toString(),
                signingOutboxDirectory.toString(),
                lockDirectory.toString(),
                encryptionKeyPath.toString(),
                requestBindingKeyPath.toString(),
                "process-lock-journal-key-v1",
                operationB.token(),
                keyHandle.token(),
                new String(contentB, StandardCharsets.UTF_8));
        builder.redirectErrorStream(true);
        processB = builder.start();
        processBPid = processB.pid();
        assertTrue(processB.waitFor(10, TimeUnit.SECONDS), "independent process B did not exit");
        processBOutput = new String(processB.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        processBEvidence = parseEvidence(processBOutput);
        System.out.printf(
                "PROCESS_EVIDENCE A_PID=%d B_PID=%d B_PARENT_PID=%s B_EXIT=%d DISTINCT=%s%n",
                processAPid,
                processBPid,
                processBEvidence.get("PROCESS_B_PARENT_PID"),
                processB.exitValue(),
                processAPid != processBPid);
    }

    @Then("process B receives the stable typed signing error {string}")
    public void processBReceivesStableTypedError(String expectedReason) {
        assertEquals(EXPECTED_PROCESS_B_EXIT, processB.exitValue(), processBOutput);
        assertEquals(Long.toString(processBPid), processBEvidence.get("PROCESS_B_PID"));
        assertEquals(Long.toString(processAPid), processBEvidence.get("PROCESS_B_PARENT_PID"));
        assertNotEquals(processAPid, processBPid);
        assertEquals(expectedReason, processBEvidence.get("ERROR_REASON"));
        assertEquals(SigningJournalLockUnavailableException.class.getName(),
                processBEvidence.get("FAILURE_CLASS"));
        assertEquals(SigningJournalLockUnavailableException.REASON, expectedReason);
    }

    @Then("process B fails before its authorization is evaluated or its signing provider is invoked")
    public void processBFailsBeforeAuthorizationOrProvider() {
        assertEquals("0", processBEvidence.get("AUTHORIZATIONS"));
        assertEquals("0", processBEvidence.get("PROVIDER_INVOCATIONS"));
        assertEquals(0, processAProviderInvocations);
    }

    @Then("both durable-store byte sequences remain unchanged by process B")
    public void storesRemainUnchangedByProcessB() throws IOException {
        assertSnapshotEquals(recordedJournalBytes, snapshot(journal));
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(outbox.outboxPath()));
    }

    @Then("after process B exits, process A remains the sole lock owner")
    public void processARemainsSoleLockOwner() {
        assertFalse(processB.isAlive());
        assertFalse(processAFuture.isDone());
        assertLockUnavailable();
    }

    @When("process A resumes the audited signing protocol")
    public void processAResumes() throws Exception {
        processAMayResume.countDown();
        try {
            releasedSignature = processAFuture.get(10, TimeUnit.SECONDS);
        } catch (ExecutionException failure) {
            throw new AssertionError("process A failed after process B exited", failure.getCause());
        }
        protocolActive = false;
        try (var lease = protocolLock.acquire()) {
            lockReleasedAfterResponseGate = responseReleaseGateObservedWhileLocked;
        }
    }

    @Then("process A's signing provider is invoked exactly once")
    public void processAProviderIsInvokedExactlyOnce() {
        assertEquals(1, processAProviderInvocations);
    }

    @Then("process A's exact DER-encoded ECDSA-Sig-Value is durably committed in the encrypted journal")
    public void exactDerSignatureIsCommitted() throws Exception {
        CommittedAuditedSigningOperation operation =
                journal.findCommittedAuditedOperation(operationA).orElseThrow();
        byte[] exactStored = assertInstanceOf(SigningSuccessResult.class, operation.terminalResult())
                .derSignature();
        assertArrayEquals(providerSignature, exactStored);
        assertArrayEquals(providerSignature, releasedSignature);
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(
                        ((GeneratedAsymmetricKey) generatedKey).subjectPublicKeyInfo())));
        verifier.update(contentA);
        assertTrue(verifier.verify(exactStored));
    }

    @Then("the matching KEY_USED_FOR_SIGN terminal audit event is durably committed after the exact result")
    public void matchingTerminalAuditFollowsExactResult() {
        assertEquals(
                List.of("reservation", "intent", "result", "terminal-audit"),
                durableOrder);
        List<SigningAuditEvent> events = outbox.readSigningCommitted();
        assertEquals(2, events.size());
        SigningSuccessAuditEvent success =
                assertInstanceOf(SigningSuccessAuditEvent.class, events.getLast());
        assertEquals(operationA, success.eventId().operationId());
        assertEquals(
                journal.findCommittedAuditedOperation(operationA).orElseThrow()
                        .terminalResultCommitment(),
                success.terminalResultCommitment());
    }

    @Then("process A releases the exact signature response only after both commits while still holding the exclusive OS lock")
    public void responseReleaseOccursAfterCommitsWhileLocked() {
        assertTrue(responseReleaseGateObservedWhileLocked);
        assertArrayEquals(providerSignature, releasedSignature);
    }

    @Then("process A releases the OS lock only after releasing the response")
    public void lockIsReleasedAfterResponseGate() {
        assertTrue(lockReleasedAfterResponseGate);
    }

    @Then("reopening the journal yields only process A's reservation and exact terminal result, with no record for process B")
    public void reopenedJournalContainsOnlyProcessA() {
        RestrictedLocalSigningResultJournalAdapter reopened =
                new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        CommittedAuditedSigningOperation processA =
                reopened.findCommittedAuditedOperation(operationA).orElseThrow();
        assertEquals(operationA, processA.binding().operationId());
        assertTrue(processA.reservationCommitment().matches("[0-9a-f]{64}"));
        assertTrue(reopened.findCommittedOperation(operationB).isEmpty());
        assertTrue(reopened.findCommittedAuditedOperation(operationB).isEmpty());
    }

    @Then("reopening the audit outbox yields only process A's KEY_SIGNING_INTENT and KEY_USED_FOR_SIGN, with no event for process B")
    public void reopenedOutboxContainsOnlyProcessA() throws IOException {
        RestrictedLocalSigningAuditOutboxAdapter reopened =
                new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);
        List<SigningAuditEvent> events = reopened.readSigningCommitted();
        assertEquals(2, events.size());
        assertTrue(events.stream().allMatch(event -> event.eventId().operationId().equals(operationA)));
        assertEquals(1L, events.stream().filter(SigningIntentAuditEvent.class::isInstance).count());
        assertEquals(1L, events.stream().filter(SigningSuccessAuditEvent.class::isInstance).count());
        assertTrue(events.stream()
                .flatMap(event -> Arrays.stream(event.getClass().getRecordComponents()))
                .map(component -> component.getName().toLowerCase(java.util.Locale.ROOT))
                .noneMatch(name -> name.contains("lock") || name.contains("lease") || name.contains("owner")));
        assertEquals(0L, Files.size(protocolLock.lockFilePath()));
    }

    @After("@REQ-KMS-KEY-AUDIT-012")
    public void removeFixture() throws IOException {
        processAMayResume.countDown();
        if (processB != null && processB.isAlive()) {
            processB.destroyForcibly();
        }
        if (processAFuture != null && !processAFuture.isDone()) {
            processAFuture.cancel(true);
        }
        if (processAExecutor != null) {
            processAExecutor.shutdownNow();
        }
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(fixtureRoot)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private void assertLockUnavailable() {
        RestrictedLocalAuditedSigningProtocolLockAdapter competing =
                new RestrictedLocalAuditedSigningProtocolLockAdapter(lockDirectory);
        SigningJournalLockUnavailableException failure = assertThrows(
                SigningJournalLockUnavailableException.class, competing::acquire);
        assertEquals(SigningJournalLockUnavailableException.REASON, failure.reason());
    }

    private void awaitResume() {
        try {
            assertTrue(
                    processAMayResume.await(20, TimeUnit.SECONDS),
                    "process A was not resumed by the scenario");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("process A fixture was interrupted", interrupted);
        }
    }

    private static Map<String, String> parseEvidence(String output) {
        Map<String, String> evidence = new LinkedHashMap<>();
        output.lines()
                .filter(line -> line.contains("="))
                .forEach(line -> {
                    int separator = line.indexOf('=');
                    evidence.put(line.substring(0, separator), line.substring(separator + 1));
                });
        return Map.copyOf(evidence);
    }

    private static Map<String, byte[]> snapshot(
            RestrictedLocalSigningResultJournalAdapter selectedJournal) throws IOException {
        Map<String, byte[]> snapshot = new LinkedHashMap<>();
        for (Path path : selectedJournal.logicalJournalPaths()) {
            snapshot.put(path.getFileName().toString(), Files.readAllBytes(path));
        }
        return Map.copyOf(snapshot);
    }

    private static void assertSnapshotEquals(
            Map<String, byte[]> expected,
            Map<String, byte[]> actual) {
        assertEquals(expected.keySet(), actual.keySet());
        expected.forEach((name, bytes) -> assertArrayEquals(bytes, actual.get(name), name));
    }

    private final class ObservingJournalDurability implements SigningResultJournalDurability {
        private final FileChannelSigningResultJournalDurability delegate =
                new FileChannelSigningResultJournalDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
        }

        @Override
        public void forceReservedCapacity(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
        }

        @Override
        public void forceReservationCommit(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (protocolActive) {
                durableOrder.add("reservation");
            }
        }

        @Override
        public void forceTerminalCommit(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (protocolActive) {
                durableOrder.add("result");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private final class ObservingAuditDurability implements AuditOutboxDurability {
        private final FileChannelAuditOutboxDurability delegate =
                new FileChannelAuditOutboxDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (protocolActive) {
                durableOrder.add(durableOrder.contains("intent") ? "terminal-audit" : "intent");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private record ExternalProcessKeyProvider(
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
                throw new IllegalStateException("External process journal keys are unavailable", failure);
            }
        }
    }
}
