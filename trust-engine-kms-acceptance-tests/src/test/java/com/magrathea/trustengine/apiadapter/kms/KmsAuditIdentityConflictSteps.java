package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.magrathea.trustengine.application.kms.audit.AuditEventIdentityConflictException;
import com.magrathea.trustengine.application.kms.audit.InternalKeyAuditPublisher;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionAuditOutcome;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.CommittedKeyAuditRecord;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.KeyAuditOutboxFailure;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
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
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public class KmsAuditIdentityConflictSteps {
    private static final Instant ORIGINAL_OCCURRED_AT = Instant.parse("2026-07-14T08:00:00Z");
    private static final Instant CONFLICTING_OCCURRED_AT = Instant.parse("2026-07-14T08:00:01Z");
    private static final String ORIGINAL_ASSURANCE_SCOPE =
            "logical KMS destruction in restricted local acceptance custody";
    private static final String CONFLICTING_ASSURANCE_SCOPE =
            "different logical destruction report";

    private final Path outboxDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-key-audit-005-" + UUID.randomUUID());
    private final ObservingDurability durability = new ObservingDurability();

    private RestrictedLocalKeyAuditOutboxAdapter outbox;
    private InternalKeyAuditPublisher publisher;
    private KeyAuditEvent originalEvent;
    private CommittedKeyAuditRecord recordedOriginal;
    private byte[] recordedOutboxBytes;
    private int recordedFileForces;
    private int recordedDirectoryForces;
    private RuntimeException returnedError;

    @Given("the durable local outbox is initialized for strict caller-identity validation")
    public void initializeStrictCallerIdentityOutbox() throws IOException {
        outbox = new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory, durability);
        publisher = new InternalKeyAuditPublisher(outbox);
        recordedOutboxBytes = Files.readAllBytes(outbox.outboxPath());
    }

    @When("the internal KMS audit publisher records a destruction event with an unpaired high surrogate in its caller identity")
    public void publishMalformedCallerIdentity() {
        String malformedCaller = "kms-operator-" + (char) 0xd800;
        KeyAuditEvent malformed = new KeyAuditEvent(
                KeyAuditEventType.KEY_DESTROYED,
                new KeyHandle("KH-UTF8-002"),
                malformedCaller,
                ORIGINAL_OCCURRED_AT,
                new DestructionOperationId("destroy-caller-utf8"),
                ORIGINAL_ASSURANCE_SCOPE,
                KeyDestructionAuditOutcome.SUCCESS);
        try {
            publisher.publishDestruction(malformed);
            fail("Malformed caller identity must be rejected by strict audit encoding");
        } catch (KeyAuditOutboxFailure failure) {
            returnedError = failure;
        }
    }

    @Then("strict audit serialization rejects the malformed caller identity")
    public void strictAuditSerializationRejectsMalformedCallerIdentity() {
        KeyAuditOutboxFailure failure =
                assertInstanceOf(KeyAuditOutboxFailure.class, returnedError);
        IOException cause = assertInstanceOf(IOException.class, failure.getCause());
        assertTrue(cause.getMessage().contains("strict UTF-8"));
    }

    @Given("the durable local outbox is initialized for strict operation-identity validation")
    public void initializeStrictOperationIdentityOutbox() throws IOException {
        outbox = new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory, durability);
        publisher = new InternalKeyAuditPublisher(outbox);
        recordedOutboxBytes = Files.readAllBytes(outbox.outboxPath());
    }

    @When("the internal KMS audit publisher records a destruction event with an unpaired high surrogate in its operation identity")
    public void publishMalformedOperationIdentity() {
        String malformedIdentity = "destroy-" + (char) 0xd800;
        KeyAuditEvent malformed = new KeyAuditEvent(
                KeyAuditEventType.KEY_DESTROYED,
                new KeyHandle("KH-UTF8-001"),
                "kms-operator",
                ORIGINAL_OCCURRED_AT,
                new DestructionOperationId(malformedIdentity),
                ORIGINAL_ASSURANCE_SCOPE,
                KeyDestructionAuditOutcome.SUCCESS);
        try {
            publisher.publishDestruction(malformed);
            fail("Malformed operation identity must be rejected by strict audit encoding");
        } catch (KeyAuditOutboxFailure failure) {
            returnedError = failure;
        }
    }

    @Then("strict audit serialization rejects the malformed operation identity")
    public void strictAuditSerializationRejectsMalformedOperationIdentity() {
        KeyAuditOutboxFailure failure =
                assertInstanceOf(KeyAuditOutboxFailure.class, returnedError);
        IOException cause = assertInstanceOf(IOException.class, failure.getCause());
        assertTrue(cause.getMessage().contains("strict UTF-8"));
    }

    @Then("the durable outbox remains unchanged with no committed destruction event")
    public void durableOutboxRemainsUnchangedAfterMalformedIdentity() throws IOException {
        assertTrue(outbox.readCommitted().isEmpty());
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(outbox.outboxPath()));
    }

    @Given("the durable local outbox contains a committed KEY_DESTROYED event for KeyHandle {string}, caller {string}, and destruction operation identity {string}")
    public void committedDestroyedEvent(String handle, String caller, String operationIdentity) {
        outbox = new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory, durability);
        publisher = new InternalKeyAuditPublisher(outbox);
        originalEvent = new KeyAuditEvent(
                KeyAuditEventType.KEY_DESTROYED,
                new KeyHandle(handle),
                caller,
                ORIGINAL_OCCURRED_AT,
                new DestructionOperationId(operationIdentity),
                ORIGINAL_ASSURANCE_SCOPE,
                KeyDestructionAuditOutcome.SUCCESS);

        publisher.publishDestruction(originalEvent);

        List<CommittedKeyAuditRecord> committed = outbox.readCommitted();
        assertEquals(1, committed.size());
        assertExactEvent(originalEvent, committed.getFirst());
    }

    @Given("the durable local outbox bytes are recorded")
    public void durableOutboxBytesAreRecorded() throws IOException {
        RestrictedLocalKeyAuditOutboxAdapter reopened =
                new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory, durability);
        List<CommittedKeyAuditRecord> reopenedRecords = reopened.readCommitted();
        assertEquals(1, reopenedRecords.size());
        recordedOriginal = reopenedRecords.getFirst();
        assertExactEvent(originalEvent, recordedOriginal);
        recordedOutboxBytes = Files.readAllBytes(reopened.outboxPath());
        recordedFileForces = durability.fileForces;
        recordedDirectoryForces = durability.directoryForces;
    }

    @When("the internal KMS audit publisher attempts to append a different KEY_DESTROYED event with destruction operation identity {string}")
    public void internalPublisherAttemptsDifferentEvent(String operationIdentity) {
        KeyAuditEvent conflictingEvent = new KeyAuditEvent(
                KeyAuditEventType.KEY_DESTROYED,
                originalEvent.keyHandle(),
                originalEvent.callerIdentity(),
                CONFLICTING_OCCURRED_AT,
                new DestructionOperationId(operationIdentity),
                CONFLICTING_ASSURANCE_SCOPE,
                KeyDestructionAuditOutcome.SUCCESS);
        try {
            publisher.publishDestruction(conflictingEvent);
            fail("Conflicting committed audit-event identity must be rejected");
        } catch (AuditEventIdentityConflictException conflict) {
            returnedError = conflict;
        }
    }

    @Then("the typed audit error {string} is returned")
    public void typedAuditErrorIsReturned(String expectedReason) {
        AuditEventIdentityConflictException conflict =
                assertInstanceOf(AuditEventIdentityConflictException.class, returnedError);
        assertEquals(AuditEventIdentityConflictException.REASON, expectedReason);
        assertEquals(expectedReason, conflict.reason());
        assertEquals(expectedReason, conflict.getMessage());
        assertEquals(originalEvent.destructionOperationId(), conflict.destructionOperationId());
        assertTrue(
                conflict.destructionOperationId().token().getBytes(StandardCharsets.UTF_8).length
                        <= RestrictedLocalKeyAuditOutboxAdapter.MAX_OPERATION_ID_BYTES);
    }

    @Then("exactly one committed KEY_DESTROYED event has destruction operation identity {string}")
    public void exactlyOneCommittedDestroyedEventHasIdentity(String operationIdentity) {
        List<CommittedKeyAuditRecord> matching = outbox.readCommitted().stream()
                .filter(record -> record.type() == KeyAuditEventType.KEY_DESTROYED)
                .filter(record -> new DestructionOperationId(operationIdentity)
                        .equals(record.destructionOperationId()))
                .toList();
        assertEquals(1, matching.size());
        assertEquals(recordedOriginal, matching.getFirst());
    }

    @Then("the durable local outbox bytes are unchanged")
    public void durableOutboxBytesAreUnchanged() throws IOException {
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(outbox.outboxPath()));
        assertEquals(recordedFileForces, durability.fileForces, "conflict must not force the outbox");
        assertEquals(
                recordedDirectoryForces,
                durability.directoryForces,
                "conflict must not force the outbox directory");
    }

    @Then("reopening the durable local outbox yields the original KEY_DESTROYED event unchanged")
    public void reopeningYieldsOriginalEventUnchanged() throws IOException {
        RestrictedLocalKeyAuditOutboxAdapter freshAdapter =
                new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory, durability);
        List<CommittedKeyAuditRecord> recovered = freshAdapter.readCommitted();
        assertEquals(List.of(recordedOriginal), recovered);
        assertExactEvent(originalEvent, recovered.getFirst());
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(freshAdapter.outboxPath()));

        int forcesBeforeIdenticalReplay = durability.fileForces;
        new InternalKeyAuditPublisher(freshAdapter).publishDestruction(originalEvent);
        assertEquals(List.of(recordedOriginal), freshAdapter.readCommitted());
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(freshAdapter.outboxPath()));
        assertEquals(
                forcesBeforeIdenticalReplay,
                durability.fileForces,
                "identical replay must not append or force the outbox");
    }

    private static void assertExactEvent(KeyAuditEvent expected, CommittedKeyAuditRecord actual) {
        assertEquals(expected.type(), actual.type());
        assertEquals(expected.keyHandle(), actual.keyHandle());
        assertEquals(expected.callerIdentity(), actual.callerIdentity());
        assertEquals(expected.occurredAt(), actual.occurredAt());
        assertEquals(expected.destructionOperationId(), actual.destructionOperationId());
        assertEquals(expected.assuranceScope(), actual.assuranceScope());
        assertEquals(expected.terminalOutcome(), actual.terminalOutcome());
    }

    @After("@REQ-KMS-KEY-AUDIT-005 or @strict-destruction-caller-utf8")
    public void removeFixture() throws IOException {
        if (Files.exists(outboxDirectory, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(outboxDirectory)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private static final class ObservingDurability implements AuditOutboxDurability {
        private final FileChannelAuditOutboxDurability delegate =
                new FileChannelAuditOutboxDurability();
        private int fileForces;
        private int directoryForces;

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            fileForces++;
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
            directoryForces++;
        }
    }
}
