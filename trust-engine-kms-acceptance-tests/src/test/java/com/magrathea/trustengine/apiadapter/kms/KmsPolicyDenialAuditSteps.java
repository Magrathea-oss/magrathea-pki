package com.magrathea.trustengine.apiadapter.kms;

import com.magrathea.trustengine.application.kms.key.CommitPolicyDenialUseCase;
import com.magrathea.trustengine.application.kms.key.PolicyDenialAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.key.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.key.PolicyEvaluationIdConflictException;
import com.magrathea.trustengine.infrastructure.kms.key.FileChannelPolicyDenialOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.key.PolicyDenialOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.key.RestrictedLocalPolicyDenialAuditOutboxAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyAuditEventType;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyDenialOutcome;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicyVersion;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class KmsPolicyDenialAuditSteps {
    private static final List<String> EXPECTED_FIELD_NAMES = List.of(
            "eventType",
            "PolicyEvaluationId",
            "KeyHandle",
            "callerIdentity",
            "policyOperation",
            "PolicyId",
            "PolicyVersion",
            "denyingRuleIds",
            "originalTimestamp",
            "outcome");

    private Path outboxDirectory;
    private ObservingPolicyDenialDurability durability;
    private RestrictedLocalPolicyDenialAuditOutboxAdapter adapter;
    private PolicyDenialAuditPort auditPort;
    private CommitPolicyDenialUseCase denialUseCase;
    private PolicyDenialEvent originalEvent;
    private byte[] originalCanonical;
    private byte[] originalOutboxBytes;
    private byte[] bytesBeforeReplay;
    private int forceCountBeforeReplay;
    private String stableError;
    private String applicationResult;
    private PolicyDenialEvent failedEvent;

    @Given("a new restricted local policy-denial audit outbox without external immutable or WORM assurance")
    public void newRestrictedLocalPolicyDenialAuditOutbox() throws IOException {
        outboxDirectory = Files.createTempDirectory("policy-denial-audit-").resolve("outbox");
        durability = new ObservingPolicyDenialDurability();
        adapter = new RestrictedLocalPolicyDenialAuditOutboxAdapter(outboxDirectory, durability);
        auditPort = adapter;
        denialUseCase = new CommitPolicyDenialUseCase(auditPort);

        requireEqual(
                Files.getPosixFilePermissions(outboxDirectory),
                PosixFilePermissions.fromString("rwx------"),
                "policy-denial outbox directory permissions");
        requireEqual(
                Files.getPosixFilePermissions(adapter.outboxPath()),
                PosixFilePermissions.fromString("rw-------"),
                "policy-denial outbox file permissions");
    }

    @Given("the application constructs a denial event from:")
    public void applicationConstructsDenialEvent(DataTable table) {
        Map<String, String> fields = verticalTable(table);
        requireEqual(
                fields.get("eventType"),
                PolicyAuditEventType.POLICY_DENIED_OPERATION.name(),
                "event type");
        requireEqual(fields.get("outcome"), PolicyDenialOutcome.DENIED.name(), "outcome");
        List<PolicyRuleId> suppliedRuleIds = Arrays.stream(fields.get("denyingRuleIds").split(", "))
                .map(PolicyRuleId::new)
                .toList();
        originalEvent = new PolicyDenialEvent(
                new PolicyEvaluationId(fields.get("PolicyEvaluationId")),
                new KeyHandle(fields.get("KeyHandle")),
                fields.get("callerIdentity"),
                PolicyOperation.fromWireToken(fields.get("policyOperation")),
                new PolicyId(fields.get("PolicyId")),
                PolicyVersion.fromWireToken(fields.get("PolicyVersion")),
                suppliedRuleIds,
                Instant.parse(fields.get("originalTimestamp")));
    }

    @When("the policy-denial audit port durably commits the event")
    public void policyDenialAuditPortCommitsEvent() {
        applicationResult = denialUseCase.commitAndReturnDenial(originalEvent);
    }

    @Then("exactly one committed event has PolicyEvaluationId {string}")
    public void exactlyOneCommittedEventHasIdentity(String token) {
        PolicyEvaluationId identity = new PolicyEvaluationId(token);
        long count = adapter.readCommitted().stream()
                .filter(event -> event.policyEvaluationId().equals(identity))
                .count();
        requireEqual(count, 1L, "committed policy-denial event count");
    }

    @Then("its canonical serialization contains exactly these fields in this order:")
    public void canonicalSerializationHasExactFields(DataTable table) throws IOException {
        originalCanonical = adapter.canonicalSerialization(originalEvent.policyEvaluationId());
        List<CanonicalField> actual = decodeCanonical(originalCanonical);
        List<CanonicalField> expected = table.asMaps().stream()
                .map(row -> new CanonicalField(row.get("field"), row.get("canonical value")))
                .toList();
        requireEqual(actual, expected, "canonical policy-denial fields and order");
    }

    @Then("the two denying rule IDs are encoded in ascending canonical PolicyRuleId order regardless of their input order")
    public void denyingRuleIdsAreCanonical() throws IOException {
        String encoded = fieldValue(decodeCanonical(originalCanonical), "denyingRuleIds");
        List<String> tokens = Arrays.asList(encoded.split(", "));
        List<String> sorted = tokens.stream().sorted().toList();
        requireEqual(tokens, sorted, "canonical PolicyRuleId order");
        requireEqual(
                originalEvent.denyingRuleIds().stream().map(PolicyRuleId::token).toList(),
                sorted,
                "domain and serialized PolicyRuleId order");
    }

    @Then("the timestamp preserves the full original Instant without truncation")
    public void timestampPreservesFullInstant() throws IOException {
        String timestamp = fieldValue(decodeCanonical(originalCanonical), "originalTimestamp");
        requireEqual(timestamp, "2026-07-16T10:15:30.123456789Z", "canonical timestamp");
        requireEqual(Instant.parse(timestamp), originalEvent.originalTimestamp(), "reopened Instant");
        requireEqual(originalEvent.originalTimestamp().getNano(), 123456789, "timestamp nanoseconds");
    }

    @Then("the event contains no content, digest, plaintext, ciphertext, signature, exact provider result, private or secret material, seed, provider secret, credential, token, approval artifact, SigningOperationId, signing algorithm, free-form policy expression, rule text, parser or configuration-source detail, provider or backend detail, native code, exception message, stack trace, transport data, network identifier, trace ID, or span ID")
    public void eventIsSecretMinimized() throws IOException {
        List<CanonicalField> fields = decodeCanonical(originalCanonical);
        requireEqual(fields.stream().map(CanonicalField::name).toList(), EXPECTED_FIELD_NAMES,
                "secret-minimized canonical schema");
        Set<String> prohibitedNames = Set.of(
                "content", "digest", "plaintext", "ciphertext", "signature", "providerResult",
                "privateMaterial", "secretMaterial", "seed", "providerSecret", "credential",
                "token", "approvalArtifact", "SigningOperationId", "signingAlgorithm",
                "policyExpression", "ruleText", "parser", "configurationSource", "provider",
                "backend", "nativeCode", "exceptionMessage", "stackTrace", "transportData",
                "networkIdentifier", "traceId", "spanId");
        require(fields.stream().noneMatch(field -> prohibitedNames.contains(field.name())),
                "canonical schema contains a prohibited field");
    }

    @Then("reopening the durable local outbox yields the same canonical event and bytes unchanged")
    public void reopeningYieldsSameEventAndBytes() throws IOException {
        byte[] bytesBefore = Files.readAllBytes(adapter.outboxPath());
        PolicyDenialEvent eventBefore = adapter.readCommitted().getFirst();
        adapter = new RestrictedLocalPolicyDenialAuditOutboxAdapter(outboxDirectory, durability);
        auditPort = adapter;
        denialUseCase = new CommitPolicyDenialUseCase(auditPort);
        requireEqual(adapter.readCommitted(), List.of(eventBefore), "reopened policy-denial event");
        requireArrayEqual(
                adapter.canonicalSerialization(originalEvent.policyEvaluationId()),
                originalCanonical,
                "reopened canonical serialization");
        requireArrayEqual(Files.readAllBytes(adapter.outboxPath()), bytesBefore, "reopened outbox bytes");
    }

    @When("the durable outbox bytes and original event are recorded")
    public void durableBytesAndOriginalEventAreRecorded() throws IOException {
        originalOutboxBytes = Files.readAllBytes(adapter.outboxPath());
        originalCanonical = adapter.canonicalSerialization(originalEvent.policyEvaluationId());
    }

    @When("the audit port receives the exact same canonical event again")
    public void auditPortReceivesExactReplay() throws IOException {
        bytesBeforeReplay = Files.readAllBytes(adapter.outboxPath());
        forceCountBeforeReplay = durability.eventForceCount();
        auditPort.commitOnce(originalEvent);
    }

    @Then("the replay is an idempotent no-op")
    public void replayIsIdempotentNoOp() throws IOException {
        requireEqual(adapter.readCommitted().size(), 1, "event count after exact replay");
        requireEqual(durability.eventForceCount(), forceCountBeforeReplay, "event force count after replay");
        requireArrayEqual(Files.readAllBytes(adapter.outboxPath()), bytesBeforeReplay,
                "outbox bytes after exact replay");
    }

    @Then("no new event is appended, the original timestamp is retained, and the durable bytes remain unchanged")
    public void replayPreservesOriginal() throws IOException {
        requireEqual(adapter.readCommitted(), List.of(originalEvent), "event after exact replay");
        requireEqual(adapter.readCommitted().getFirst().originalTimestamp(),
                originalEvent.originalTimestamp(), "timestamp after exact replay");
        requireArrayEqual(Files.readAllBytes(adapter.outboxPath()), originalOutboxBytes,
                "durable bytes after exact replay");
    }

    @When("the audit port receives an event with PolicyEvaluationId {string} but caller identity {string}")
    public void auditPortReceivesConflictingEvent(String identity, String callerIdentity) {
        PolicyDenialEvent conflicting = copyEvent(
                new PolicyEvaluationId(identity), callerIdentity, originalEvent.originalTimestamp());
        stableError = null;
        try {
            auditPort.commitOnce(conflicting);
        } catch (PolicyEvaluationIdConflictException conflict) {
            stableError = conflict.code();
        }
    }

    @Then("the stable error {string} is returned")
    public void stableErrorIsReturned(String expected) {
        requireEqual(stableError, expected, "stable policy-denial audit error");
    }

    @Then("the conflicting event is not appended or substituted")
    public void conflictingEventIsNotAppendedOrSubstituted() throws IOException {
        requireEqual(adapter.readCommitted(), List.of(originalEvent), "events after conflict");
        requireArrayEqual(adapter.canonicalSerialization(originalEvent.policyEvaluationId()),
                originalCanonical, "canonical event after conflict");
        requireArrayEqual(Files.readAllBytes(adapter.outboxPath()), originalOutboxBytes,
                "outbox bytes after conflict");
    }

    @Then("reopening the durable local outbox still yields only the original canonical event and bytes unchanged")
    public void reopeningAfterConflictPreservesOriginal() throws IOException {
        adapter = new RestrictedLocalPolicyDenialAuditOutboxAdapter(outboxDirectory, durability);
        auditPort = adapter;
        denialUseCase = new CommitPolicyDenialUseCase(auditPort);
        requireEqual(adapter.readCommitted(), List.of(originalEvent), "reopened event after conflict");
        requireArrayEqual(adapter.canonicalSerialization(originalEvent.policyEvaluationId()),
                originalCanonical, "reopened canonical event after conflict");
        requireArrayEqual(Files.readAllBytes(adapter.outboxPath()), originalOutboxBytes,
                "reopened bytes after conflict");
    }

    @When("an event with PolicyEvaluationId {string} cannot establish durable commit because force acknowledgement fails")
    public void eventForceAcknowledgementFails(String identity) {
        failedEvent = copyEvent(
                new PolicyEvaluationId(identity), originalEvent.callerIdentity(),
                originalEvent.originalTimestamp().plusNanos(1));
        durability.failNextEventForce();
        applicationResult = null;
        stableError = null;
        try {
            applicationResult = denialUseCase.commitAndReturnDenial(failedEvent);
        } catch (PolicyDenialAuditCommitFailureException failure) {
            stableError = failure.code();
        }
    }

    @Then("the application returns {string} rather than {string}")
    public void applicationReturnsAuditFailure(String expected, String deniedResult) {
        requireEqual(stableError, expected, "application audit failure");
        require(!deniedResult.equals(applicationResult), "denial was released after audit failure");
    }

    @Then("that failed call establishes no denial-release evidence for PolicyEvaluationId {string}")
    public void failedCallEstablishesNoDenialReleaseEvidence(String identity) {
        PolicyEvaluationId expectedIdentity = new PolicyEvaluationId(identity);
        requireEqual(failedEvent.policyEvaluationId(), expectedIdentity, "failed event identity");
        requireEqual(applicationResult, null, "denial-release result after failed commit");
        require(adapter.readCommitted().stream()
                        .noneMatch(event -> event.policyEvaluationId().equals(expectedIdentity)),
                "failed call exposed a marker-committed denial event");
    }

    @Then("no successful operation result is released and no cryptographic provider is invoked")
    public void noSuccessfulResultOrProviderInvocation() {
        requireEqual(applicationResult, null, "application result after audit failure");
        require(Arrays.stream(CommitPolicyDenialUseCase.class.getDeclaredFields())
                        .filter(field -> !java.lang.reflect.Modifier.isStatic(field.getModifiers()))
                        .allMatch(field -> field.getType().equals(PolicyDenialAuditPort.class)),
                "the isolated denial coordinator has a cryptographic-provider dependency");
    }

    @Then("the original committed event remains unchanged")
    public void originalCommittedEventRemainsUnchanged() throws IOException {
        requireEqual(adapter.readCommitted(), List.of(originalEvent), "committed event after force failure");
        requireArrayEqual(adapter.canonicalSerialization(originalEvent.policyEvaluationId()),
                originalCanonical, "canonical original after force failure");
        byte[] currentBytes = Files.readAllBytes(adapter.outboxPath());
        require(currentBytes.length >= originalOutboxBytes.length,
                "pending evidence removed original outbox bytes");
        requireArrayEqual(Arrays.copyOf(currentBytes, originalOutboxBytes.length),
                originalOutboxBytes, "original outbox prefix after force failure");
    }

    private PolicyDenialEvent copyEvent(
            PolicyEvaluationId identity,
            String callerIdentity,
            Instant originalTimestamp) {
        return new PolicyDenialEvent(
                identity,
                originalEvent.keyHandle(),
                callerIdentity,
                originalEvent.policyOperation(),
                originalEvent.policyId(),
                originalEvent.policyVersion(),
                originalEvent.denyingRuleIds(),
                originalTimestamp);
    }

    private static Map<String, String> verticalTable(DataTable table) {
        Map<String, String> values = new LinkedHashMap<>();
        for (Map<String, String> row : table.asMaps()) {
            values.put(row.get("field"), row.get("value"));
        }
        return values;
    }

    private static List<CanonicalField> decodeCanonical(byte[] canonical) throws IOException {
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(canonical))) {
            int count = input.readUnsignedShort();
            List<CanonicalField> fields = new ArrayList<>(count);
            for (int index = 0; index < count; index++) {
                fields.add(new CanonicalField(readUtf8(input), readUtf8(input)));
            }
            requireEqual(input.available(), 0, "canonical trailing bytes");
            return List.copyOf(fields);
        }
    }

    private static String readUtf8(DataInputStream input) throws IOException {
        int length = input.readUnsignedShort();
        byte[] bytes = input.readNBytes(length);
        if (bytes.length != length) {
            throw new EOFException("Canonical field is truncated");
        }
        return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
    }

    private static String fieldValue(List<CanonicalField> fields, String name) {
        return fields.stream()
                .filter(field -> field.name().equals(name))
                .map(CanonicalField::value)
                .findFirst()
                .orElseThrow(() -> new AssertionError("Missing canonical field " + name));
    }

    private static void require(boolean condition, String role) {
        if (!condition) {
            throw new AssertionError(role);
        }
    }

    private static void requireEqual(Object actual, Object expected, String role) {
        if (!java.util.Objects.equals(actual, expected)) {
            throw new AssertionError(role + ": expected " + expected + " but was " + actual);
        }
    }

    private static void requireArrayEqual(byte[] actual, byte[] expected, String role) {
        if (!Arrays.equals(actual, expected)) {
            throw new AssertionError(role + " differs");
        }
    }

    private record CanonicalField(String name, String value) {
    }

    private static final class ObservingPolicyDenialDurability
            implements PolicyDenialOutboxDurability {
        private final FileChannelPolicyDenialOutboxDurability delegate =
                new FileChannelPolicyDenialOutboxDurability();
        private boolean failNextEventForce;
        private int eventForceCount;

        private void failNextEventForce() {
            failNextEventForce = true;
        }

        private int eventForceCount() {
            return eventForceCount;
        }

        @Override
        public void forceAllocation(FileChannel channel) throws IOException {
            delegate.forceAllocation(channel);
        }

        @Override
        public void forceEvent(FileChannel channel) throws IOException {
            eventForceCount++;
            if (failNextEventForce) {
                failNextEventForce = false;
                throw new IOException("acceptance fault at policy-denial event force");
            }
            delegate.forceEvent(channel);
        }

        @Override
        public void forceCommitMarker(FileChannel channel) throws IOException {
            delegate.forceCommitMarker(channel);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }
}
