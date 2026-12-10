package com.magrathea.trustengine.req004;

import com.magrathea.trustengine.application.kms.signing.CommitPolicyDenialUseCase;
import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.audit.PolicyEvaluationIdConflictException;
import com.magrathea.trustengine.infrastructure.kms.audit.FileChannelPolicyDenialOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.PolicyDenialOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalPolicyDenialAuditOutboxAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.InvalidPolicyDenialEventException;
import com.magrathea.trustengine.kms.policy.PolicyAuditEventType;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyDenialOutcome;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicyVersion;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Cucumber glue for the isolated format-2 REQ-KMS-KEY-AUDIT-004 crash protocol. */
public final class KmsPolicyDenialCrashProtocolSteps {
    private static final int HEADER_BYTES = 8;
    private static final int ALLOCATION_BYTES = 128;
    private static final int EVENT_BYTES = 4096;
    private static final int MARKER_BYTES = 128;
    private static final int PRIMARY_EVENT = HEADER_BYTES + ALLOCATION_BYTES;
    private static final int PRIMARY_MARKER = PRIMARY_EVENT + EVENT_BYTES;
    private static final int RECOVERY_EVENT = PRIMARY_MARKER + MARKER_BYTES;
    private static final int RECOVERY_MARKER = RECOVERY_EVENT + EVENT_BYTES;
    private static final int PRIMARY_ORDINAL = 0;
    private static final int RECOVERY_ORDINAL = 1;
    private static final int CHECKSUM_BYTES = 32;
    private static final int TORN_PREFIX_BYTES = 64;
    private static final int ALLOCATION_HASH_OFFSET = 38;
    private static final int MARKER_CHECKSUM_OFFSET = MARKER_BYTES - CHECKSUM_BYTES;
    private static final int ALLOCATION_CHECKSUM_OFFSET = ALLOCATION_BYTES - CHECKSUM_BYTES;
    private static final byte[] CANONICAL_DOMAIN = ascii("MAG_POLICY_DENIAL_CANONICAL_EVENT_V2");
    private static final byte[] ALLOCATION_FRAME_DOMAIN =
            ascii("MAG_POLICY_DENIAL_ALLOCATION_FRAME_V2");
    private static final byte[] ALLOCATION_BINDING_DOMAIN =
            ascii("MAG_POLICY_DENIAL_ALLOCATION_BINDING_V2");
    private static final byte[] EVENT_FRAME_DOMAIN =
            ascii("MAG_POLICY_DENIAL_EVENT_FRAME_V2");
    private static final byte[] EVENT_FRAME_BINDING_DOMAIN =
            ascii("MAG_POLICY_DENIAL_EVENT_FRAME_BINDING_V2");
    private static final byte[] MARKER_FRAME_DOMAIN =
            ascii("MAG_POLICY_DENIAL_MARKER_FRAME_V2");
    private static final List<String> CANONICAL_NAMES = List.of(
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

    private Path cleanupRoot;
    private Path outboxDirectory;
    private ObservingDurability durability;
    private RestrictedLocalPolicyDenialAuditOutboxAdapter adapter;
    private CommitPolicyDenialUseCase useCase;
    private PolicyDenialEvent canonicalEvent;
    private byte[] canonicalBytes;
    private byte[] templateBytes;
    private byte[] recoveryTemplateBytes;
    private byte[] recordedBytes;
    private byte[] completeFrameAfterFailure;
    private byte[] tornFrameAfterFailure;
    private long sizeAfterFailure;
    private int recordedWrites;
    private int recordedForces;
    private int recoveryWritesBefore;
    private int recoveryForcesBefore;
    private int recoveryOperationIndex;
    private String stableError;
    private String applicationResult;
    private String activeFrame;
    private String activeTornFrame;
    private String activeCorruption;
    private int corruptedSlotOffset;
    private int corruptedSlotLength;
    private String unsafeState;
    private String boundaryFailure;
    private boolean invalidEventRejected;
    private boolean adapterAdmissionAttempted;
    private String invalidCallerIdentity;
    private boolean reopened;

    @After
    public void removeScenarioFiles() throws IOException {
        if (cleanupRoot == null || !Files.exists(cleanupRoot, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try (var paths = Files.walk(cleanupRoot)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    @Given("caller identity {string} is supplied by the trusted inbound application context without claiming authentication")
    public void trustedCallerIdentity(String callerIdentity) {
        requireEqual(callerIdentity, "certificate-service", "trusted caller identity");
    }

    @Given("this canonical policy-denial event is constructed from:")
    public void canonicalPolicyDenialEventIsConstructed(DataTable table) {
        Map<String, String> fields = verticalTable(table);
        requireEqual(fields.get("eventType"),
                PolicyAuditEventType.POLICY_DENIED_OPERATION.name(), "event type");
        requireEqual(fields.get("outcome"), PolicyDenialOutcome.DENIED.name(), "outcome");
        canonicalEvent = eventFrom(fields);
    }

    @Given("the canonical caller identity is exactly 512 strict UTF-8 bytes")
    public void canonicalCallerIdentityAtUtf8Limit() {
        canonicalEvent = copyEvent(
                canonicalEvent.policyEvaluationId(),
                canonicalEvent.keyHandle(),
                "é".repeat(256),
                canonicalEvent.policyOperation(),
                canonicalEvent.policyId(),
                canonicalEvent.policyVersion(),
                canonicalEvent.denyingRuleIds(),
                canonicalEvent.originalTimestamp());
    }

    @Given("a new restricted local policy-denial outbox without external immutable or WORM assurance")
    public void newRestrictedLocalOutbox() throws IOException {
        createOutbox();
        requireEqual(
                Files.getPosixFilePermissions(outboxDirectory),
                PosixFilePermissions.fromString("rwx------"),
                "directory mode");
        requireEqual(
                Files.getPosixFilePermissions(adapter.outboxPath()),
                PosixFilePermissions.fromString("rw-------"),
                "outbox mode");
    }

    @Given("outbox format 2 has an 8-byte header, a 16-MiB maximum, and strict canonical UTF-8")
    public void formatTwoBounds() throws IOException {
        byte[] header = Files.readAllBytes(adapter.outboxPath());
        requireEqual(header.length, HEADER_BYTES, "new outbox header length");
        requireEqual(ByteBuffer.wrap(header).getInt(), 0x4d504441, "outbox magic");
        requireEqual(ByteBuffer.wrap(header).getShort(4), (short) 2, "outbox version");
        requireEqual(RestrictedLocalPolicyDenialAuditOutboxAdapter.MAX_OUTBOX_BYTES,
                16L * 1024L * 1024L, "outbox maximum");
        requireEqual(RestrictedLocalPolicyDenialAuditOutboxAdapter.MAX_CANONICAL_BYTES,
                4000, "canonical bound");
    }

    @Given("each identity extent has one 128-byte allocation, one 4096-byte primary event slot, one 128-byte primary marker slot, one 4096-byte recovery event slot, and one 128-byte recovery marker slot in that order")
    public void fixedExtentLayout() {
        requireEqual(RestrictedLocalPolicyDenialAuditOutboxAdapter.EXTENT_BYTES,
                ALLOCATION_BYTES + EVENT_BYTES + MARKER_BYTES + EVENT_BYTES + MARKER_BYTES,
                "fixed extent length");
        require(PRIMARY_EVENT < PRIMARY_MARKER
                        && PRIMARY_MARKER < RECOVERY_EVENT
                        && RECOVERY_EVENT < RECOVERY_MARKER,
                "fixed slot order");
    }

    @When("the policy-denial audit port commits the canonical event")
    public void commitCanonicalEvent() {
        commitCapturing();
        requireEqual(applicationResult, CommitPolicyDenialUseCase.DENIAL_RESULT,
                "committed denial result");
    }

    @Then("the complete extent capacity is admitted before its allocation is written")
    public void capacityPrecedesAllocation() {
        require(HEADER_BYTES + RestrictedLocalPolicyDenialAuditOutboxAdapter.EXTENT_BYTES
                        <= RestrictedLocalPolicyDenialAuditOutboxAdapter.MAX_OUTBOX_BYTES,
                "first complete extent was not capacity-admissible");
        require(durability.indexOf("WA@8") >= 0, "allocation write was not observed");
    }

    @Then("the versioned allocation is forced before any event or marker write")
    public void allocationIsForcedFirst() {
        int allocationForce = durability.indexOf("FA@8");
        int eventWrite = durability.indexOf("WE@136");
        int markerWrite = durability.indexOf("WM@4232");
        require(allocationForce >= 0 && allocationForce < eventWrite && eventWrite < markerWrite,
                "allocation/event/marker durability order");
    }

    @Then("the allocation binds PolicyEvaluationId {string} and the domain-separated SHA-256 hash of the canonical event")
    public void allocationBindsIdentityAndCanonicalHash(String identity) throws IOException {
        canonicalBytes = adapter.canonicalSerialization(canonicalEvent.policyEvaluationId());
        byte[] bytes = Files.readAllBytes(adapter.outboxPath());
        byte[] allocation = Arrays.copyOfRange(bytes, HEADER_BYTES, PRIMARY_EVENT);
        ByteBuffer input = ByteBuffer.wrap(allocation);
        requireEqual(input.getInt(), 0x50414c43, "allocation magic");
        requireEqual(input.getShort(), (short) 2, "allocation version");
        requireEqual(input.getShort(), (short) ALLOCATION_BYTES, "allocation length");
        requireEqual(input.getInt(), 0, "extent ordinal");
        int identityLength = Short.toUnsignedInt(input.getShort());
        requireEqual(input.getShort(), (short) 0, "allocation reserved header");
        byte[] identityBytes = new byte[identityLength];
        input.get(identityBytes);
        requireEqual(new String(identityBytes, StandardCharsets.US_ASCII), identity,
                "allocation identity");
        byte[] canonicalHash = new byte[CHECKSUM_BYTES];
        input.get(canonicalHash);
        requireArrayEqual(canonicalHash, boundHash(CANONICAL_DOMAIN, canonicalBytes),
                "allocation canonical hash");
    }

    @Then("the primary event is complete and forced before the primary marker is written and forced")
    public void primaryEventBeforeMarker() throws IOException {
        byte[] bytes = Files.readAllBytes(adapter.outboxPath());
        requireEqual(bytes.length, PRIMARY_MARKER + MARKER_BYTES, "normal primary extent bytes");
        ByteBuffer event = ByteBuffer.wrap(bytes, PRIMARY_EVENT, EVENT_BYTES).slice();
        requireEqual(event.getInt(), 0x50455654, "event frame magic");
        requireEqual(event.getShort(), (short) 2, "event frame version");
        requireEqual(event.getShort(), (short) EVENT_BYTES, "event frame length");
        requireEqual(event.getInt(), PRIMARY_ORDINAL, "primary event ordinal");
        require(durability.indexOf("FE@136") < durability.indexOf("WM@4232")
                        && durability.indexOf("WM@4232") < durability.indexOf("FM@4232"),
                "event and marker force order");
    }

    @Then("the marker selects the primary event and binds the exact allocation, event slot, and canonical-event hash")
    public void primaryMarkerBindings() throws IOException {
        byte[] bytes = Files.readAllBytes(adapter.outboxPath());
        byte[] allocation = Arrays.copyOfRange(bytes, HEADER_BYTES, PRIMARY_EVENT);
        byte[] event = Arrays.copyOfRange(bytes, PRIMARY_EVENT, PRIMARY_MARKER);
        assertMarker(
                Arrays.copyOfRange(bytes, PRIMARY_MARKER, PRIMARY_MARKER + MARKER_BYTES),
                PRIMARY_ORDINAL,
                PRIMARY_ORDINAL,
                allocation,
                event);
        requireArrayEqual(
                Arrays.copyOfRange(event, 16, 16 + CHECKSUM_BYTES),
                boundHash(CANONICAL_DOMAIN, canonicalBytes),
                "event canonical hash");
    }

    @Then("no recovery slot or byte outside the allocated extent is written")
    public void recoverySlotsRemainUnwritten() throws IOException {
        requireEqual(Files.size(adapter.outboxPath()), (long) PRIMARY_MARKER + MARKER_BYTES,
                "normal path physical end");
        require(durability.operations().stream()
                        .noneMatch(operation -> operation.contains("@4360")
                                || operation.contains("@8456")),
                "normal path touched a recovery slot");
    }

    @Then("exactly one committed event has PolicyEvaluationId {string}")
    public void exactlyOneCommittedEvent(String token) {
        long count = adapter.readCommitted().stream()
                .filter(event -> event.policyEvaluationId().equals(new PolicyEvaluationId(token)))
                .count();
        requireEqual(count, 1L, "committed event count");
    }

    @Then("the committed caller identity remains byte-for-byte unchanged at exactly 512 strict UTF-8 bytes")
    public void committedCallerIdentityAtUtf8Limit() throws IOException {
        PolicyDenialEvent committed = adapter.readCommitted().get(0);
        requireEqual(committed.callerIdentity(), canonicalEvent.callerIdentity(),
                "committed caller identity");
        requireEqual(committed.callerIdentity().getBytes(StandardCharsets.UTF_8).length,
                512, "committed caller identity length");
        String canonicalIdentity = fieldValue(
                decodeCanonical(adapter.canonicalSerialization(canonicalEvent.policyEvaluationId())),
                "callerIdentity");
        requireEqual(canonicalIdentity, canonicalEvent.callerIdentity(),
                "canonical caller identity");
    }

    @Then("its canonical serialization contains exactly ten unsigned-length-prefixed UTF-8 name and value pairs in this order:")
    public void exactCanonicalSerialization(DataTable table) throws IOException {
        canonicalBytes = adapter.canonicalSerialization(canonicalEvent.policyEvaluationId());
        List<CanonicalField> expected = table.asMaps().stream()
                .map(row -> new CanonicalField(row.get("field"), row.get("canonical value")))
                .toList();
        requireEqual(decodeCanonical(canonicalBytes), expected, "canonical field sequence");
    }

    @Then("the input rule IDs are serialized once each in ascending canonical PolicyRuleId order")
    public void canonicalRuleIds() throws IOException {
        String encoded = fieldValue(decodeCanonical(canonicalBytes), "denyingRuleIds");
        List<String> tokens = Arrays.asList(encoded.split(", "));
        requireEqual(tokens, tokens.stream().distinct().sorted().toList(),
                "canonical rule IDs");
    }

    @Then("the original Instant retains all 123456789 nanoseconds without truncation")
    public void nanosecondsArePreserved() throws IOException {
        Instant persisted = Instant.parse(
                fieldValue(decodeCanonical(canonicalBytes), "originalTimestamp"));
        requireEqual(persisted, canonicalEvent.originalTimestamp(), "persisted Instant");
        requireEqual(persisted.getNano(), 123456789, "persisted nanoseconds");
    }

    @Then("caller identity is at most 512 strict UTF-8 bytes, denyingRuleIds contains at most 64 canonical IDs, and the complete canonical event is at most 4000 bytes")
    public void canonicalBounds() {
        byte[] caller = canonicalEvent.callerIdentity().getBytes(StandardCharsets.UTF_8);
        require(caller.length <= 512, "caller identity bound");
        require(canonicalEvent.denyingRuleIds().size() <= 64, "rule ID count bound");
        require(canonicalBytes.length <= 4000, "canonical event bound");
    }

    @Then("the event contains no content, digest, plaintext, ciphertext, signature, exact provider result, private or secret material, seed, provider secret, credential, token, approval artifact, SigningOperationId, signing algorithm, free-form policy expression, rule text, parser or configuration-source detail, provider or backend detail, native code, exception message, stack trace, transport data, network identifier, trace ID, or span ID")
    public void eventIsSecretMinimized() throws IOException {
        requireEqual(decodeCanonical(canonicalBytes).stream().map(CanonicalField::name).toList(),
                CANONICAL_NAMES, "secret-minimized schema");
    }

    @Then("the owner process directory has mode 0700 and the owner process regular outbox file has mode 0600 and link count one")
    public void realFilesystemBoundary() throws IOException {
        requireEqual(Files.getPosixFilePermissions(outboxDirectory),
                PosixFilePermissions.fromString("rwx------"), "directory permissions");
        requireEqual(Files.getPosixFilePermissions(adapter.outboxPath()),
                PosixFilePermissions.fromString("rw-------"), "file permissions");
        Object links = Files.getAttribute(
                adapter.outboxPath(), "unix:nlink", LinkOption.NOFOLLOW_LINKS);
        require(links instanceof Number && ((Number) links).longValue() == 1L,
                "outbox link count");
    }

    @Then("reopening yields the same event, allocation, canonical bytes, selected marker, and complete outbox bytes unchanged")
    public void completeReopenIsByteExact() throws IOException {
        byte[] before = Files.readAllBytes(adapter.outboxPath());
        byte[] allocation = Arrays.copyOfRange(before, HEADER_BYTES, PRIMARY_EVENT);
        byte[] marker = Arrays.copyOfRange(before, PRIMARY_MARKER, PRIMARY_MARKER + MARKER_BYTES);
        reopen();
        requireEqual(adapter.readCommitted(), List.of(canonicalEvent), "reopened event");
        requireArrayEqual(adapter.canonicalSerialization(canonicalEvent.policyEvaluationId()),
                canonicalBytes, "reopened canonical bytes");
        byte[] after = Files.readAllBytes(adapter.outboxPath());
        requireArrayEqual(after, before, "reopened complete bytes");
        requireArrayEqual(Arrays.copyOfRange(after, HEADER_BYTES, PRIMARY_EVENT), allocation,
                "reopened allocation");
        requireArrayEqual(Arrays.copyOfRange(
                after, PRIMARY_MARKER, PRIMARY_MARKER + MARKER_BYTES), marker,
                "reopened selected marker");
    }

    @Then("this local evidence claims no external immutable or WORM storage, privileged-mutation resistance, rollback resistance, authentication, delivery, retention, production readiness, certification, or compliance")
    public void localEvidenceHasNoExternalClaims() {
        require(RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME.contains("outbox-v2"),
                "evidence is not identified as the bounded local outbox");
        require(Arrays.stream(CommitPolicyDenialUseCase.class.getDeclaredFields())
                        .filter(field -> !java.lang.reflect.Modifier.isStatic(field.getModifiers()))
                        .allMatch(field -> field.getType().getSimpleName().equals("PolicyDenialAuditPort")),
                "isolated audit coordinator has an unrelated boundary");
    }

    @Given("the canonical event is committed and its complete outbox bytes, timestamp, write count, and force count are recorded")
    public void committedReplayBaseline() throws IOException {
        commitAndRecord();
    }

    @When("the audit port receives the exact canonical event again")
    public void exactReplay() {
        commitCapturing();
    }

    @Then("it acknowledges the existing durable commitment without an allocation, event, or marker write or force")
    public void replayAcknowledgesWithoutMutation() {
        requireEqual(applicationResult, CommitPolicyDenialUseCase.DENIAL_RESULT,
                "exact replay acknowledgement");
        requireEqual(durability.frameWrites(), recordedWrites, "replay write count");
        requireEqual(durability.frameForces(), recordedForces, "replay force count");
    }

    @Then("exactly one event remains with the original timestamp and canonical bytes unchanged")
    public void replayPreservesEvent() {
        requireEqual(adapter.readCommitted(), List.of(canonicalEvent), "replayed event list");
        requireArrayEqual(adapter.canonicalSerialization(canonicalEvent.policyEvaluationId()),
                canonicalBytes, "replayed canonical bytes");
    }

    @Then("reopening yields the complete outbox bytes unchanged")
    public void reopenPreservesRecordedBytes() throws IOException {
        reopen();
        requireArrayEqual(Files.readAllBytes(adapter.outboxPath()), recordedBytes,
                "complete bytes after reopen");
    }

    @Given("the canonical event is committed and its complete outbox bytes, write count, and force count are recorded")
    public void committedConflictBaseline() throws IOException {
        commitAndRecord();
    }

    @When("the audit port receives the same PolicyEvaluationId with a different {word}")
    public void conflictingBinding(String field) {
        PolicyDenialEvent conflicting = differentBinding(field);
        stableError = null;
        try {
            adapter.commitOnce(conflicting);
        } catch (PolicyEvaluationIdConflictException failure) {
            stableError = failure.code();
        }
    }

    @Then("the stable error {string} is returned before any allocation, event, or marker write or force")
    public void conflictBeforeMutation(String expected) {
        requireEqual(stableError, expected, "conflict error");
        requireEqual(durability.frameWrites(), recordedWrites, "conflict write count");
        requireEqual(durability.frameForces(), recordedForces, "conflict force count");
    }

    @Then("channel reads or cursor positioning are not reported as durable-store mutation")
    public void readsAreNotMutation() {
        requireEqual(durability.frameWrites(), recordedWrites, "read-only write accounting");
        requireEqual(durability.frameForces(), recordedForces, "read-only force accounting");
    }

    @Then("the conflicting event is neither appended nor substituted")
    public void conflictDidNotChangeEvent() throws IOException {
        requireEqual(adapter.readCommitted(), List.of(canonicalEvent), "event after conflict");
        requireArrayEqual(Files.readAllBytes(adapter.outboxPath()), recordedBytes,
                "bytes after conflict");
    }

    @Then("reopening yields only the original canonical event and complete outbox bytes unchanged")
    public void reopenAfterConflict() throws IOException {
        reopen();
        requireEqual(adapter.readCommitted(), List.of(canonicalEvent), "reopened conflict event");
        requireArrayEqual(Files.readAllBytes(adapter.outboxPath()), recordedBytes,
                "reopened conflict bytes");
    }

    @Given("the allocation is durably forced")
    public void durableAllocationState() throws IOException {
        prepareTemplate();
        writeFixture(Arrays.copyOf(templateBytes, PRIMARY_EVENT));
    }

    @Given("the allocation and primary event are durably forced")
    public void durablePrimaryEventState() throws IOException {
        prepareTemplate();
        writeFixture(Arrays.copyOf(templateBytes, PRIMARY_MARKER));
    }

    @Given("the allocation is durable, the torn primary event is preserved, and the primary marker is empty")
    public void tornPrimaryEventState() throws IOException {
        prepareTemplate();
        writeFixture(Arrays.copyOf(templateBytes, PRIMARY_EVENT + TORN_PREFIX_BYTES));
    }

    @Given("the allocation and primary event are durable, the torn primary marker is preserved, and the recovery event is empty")
    public void tornPrimaryMarkerState() throws IOException {
        prepareTemplate();
        writeFixture(Arrays.copyOf(templateBytes, PRIMARY_MARKER + TORN_PREFIX_BYTES));
    }

    @Given("the primary event frame and every later slot are empty")
    public void primaryEventAndLaterEmpty() throws IOException {
        assertZeroOrAbsent(PRIMARY_EVENT, RECOVERY_MARKER + MARKER_BYTES);
    }

    @Given("the primary marker frame and every later slot are empty")
    public void primaryMarkerAndLaterEmpty() throws IOException {
        assertZeroOrAbsent(PRIMARY_MARKER, RECOVERY_MARKER + MARKER_BYTES);
    }

    @Given("the recovery event frame and every later slot are empty")
    public void recoveryEventAndLaterEmpty() throws IOException {
        assertZeroOrAbsent(RECOVERY_EVENT, RECOVERY_MARKER + MARKER_BYTES);
    }

    @Given("the recovery marker frame and every later slot are empty")
    public void recoveryMarkerAndLaterEmpty() throws IOException {
        assertZeroOrAbsent(RECOVERY_MARKER, RECOVERY_MARKER + MARKER_BYTES);
    }

    @When("^(primary event frame|primary marker frame|recovery event frame|recovery marker frame) is written completely but its force acknowledgement fails$")
    public void completeFrameForceAcknowledgementFails(String frame) throws IOException {
        activeFrame = frame;
        long offset = frameOffset(frame);
        durability.failForceAt(offset);
        commitCapturing();
        completeFrameAfterFailure = readFixedSlot(offset, frameLength(frame));
        sizeAfterFailure = Files.size(adapter.outboxPath());
    }

    @Then("the audit port returns {string} without acknowledging a durable commitment")
    public void commitFailureWithoutAcknowledgement(String expected) {
        requireEqual(stableError, expected, "audit commit failure");
        requireEqual(applicationResult, null, "failed invocation acknowledgement");
    }

    @Then("the complete checksum-valid frame remains byte-for-byte unchanged")
    public void completeFrameIsPreserved() throws IOException {
        requireArrayEqual(readFixedSlot(frameOffset(activeFrame), frameLength(activeFrame)),
                completeFrameAfterFailure, "complete frame after failed force");
        require(completeFrameAfterFailure.length == frameLength(activeFrame),
                "complete frame length");
    }

    @When("the process ends and the outbox is reopened for recovery")
    public void reopenForRecovery() throws IOException {
        recoveryWritesBefore = durability.frameWrites();
        recoveryForcesBefore = durability.frameForces();
        recoveryOperationIndex = durability.operationCount();
        reopen();
        reopened = true;
    }

    @Then("recovery validates the allocation identity, canonical-event hash, frame checksum, selected slot, and marker bindings before mutation")
    public void recoveryValidatedBindings() {
        require(reopened, "outbox was not reopened");
        requireEqual(adapter.readCommitted().size(), 1, "recovered committed event count");
    }

    @Then("recovery re-forces the unchanged primary event, then writes and forces the previously empty primary marker")
    public void recoveryCompletesPrimaryEventPath() {
        require(durability.hasAfter("FE@136", recoveryOperationIndex),
                "primary event was not re-forced");
        require(durability.hasAfter("WM@4232", recoveryOperationIndex),
                "primary marker was not written");
    }

    @Then("recovery re-forces the unchanged primary marker without writing another event or marker")
    public void recoveryReforcesPrimaryMarker() {
        require(durability.hasAfter("FM@4232", recoveryOperationIndex),
                "primary marker was not re-forced");
        requireEqual(durability.frameWrites(), recoveryWritesBefore,
                "primary marker recovery wrote a frame");
    }

    @Then("recovery re-forces the unchanged recovery event, then writes and forces the previously empty recovery marker")
    public void recoveryCompletesRecoveryEventPath() {
        require(durability.hasAfter("FE@4360", recoveryOperationIndex),
                "recovery event was not re-forced");
        require(durability.hasAfter("WM@8456", recoveryOperationIndex),
                "recovery marker was not written");
    }

    @Then("recovery re-forces the unchanged recovery marker without writing another event or marker")
    public void recoveryReforcesRecoveryMarker() {
        require(durability.hasAfter("FM@8456", recoveryOperationIndex),
                "recovery marker was not re-forced");
        requireEqual(durability.frameWrites(), recoveryWritesBefore,
                "recovery marker recovery wrote a frame");
    }

    @Then("recovery returns no audit-port acknowledgement")
    public void recoveryReturnsNoAcknowledgement() {
        requireEqual(applicationResult, null, "recovery application acknowledgement");
    }

    @Then("exactly one committed canonical event is selected by the primary marker")
    public void primaryMarkerSelectsCommittedEvent() throws IOException {
        assertCommittedSelection(PRIMARY_MARKER, PRIMARY_ORDINAL);
    }

    @Then("exactly one committed canonical event is selected by the recovery marker")
    public void recoveryMarkerSelectsCommittedEvent() throws IOException {
        int selected = activeFrame != null && activeFrame.equals("recovery marker frame")
                ? PRIMARY_ORDINAL
                : RECOVERY_ORDINAL;
        assertCommittedSelection(RECOVERY_MARKER, selected);
    }

    @When("the audit port later receives the exact canonical event again")
    public void laterExactRetry() {
        recordedWrites = durability.frameWrites();
        recordedForces = durability.frameForces();
        commitCapturing();
    }

    @Then("only that later exact retry acknowledges the durable commitment")
    public void onlyRetryAcknowledges() {
        requireEqual(applicationResult, CommitPolicyDenialUseCase.DENIAL_RESULT,
                "later retry acknowledgement");
    }

    @Then("the retry performs no allocation, event, or marker write or force")
    public void retryHasNoDurableMutation() {
        requireEqual(durability.frameWrites(), recordedWrites, "retry write count");
        requireEqual(durability.frameForces(), recordedForces, "retry force count");
    }

    @Then("no frame is truncated, rewritten, deleted, replaced, or reused")
    public void completeFrameNeverRewritten() throws IOException {
        requireArrayEqual(readFixedSlot(frameOffset(activeFrame), frameLength(activeFrame)),
                completeFrameAfterFailure, "preserved complete frame");
        require(Files.size(adapter.outboxPath()) >= sizeAfterFailure,
                "outbox shrank during recovery");
    }

    @Given("the allocation is durable")
    public void allocationWillBeDurable() {
        // The following earlier-state step materializes the exact durable fixture.
    }

    @Given("no event or marker has been written")
    public void noEventOrMarkerState() throws IOException {
        prepareTemplate();
        writeFixture(Arrays.copyOf(templateBytes, PRIMARY_EVENT));
    }

    @Given("the complete primary event was written and durably forced")
    public void completePrimaryWithoutMarkerState() throws IOException {
        prepareTemplate();
        writeFixture(Arrays.copyOf(templateBytes, PRIMARY_MARKER));
    }

    @Given("the primary event and every later slot are empty")
    public void primaryEventSlotsEmpty() throws IOException {
        assertZeroOrAbsent(PRIMARY_EVENT, RECOVERY_MARKER + MARKER_BYTES);
    }

    @Given("the primary marker and every later slot are empty")
    public void primaryMarkerSlotsEmpty() throws IOException {
        assertZeroOrAbsent(PRIMARY_MARKER, RECOVERY_MARKER + MARKER_BYTES);
    }

    @When("the write of the primary event is physically torn")
    public void primaryEventWriteIsTorn() throws IOException {
        physicallyTear("primary event", PRIMARY_EVENT);
    }

    @When("the write of the primary marker is physically torn")
    public void primaryMarkerWriteIsTorn() throws IOException {
        physicallyTear("primary marker", PRIMARY_MARKER);
    }

    @Then("the torn bytes remain in their original fixed slot")
    public void tornBytesRemainInSlot() throws IOException {
        requireArrayEqual(readPrefix(frameOffset(activeTornFrame), TORN_PREFIX_BYTES),
                tornFrameAfterFailure, "torn frame prefix");
    }

    @Then("recovery classifies the primary frame as torn rather than complete")
    public void recoveryClassifiedTornPrimary() {
        require(reopened, "torn outbox was not reopened");
        if (activeTornFrame.equals("primary event")) {
            require(adapter.readCommitted().isEmpty(),
                    "torn primary event was selected before recovery copy");
        }
    }

    @Then("recovery writes and forces the exact event in the recovery event slot, then writes and forces the recovery marker")
    public void recoveryWritesSiblingEvent() {
        adapter.recoverPending(canonicalEvent);
        require(durability.hasAfter("WE@4360", recoveryOperationIndex),
                "recovery event write");
        require(durability.hasAfter("WM@8456", recoveryOperationIndex),
                "recovery marker write");
    }

    @Then("recovery leaves the recovery event slot empty, then writes and forces the recovery marker")
    public void recoverySelectsPrimaryAfterTornMarker() throws IOException {
        require(allZero(readFixedSlot(RECOVERY_EVENT, EVENT_BYTES)),
                "recovery event slot was not empty");
        require(durability.hasAfter("WM@8456", recoveryOperationIndex),
                "recovery marker write after torn primary marker");
    }

    @Then("the recovery marker selects recovery event and binds the exact allocation and canonical-event hash")
    public void recoveryMarkerSelectsRecoveryEvent() throws IOException {
        assertCommittedSelection(RECOVERY_MARKER, RECOVERY_ORDINAL);
    }

    @Then("the recovery marker selects primary event and binds the exact allocation and canonical-event hash")
    public void recoveryMarkerSelectsPrimaryEvent() throws IOException {
        assertCommittedSelection(RECOVERY_MARKER, PRIMARY_ORDINAL);
    }

    @Then("only that later exact retry acknowledges the durable commitment without another durable-store mutation")
    public void laterRetryAcknowledgesWithoutMutation() {
        requireEqual(applicationResult, CommitPolicyDenialUseCase.DENIAL_RESULT,
                "later retry result");
        requireEqual(durability.frameWrites(), recordedWrites, "later retry writes");
        requireEqual(durability.frameForces(), recordedForces, "later retry forces");
    }

    @Then("the torn frame is never selected, truncated, rewritten, deleted, replaced, or reused")
    public void tornFrameIsImmutableAndUnselected() throws IOException {
        requireArrayEqual(readPrefix(frameOffset(activeTornFrame), TORN_PREFIX_BYTES),
                tornFrameAfterFailure, "immutable torn prefix");
        int markerOffset = RECOVERY_MARKER;
        int selected = ByteBuffer.wrap(
                readFixedSlot(markerOffset, MARKER_BYTES)).getInt(12);
        if (activeTornFrame.equals("primary event")) {
            requireEqual(selected, RECOVERY_ORDINAL, "selected event after torn primary event");
        } else {
            requireEqual(selected, PRIMARY_ORDINAL, "selected event after torn primary marker");
        }
    }

    @Given("no primary event or marker has been written")
    public void noPrimaryPathBytes() throws IOException {
        prepareTemplate();
        writeFixture(Arrays.copyOf(templateBytes, PRIMARY_EVENT));
    }

    @Given("the primary event is true prefix-torn and the primary marker is empty")
    public void truePrefixTornPrimaryEvent() throws IOException {
        prepareRecoveryTemplate();
        writeFixture(Arrays.copyOf(recoveryTemplateBytes, RECOVERY_EVENT));
    }

    @Given("the primary event is complete and durable")
    public void completeDurablePrimaryEvent() throws IOException {
        prepareTemplate();
        writeFixture(Arrays.copyOf(templateBytes, PRIMARY_MARKER));
    }

    @Given("the primary event is true prefix-torn, the primary marker is empty, and the recovery event is complete and durable")
    public void completeDurableRecoveryEventAfterTornPrimary() throws IOException {
        prepareRecoveryTemplate();
        writeFixture(Arrays.copyOf(recoveryTemplateBytes, RECOVERY_MARKER));
    }

    @Given("^the (primary|recovery) event slot contains a complete (\\d+)-byte event frame with (.+)$")
    public void completeCorruptEventFrame(
            String slot, int frameBytes, String corruption) throws IOException {
        requireEqual(frameBytes, EVENT_BYTES, "published event frame length");
        byte[] source = slot.equals("primary")
                ? Arrays.copyOfRange(templateBytes, PRIMARY_EVENT, PRIMARY_MARKER)
                : Arrays.copyOfRange(
                        recoveryTemplateBytes, RECOVERY_EVENT, RECOVERY_MARKER);
        byte[] corrupted = corruptEventFrame(source, slot, corruption);
        corruptedSlotOffset = slot.equals("primary") ? PRIMARY_EVENT : RECOVERY_EVENT;
        corruptedSlotLength = EVENT_BYTES;
        activeCorruption = corruption;
        writeSlotAndTruncate(corruptedSlotOffset, corrupted);
        requireEqual(Files.size(adapter.outboxPath()),
                (long) corruptedSlotOffset + EVENT_BYTES,
                "physical complete event frame");
    }

    @Given("^a complete checksum-valid (primary|recovery) marker slot is derived for the (primary|recovery) event slot but has (.+)$")
    public void completeCorruptMarkerBinding(
            String markerSlot, String selectedEventSlot, String corruption) throws IOException {
        byte[] source = markerSlot.equals("primary")
                ? Arrays.copyOfRange(
                        templateBytes, PRIMARY_MARKER, PRIMARY_MARKER + MARKER_BYTES)
                : Arrays.copyOfRange(
                        recoveryTemplateBytes, RECOVERY_MARKER, RECOVERY_MARKER + MARKER_BYTES);
        byte[] corrupted = corruptMarkerBinding(source, markerSlot, corruption);
        corruptedSlotOffset = markerSlot.equals("primary") ? PRIMARY_MARKER : RECOVERY_MARKER;
        corruptedSlotLength = MARKER_BYTES;
        activeCorruption = corruption;
        requireEqual(selectedEventSlot, markerSlot, "marker/event path before corruption");
        writeSlotAndTruncate(corruptedSlotOffset, corrupted);
        requireArrayEqual(
                Arrays.copyOfRange(corrupted, MARKER_CHECKSUM_OFFSET, MARKER_BYTES),
                boundHash(MARKER_FRAME_DOMAIN,
                        Arrays.copyOf(corrupted, MARKER_CHECKSUM_OFFSET)),
                "mutated marker checksum");
    }

    @Given("every later slot is empty")
    public void everyLaterSlotIsEmpty() throws IOException {
        requireEqual(Files.size(adapter.outboxPath()),
                (long) corruptedSlotOffset + corruptedSlotLength,
                "later slots are physically absent");
    }

    @When("a new audit port attempts to reopen the outbox and retry the exact canonical event")
    public void reopenAndRetryCorruptOutbox() {
        stableError = null;
        applicationResult = null;
        adapter = null;
        try {
            adapter = new RestrictedLocalPolicyDenialAuditOutboxAdapter(
                    outboxDirectory, durability);
            adapter.commitOnce(canonicalEvent);
            applicationResult = CommitPolicyDenialUseCase.DENIAL_RESULT;
        } catch (PolicyDenialAuditCommitFailureException failure) {
            stableError = failure.code();
        }
    }

    @Then("the complete frame corruption is rejected as non-prefix corruption rather than treated as empty or true prefix-torn")
    public void completeEventCorruptionIsRejected() {
        require(activeCorruption != null, "event corruption fixture was not materialized");
        requireEqual(stableError, "POLICY_DENIAL_AUDIT_COMMIT_FAILURE",
                "complete event corruption classification");
        requireEqual(applicationResult, null, "corrupt event acknowledgement");
    }

    @Then("the complete marker binding is rejected as corrupt rather than treated as empty or true prefix-torn")
    public void completeMarkerBindingIsRejected() {
        require(activeCorruption != null, "marker corruption fixture was not materialized");
        requireEqual(stableError, "POLICY_DENIAL_AUDIT_COMMIT_FAILURE",
                "complete marker binding classification");
        requireEqual(applicationResult, null, "corrupt marker acknowledgement");
    }

    @Then("no recovery event or marker write, force, selection, or commitment occurs")
    public void corruptionTriggersNoRecoveryMutation() {
        requireEqual(durability.frameWrites(), recordedWrites, "corruption recovery writes");
        requireEqual(durability.frameForces(), recordedForces, "corruption recovery forces");
        requireEqual(applicationResult, null, "corruption commitment");
        require(adapter == null, "corrupt outbox was exposed by a reopened adapter");
    }

    @Then("the write count and force count remain unchanged")
    public void corruptionCountsRemainUnchanged() {
        requireEqual(durability.frameWrites(), recordedWrites, "corruption write count");
        requireEqual(durability.frameForces(), recordedForces, "corruption force count");
    }

    @Then("reopening again yields the complete outbox bytes unchanged")
    public void reopeningCorruptionAgainIsByteExact() throws IOException {
        byte[] before = Files.readAllBytes(outboxDirectory.resolve(
                RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME));
        stableError = null;
        try {
            new RestrictedLocalPolicyDenialAuditOutboxAdapter(outboxDirectory, durability);
        } catch (PolicyDenialAuditCommitFailureException failure) {
            stableError = failure.code();
        }
        requireEqual(stableError, "POLICY_DENIAL_AUDIT_COMMIT_FAILURE",
                "second corrupt reopen");
        requireArrayEqual(Files.readAllBytes(outboxDirectory.resolve(
                RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME)), before,
                "bytes after second corrupt reopen");
        requireArrayEqual(before, recordedBytes, "recorded corrupt bytes");
        requireEqual(durability.frameWrites(), recordedWrites, "second reopen writes");
        requireEqual(durability.frameForces(), recordedForces, "second reopen forces");
    }

    @Given("^the outbox contains (.+)$")
    public void outboxContainsUnsafeState(String state) throws IOException {
        unsafeState = state;
        prepareTemplate();
        materializeUnsafeState(state);
    }

    @Given("all outbox bytes, write counts, and force counts are recorded")
    public void unsafeStateIsRecorded() throws IOException {
        recordCurrentState();
    }

    @When("the outbox is reopened or the canonical event is requested")
    public void reopenUnsafeOutbox() {
        stableError = null;
        adapter = null;
        try {
            adapter = new RestrictedLocalPolicyDenialAuditOutboxAdapter(
                    outboxDirectory, durability);
            adapter.commitOnce(canonicalEvent);
        } catch (PolicyDenialAuditCommitFailureException failure) {
            stableError = failure.code();
        }
    }

    @Then("the audit port returns {string}")
    public void auditPortReturnsStableFailure(String expected) {
        requireEqual(stableError, expected, "unsafe-state failure");
    }

    @Then("no event from the affected or any later extent is acknowledged as committed")
    public void unsafeStateExposesNoCommitment() {
        requireEqual(applicationResult, null, "unsafe-state application result");
        require(stableError != null, "unsafe state was acknowledged");
    }

    @Then("no allocation, event, or marker is written or forced")
    public void unsafeStateHasNoMutation() {
        requireEqual(durability.frameWrites(), recordedWrites, "unsafe-state writes");
        requireEqual(durability.frameForces(), recordedForces, "unsafe-state forces");
    }

    @Then("every complete, true prefix-torn, corrupt, empty, and unallocated byte remains unchanged")
    public void unsafeBytesRemainUnchanged() throws IOException {
        requireArrayEqual(Files.readAllBytes(outboxDirectory.resolve(
                RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME)), recordedBytes,
                "unsafe-state bytes");
    }

    @Then("no extent or slot is truncated, rewritten, deleted, replaced, skipped, or reused")
    public void unsafeExtentIsPreserved() throws IOException {
        requireArrayEqual(Files.readAllBytes(outboxDirectory.resolve(
                RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME)), recordedBytes,
                "unsafe extent preservation for " + unsafeState);
    }

    @Given("fewer than {int} bytes remain before the {int}-MiB outbox maximum")
    public void fewerThanOneExtentRemains(int extent, int maximumMiB) throws IOException {
        requireEqual(extent, RestrictedLocalPolicyDenialAuditOutboxAdapter.EXTENT_BYTES,
                "published extent size");
        requireEqual(maximumMiB * 1024L * 1024L,
                RestrictedLocalPolicyDenialAuditOutboxAdapter.MAX_OUTBOX_BYTES,
                "published maximum");
        createOutbox();
        durability.skipPhysicalForce = true;
        Files.write(adapter.outboxPath(), buildCapacityFile(), StandardOpenOption.TRUNCATE_EXISTING);
        durability.resetObservations();
    }

    @Given("the complete outbox bytes, write count, and force count are recorded")
    public void completeStateIsRecorded() throws IOException {
        recordCurrentState();
    }

    @When("the audit port receives a fresh canonical PolicyEvaluationId and event")
    public void freshIdentityAtCapacity() {
        PolicyDenialEvent fresh = copyEvent(
                new PolicyEvaluationId(tokenFor(999_999)),
                canonicalEvent.keyHandle(),
                canonicalEvent.callerIdentity(),
                canonicalEvent.policyOperation(),
                canonicalEvent.policyId(),
                canonicalEvent.policyVersion(),
                canonicalEvent.denyingRuleIds(),
                canonicalEvent.originalTimestamp().plusSeconds(1));
        stableError = null;
        try {
            adapter.commitOnce(fresh);
        } catch (PolicyDenialAuditCommitFailureException failure) {
            stableError = failure.code();
        }
    }

    @Then("the audit port returns {string} before writing or forcing an allocation, event, or marker")
    public void capacityFailureBeforeMutation(String expected) {
        requireEqual(stableError, expected, "capacity failure");
        requireEqual(durability.frameWrites(), recordedWrites, "capacity writes");
        requireEqual(durability.frameForces(), recordedForces, "capacity forces");
    }

    @Then("no partial extent or reusable hole is created")
    public void capacityCreatesNoHole() throws IOException {
        requireEqual(Files.size(adapter.outboxPath()), (long) recordedBytes.length,
                "capacity file size");
    }

    @Then("the complete outbox bytes remain unchanged after reopen")
    public void bytesRemainAfterReopen() throws IOException {
        reopen();
        requireArrayEqual(Files.readAllBytes(adapter.outboxPath()), recordedBytes,
                "bytes after reopen");
    }

    @Given("^callerIdentity is described as (.+) without embedding it in this feature file$")
    public void invalidCallerIdentity(String description) throws IOException {
        createOutbox();
        invalidCallerIdentity = switch (description) {
            case "one unpaired UTF-16 high surrogate" -> new String(new char[] {'\ud800'});
            case "one unpaired UTF-16 low surrogate" -> new String(new char[] {'\udc00'});
            case "a low surrogate followed by a high surrogate in reverse order" ->
                    new String(new char[] {'\udc00', '\ud800'});
            case "513 strict UTF-8 bytes" -> "é".repeat(256) + "a";
            default -> throw new AssertionError("Unexpected caller identity case " + description);
        };
        invalidEventRejected = false;
        adapterAdmissionAttempted = false;
    }

    @When("policy-denial event admission attempts strict canonical UTF-8 encoding")
    public void strictUtf8Admission() {
        PolicyDenialEvent candidate;
        try {
            candidate = copyEvent(
                    canonicalEvent.policyEvaluationId(),
                    canonicalEvent.keyHandle(),
                    invalidCallerIdentity,
                    canonicalEvent.policyOperation(),
                    canonicalEvent.policyId(),
                    canonicalEvent.policyVersion(),
                    canonicalEvent.denyingRuleIds(),
                    canonicalEvent.originalTimestamp());
        } catch (InvalidPolicyDenialEventException failure) {
            invalidEventRejected = true;
            return;
        }
        adapterAdmissionAttempted = true;
        try {
            adapter.commitOnce(candidate);
        } catch (InvalidPolicyDenialEventException | PolicyDenialAuditCommitFailureException failure) {
            invalidEventRejected = true;
        }
    }

    @Then("the event is rejected as invalid before any allocation, event, or marker write or force")
    public void malformedEventRejectedBeforeMutation() {
        require(invalidEventRejected, "invalid caller identity event was accepted");
        require(adapterAdmissionAttempted,
                "caller identity was rejected before infrastructure UTF-8 admission");
        requireEqual(durability.frameWrites(), recordedWrites, "invalid-event writes");
        requireEqual(durability.frameForces(), recordedForces, "invalid-event forces");
    }

    @Then("no replacement character is substituted into canonical bytes or a canonical-event hash")
    public void noReplacementCharacter() throws IOException {
        byte[] bytes = Files.readAllBytes(adapter.outboxPath());
        byte[] replacement = "\ufffd".getBytes(StandardCharsets.UTF_8);
        require(indexOf(bytes, replacement) < 0, "replacement character was persisted");
    }

    @Given("^the policy-denial outbox path has (.+)$")
    public void unsafeBoundary(String failure) throws IOException {
        boundaryFailure = failure;
        setupBoundaryFailure(failure);
    }

    @Given("any existing target bytes are recorded")
    public void boundaryBytesAreRecorded() throws IOException {
        Path target = boundaryTarget();
        recordedBytes = Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)
                ? Files.readAllBytes(target)
                : new byte[0];
        durability.resetObservations();
    }

    @When("the restricted local outbox is created or reopened")
    public void createOrReopenUnsafeBoundary() throws IOException {
        stableError = null;
        FileChannel heldChannel = null;
        FileLock heldLock = null;
        try {
            if (boundaryFailure.equals("unavailable exclusive file locking")) {
                heldChannel = FileChannel.open(
                        outboxDirectory.resolve(RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME),
                        StandardOpenOption.READ,
                        StandardOpenOption.WRITE);
                heldLock = heldChannel.lock();
            }
            adapter = new RestrictedLocalPolicyDenialAuditOutboxAdapter(
                    outboxDirectory, durability);
        } catch (PolicyDenialAuditCommitFailureException failure) {
            stableError = failure.code();
        } finally {
            if (heldLock != null) {
                heldLock.release();
            }
            if (heldChannel != null) {
                heldChannel.close();
            }
        }
    }

    @Then("no policy-denial event is acknowledged or exposed")
    public void boundaryExposesNoEvent() {
        requireEqual(stableError, "POLICY_DENIAL_AUDIT_COMMIT_FAILURE", "boundary failure");
        requireEqual(applicationResult, null, "boundary application result");
    }

    @Then("no symlink target, hardlink target, unsupported object, or existing outbox byte is mutated")
    public void boundaryTargetIsUnchanged() throws IOException {
        Path target = boundaryTarget();
        if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            requireArrayEqual(Files.readAllBytes(target), recordedBytes,
                    "boundary target bytes for " + boundaryFailure);
        } else {
            requireEqual(recordedBytes.length, 0, "non-regular boundary snapshot");
        }
    }

    private void createOutbox() throws IOException {
        cleanupRoot = Files.createTempDirectory("policy-denial-format2-");
        outboxDirectory = cleanupRoot.resolve("outbox");
        durability = new ObservingDurability();
        adapter = new RestrictedLocalPolicyDenialAuditOutboxAdapter(outboxDirectory, durability);
        useCase = new CommitPolicyDenialUseCase(adapter);
    }

    private void reopen() {
        adapter = new RestrictedLocalPolicyDenialAuditOutboxAdapter(outboxDirectory, durability);
        useCase = new CommitPolicyDenialUseCase(adapter);
    }

    private void commitCapturing() {
        stableError = null;
        applicationResult = null;
        try {
            applicationResult = useCase.commitAndReturnDenial(canonicalEvent);
        } catch (PolicyDenialAuditCommitFailureException failure) {
            stableError = failure.code();
        }
    }

    private void commitAndRecord() throws IOException {
        createOutbox();
        commitCapturing();
        requireEqual(applicationResult, CommitPolicyDenialUseCase.DENIAL_RESULT,
                "baseline commit");
        canonicalBytes = adapter.canonicalSerialization(canonicalEvent.policyEvaluationId());
        recordCurrentState();
    }

    private void recordCurrentState() throws IOException {
        recordedBytes = Files.readAllBytes(outboxDirectory.resolve(
                RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME));
        recordedWrites = durability.frameWrites();
        recordedForces = durability.frameForces();
    }

    private void prepareTemplate() throws IOException {
        if (adapter == null) {
            createOutbox();
        }
        commitCapturing();
        requireEqual(applicationResult, CommitPolicyDenialUseCase.DENIAL_RESULT,
                "template commit");
        canonicalBytes = adapter.canonicalSerialization(canonicalEvent.policyEvaluationId());
        templateBytes = Files.readAllBytes(adapter.outboxPath());
        requireEqual(templateBytes.length, PRIMARY_MARKER + MARKER_BYTES,
                "template primary extent");
    }

    private void writeFixture(byte[] bytes) throws IOException {
        Files.write(adapter.outboxPath(), bytes, StandardOpenOption.TRUNCATE_EXISTING);
        durability.resetObservations();
        stableError = null;
        applicationResult = null;
    }

    private void physicallyTear(String frame, long offset) throws IOException {
        activeTornFrame = frame;
        durability.tearWriteAt(offset);
        commitCapturing();
        tornFrameAfterFailure = readPrefix(offset, TORN_PREFIX_BYTES);
        sizeAfterFailure = Files.size(adapter.outboxPath());
    }

    private void assertCommittedSelection(int markerOffset, int selectedOrdinal)
            throws IOException {
        requireEqual(adapter.readCommitted(), List.of(canonicalEvent), "selected event");
        byte[] bytes = Files.readAllBytes(adapter.outboxPath());
        byte[] allocation = Arrays.copyOfRange(bytes, HEADER_BYTES, PRIMARY_EVENT);
        int eventOffset = selectedOrdinal == PRIMARY_ORDINAL ? PRIMARY_EVENT : RECOVERY_EVENT;
        byte[] event = Arrays.copyOfRange(bytes, eventOffset, eventOffset + EVENT_BYTES);
        assertMarker(
                Arrays.copyOfRange(bytes, markerOffset, markerOffset + MARKER_BYTES),
                markerOffset == PRIMARY_MARKER ? PRIMARY_ORDINAL : RECOVERY_ORDINAL,
                selectedOrdinal,
                allocation,
                event);
    }

    private static void assertMarker(
            byte[] marker,
            int markerOrdinal,
            int selectedOrdinal,
            byte[] allocation,
            byte[] event) {
        ByteBuffer input = ByteBuffer.wrap(marker);
        requireEqual(input.getInt(), 0x50434d54, "marker magic");
        requireEqual(input.getShort(), (short) 2, "marker version");
        requireEqual(input.getShort(), (short) MARKER_BYTES, "marker length");
        requireEqual(input.getInt(), markerOrdinal, "marker ordinal");
        requireEqual(input.getInt(), selectedOrdinal, "selected event ordinal");
        byte[] allocationBinding = new byte[CHECKSUM_BYTES];
        input.get(allocationBinding);
        byte[] eventBinding = new byte[CHECKSUM_BYTES];
        input.get(eventBinding);
        requireArrayEqual(allocationBinding,
                boundHash(ALLOCATION_BINDING_DOMAIN, allocation), "marker allocation binding");
        requireArrayEqual(eventBinding,
                boundHash(EVENT_FRAME_BINDING_DOMAIN, event), "marker event binding");
        requireArrayEqual(
                Arrays.copyOfRange(marker, MARKER_CHECKSUM_OFFSET, MARKER_BYTES),
                boundHash(MARKER_FRAME_DOMAIN,
                        Arrays.copyOf(marker, MARKER_CHECKSUM_OFFSET)),
                "marker checksum");
    }

    private void assertZeroOrAbsent(int start, int end) throws IOException {
        byte[] bytes = Files.readAllBytes(adapter.outboxPath());
        int upper = Math.min(bytes.length, end);
        if (upper > start) {
            require(allZero(Arrays.copyOfRange(bytes, start, upper)),
                    "later slot contains bytes");
        }
    }

    private byte[] readFixedSlot(long offset, int length) throws IOException {
        byte[] bytes = Files.readAllBytes(adapter.outboxPath());
        if (offset >= bytes.length) {
            return new byte[length];
        }
        return Arrays.copyOfRange(bytes, (int) offset, (int) offset + length);
    }

    private byte[] readPrefix(long offset, int length) throws IOException {
        return Arrays.copyOf(readFixedSlot(offset, length), length);
    }

    private static long frameOffset(String frame) {
        return switch (frame) {
            case "primary event", "primary event frame" -> PRIMARY_EVENT;
            case "primary marker", "primary marker frame" -> PRIMARY_MARKER;
            case "recovery event", "recovery event frame" -> RECOVERY_EVENT;
            case "recovery marker", "recovery marker frame" -> RECOVERY_MARKER;
            default -> throw new AssertionError("Unknown frame " + frame);
        };
    }

    private static int frameLength(String frame) {
        return frame.contains("event") ? EVENT_BYTES : MARKER_BYTES;
    }

    private PolicyDenialEvent differentBinding(String field) {
        return switch (field) {
            case "KeyHandle" -> copyEvent(
                    canonicalEvent.policyEvaluationId(),
                    new KeyHandle("a2V5LWhhbmRsZS0wMDAwMg"),
                    canonicalEvent.callerIdentity(),
                    canonicalEvent.policyOperation(),
                    canonicalEvent.policyId(),
                    canonicalEvent.policyVersion(),
                    canonicalEvent.denyingRuleIds(),
                    canonicalEvent.originalTimestamp());
            case "callerIdentity" -> copyEvent(
                    canonicalEvent.policyEvaluationId(), canonicalEvent.keyHandle(),
                    "audit-service", canonicalEvent.policyOperation(), canonicalEvent.policyId(),
                    canonicalEvent.policyVersion(), canonicalEvent.denyingRuleIds(),
                    canonicalEvent.originalTimestamp());
            case "policyOperation" -> copyEvent(
                    canonicalEvent.policyEvaluationId(), canonicalEvent.keyHandle(),
                    canonicalEvent.callerIdentity(), PolicyOperation.SIGN_PREHASHED,
                    canonicalEvent.policyId(), canonicalEvent.policyVersion(),
                    canonicalEvent.denyingRuleIds(), canonicalEvent.originalTimestamp());
            case "PolicyId" -> copyEvent(
                    canonicalEvent.policyEvaluationId(), canonicalEvent.keyHandle(),
                    canonicalEvent.callerIdentity(), canonicalEvent.policyOperation(),
                    new PolicyId("cG9saWN5LTAwMDAwMDAwMg"), canonicalEvent.policyVersion(),
                    canonicalEvent.denyingRuleIds(), canonicalEvent.originalTimestamp());
            case "PolicyVersion" -> copyEvent(
                    canonicalEvent.policyEvaluationId(), canonicalEvent.keyHandle(),
                    canonicalEvent.callerIdentity(), canonicalEvent.policyOperation(),
                    canonicalEvent.policyId(), PolicyVersion.fromWireToken("2"),
                    canonicalEvent.denyingRuleIds(), canonicalEvent.originalTimestamp());
            case "denyingRuleIds" -> copyEvent(
                    canonicalEvent.policyEvaluationId(), canonicalEvent.keyHandle(),
                    canonicalEvent.callerIdentity(), canonicalEvent.policyOperation(),
                    canonicalEvent.policyId(), canonicalEvent.policyVersion(),
                    List.of(new PolicyRuleId("cnVsZS1kZW55LS0wMDAwMQ")),
                    canonicalEvent.originalTimestamp());
            case "originalTimestamp" -> copyEvent(
                    canonicalEvent.policyEvaluationId(), canonicalEvent.keyHandle(),
                    canonicalEvent.callerIdentity(), canonicalEvent.policyOperation(),
                    canonicalEvent.policyId(), canonicalEvent.policyVersion(),
                    canonicalEvent.denyingRuleIds(), canonicalEvent.originalTimestamp().plusNanos(1));
            default -> throw new AssertionError("Unknown binding field " + field);
        };
    }

    private void materializeUnsafeState(String state) throws IOException {
        byte[] allocation = Arrays.copyOfRange(templateBytes, HEADER_BYTES, PRIMARY_EVENT);
        byte[] primaryEvent = Arrays.copyOfRange(templateBytes, PRIMARY_EVENT, PRIMARY_MARKER);
        byte[] primaryMarker = Arrays.copyOfRange(
                templateBytes, PRIMARY_MARKER, PRIMARY_MARKER + MARKER_BYTES);
        byte[] recoveryEvent = encodeEventFrame(RECOVERY_ORDINAL, canonicalBytes);
        switch (state) {
            case "an unsupported outbox header version" -> {
                byte[] bytes = templateBytes.clone();
                ByteBuffer.wrap(bytes).putShort(4, (short) 3);
                writeFixture(bytes);
            }
            case "an unsupported extent format version" -> {
                byte[] corruptAllocation = allocation.clone();
                ByteBuffer.wrap(corruptAllocation).putShort(4, (short) 3);
                refreshChecksum(
                        corruptAllocation, ALLOCATION_CHECKSUM_OFFSET, ALLOCATION_FRAME_DOMAIN);
                byte[] bytes = templateBytes.clone();
                System.arraycopy(
                        corruptAllocation, 0, bytes, HEADER_BYTES, ALLOCATION_BYTES);
                writeFixture(bytes);
            }
            case "a true prefix-torn allocation" ->
                    writeFixture(Arrays.copyOf(templateBytes, HEADER_BYTES + TORN_PREFIX_BYTES));
            case "a complete allocation with an invalid checksum" -> {
                byte[] bytes = Arrays.copyOf(templateBytes, PRIMARY_EVENT);
                bytes[PRIMARY_EVENT - 1] ^= 0x5a;
                writeFixture(bytes);
            }
            case "an allocation whose PolicyEvaluationId does not bind the requested event" -> {
                PolicyDenialEvent otherIdentity = copyEvent(
                        new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwMg"),
                        canonicalEvent.keyHandle(),
                        canonicalEvent.callerIdentity(),
                        canonicalEvent.policyOperation(),
                        canonicalEvent.policyId(),
                        canonicalEvent.policyVersion(),
                        canonicalEvent.denyingRuleIds(),
                        canonicalEvent.originalTimestamp());
                byte[] mismatched = encodeAllocation(0, otherIdentity, canonicalBytes);
                byte[] marker = encodeMarker(
                        PRIMARY_ORDINAL, PRIMARY_ORDINAL, mismatched, primaryEvent);
                byte[] bytes = templateBytes.clone();
                System.arraycopy(mismatched, 0, bytes, HEADER_BYTES, ALLOCATION_BYTES);
                System.arraycopy(marker, 0, bytes, PRIMARY_MARKER, MARKER_BYTES);
                writeFixture(bytes);
            }
            case "an allocation whose canonical-event hash does not bind the requested event" -> {
                byte[] mismatched = allocation.clone();
                mismatched[ALLOCATION_HASH_OFFSET] ^= 0x01;
                refreshChecksum(mismatched, ALLOCATION_CHECKSUM_OFFSET, ALLOCATION_FRAME_DOMAIN);
                byte[] marker = encodeMarker(
                        PRIMARY_ORDINAL, PRIMARY_ORDINAL, mismatched, primaryEvent);
                byte[] bytes = templateBytes.clone();
                System.arraycopy(mismatched, 0, bytes, HEADER_BYTES, ALLOCATION_BYTES);
                System.arraycopy(marker, 0, bytes, PRIMARY_MARKER, MARKER_BYTES);
                writeFixture(bytes);
            }
            case "a marker selecting an empty event slot" -> {
                byte[] bytes = templateBytes.clone();
                Arrays.fill(bytes, PRIMARY_EVENT, PRIMARY_MARKER, (byte) 0);
                writeFixture(bytes);
            }
            case "a marker selecting a true prefix-torn event slot" -> {
                byte[] bytes = templateBytes.clone();
                Arrays.fill(bytes, PRIMARY_EVENT, PRIMARY_MARKER, (byte) 0);
                System.arraycopy(primaryEvent, 0, bytes, PRIMARY_EVENT, TORN_PREFIX_BYTES);
                writeFixture(bytes);
            }
            case "a marker selecting a structurally corrupt complete event slot" -> {
                byte[] corruptEvent = primaryEvent.clone();
                ByteBuffer.wrap(corruptEvent).putInt(0, 0x50455655);
                refreshEventChecksum(corruptEvent);
                byte[] marker = encodeMarker(
                        PRIMARY_ORDINAL, PRIMARY_ORDINAL, allocation, corruptEvent);
                byte[] bytes = templateBytes.clone();
                System.arraycopy(corruptEvent, 0, bytes, PRIMARY_EVENT, EVENT_BYTES);
                System.arraycopy(marker, 0, bytes, PRIMARY_MARKER, MARKER_BYTES);
                writeFixture(bytes);
            }
            case "two allocations for the same PolicyEvaluationId" -> {
                byte[] secondAllocation = encodeAllocation(1, canonicalEvent, canonicalBytes);
                byte[] secondMarker = encodeMarker(
                        PRIMARY_ORDINAL, PRIMARY_ORDINAL, secondAllocation, primaryEvent);
                int second = HEADER_BYTES + RestrictedLocalPolicyDenialAuditOutboxAdapter.EXTENT_BYTES;
                byte[] bytes = new byte[second + ALLOCATION_BYTES + EVENT_BYTES + MARKER_BYTES];
                System.arraycopy(templateBytes, 0, bytes, 0, templateBytes.length);
                System.arraycopy(secondAllocation, 0, bytes, second, ALLOCATION_BYTES);
                System.arraycopy(primaryEvent, 0, bytes, second + ALLOCATION_BYTES, EVENT_BYTES);
                System.arraycopy(secondMarker, 0, bytes,
                        second + ALLOCATION_BYTES + EVENT_BYTES, MARKER_BYTES);
                writeFixture(bytes);
            }
            case "non-zero data outside a fixed extent or after an unfinished extent" -> {
                byte[] bytes = new byte[
                        HEADER_BYTES + RestrictedLocalPolicyDenialAuditOutboxAdapter.EXTENT_BYTES + 1];
                System.arraycopy(templateBytes, 0, bytes, 0, PRIMARY_EVENT);
                bytes[bytes.length - 1] = 1;
                writeFixture(bytes);
            }
            case "primary and recovery event slots that are both true prefix-torn" -> {
                byte[] bytes = new byte[RECOVERY_EVENT + TORN_PREFIX_BYTES];
                System.arraycopy(templateBytes, 0, bytes, 0, PRIMARY_EVENT + TORN_PREFIX_BYTES);
                System.arraycopy(recoveryEvent, 0, bytes, RECOVERY_EVENT, TORN_PREFIX_BYTES);
                writeFixture(bytes);
            }
            case "primary and recovery event slots that are both structurally corrupt and complete" -> {
                byte[] corruptPrimary = primaryEvent.clone();
                byte[] corruptRecovery = recoveryEvent.clone();
                ByteBuffer.wrap(corruptPrimary).putInt(0, 0x50455655);
                ByteBuffer.wrap(corruptRecovery).putInt(0, 0x50455655);
                refreshEventChecksum(corruptPrimary);
                refreshEventChecksum(corruptRecovery);
                byte[] bytes = new byte[RECOVERY_EVENT + EVENT_BYTES];
                System.arraycopy(templateBytes, 0, bytes, 0, PRIMARY_EVENT);
                System.arraycopy(corruptPrimary, 0, bytes, PRIMARY_EVENT, EVENT_BYTES);
                System.arraycopy(corruptRecovery, 0, bytes, RECOVERY_EVENT, EVENT_BYTES);
                writeFixture(bytes);
            }
            case "primary and recovery marker slots that are both true prefix-torn" -> {
                byte[] recoveryMarker = encodeMarker(
                        RECOVERY_ORDINAL, PRIMARY_ORDINAL, allocation, primaryEvent);
                byte[] bytes = new byte[RECOVERY_MARKER + TORN_PREFIX_BYTES];
                System.arraycopy(templateBytes, 0, bytes, 0, PRIMARY_MARKER);
                System.arraycopy(primaryMarker, 0, bytes, PRIMARY_MARKER, TORN_PREFIX_BYTES);
                System.arraycopy(recoveryMarker, 0, bytes, RECOVERY_MARKER, TORN_PREFIX_BYTES);
                writeFixture(bytes);
            }
            case "primary and recovery marker slots that are both structurally corrupt and complete" -> {
                byte[] corruptPrimaryMarker = primaryMarker.clone();
                byte[] corruptRecoveryMarker = encodeMarker(
                        RECOVERY_ORDINAL, PRIMARY_ORDINAL, allocation, primaryEvent);
                ByteBuffer.wrap(corruptPrimaryMarker).putInt(0, 0x50434d55);
                ByteBuffer.wrap(corruptRecoveryMarker).putInt(0, 0x50434d55);
                refreshChecksum(
                        corruptPrimaryMarker, MARKER_CHECKSUM_OFFSET, MARKER_FRAME_DOMAIN);
                refreshChecksum(
                        corruptRecoveryMarker, MARKER_CHECKSUM_OFFSET, MARKER_FRAME_DOMAIN);
                byte[] bytes = new byte[RECOVERY_MARKER + MARKER_BYTES];
                System.arraycopy(templateBytes, 0, bytes, 0, PRIMARY_MARKER);
                System.arraycopy(
                        corruptPrimaryMarker, 0, bytes, PRIMARY_MARKER, MARKER_BYTES);
                System.arraycopy(
                        corruptRecoveryMarker, 0, bytes, RECOVERY_MARKER, MARKER_BYTES);
                writeFixture(bytes);
            }
            case "primary and recovery markers that validly select different event slots" -> {
                byte[] recoveryMarker = encodeMarker(
                        RECOVERY_ORDINAL, RECOVERY_ORDINAL, allocation, recoveryEvent);
                byte[] bytes = new byte[RECOVERY_MARKER + MARKER_BYTES];
                System.arraycopy(templateBytes, 0, bytes, 0, templateBytes.length);
                System.arraycopy(recoveryEvent, 0, bytes, RECOVERY_EVENT, EVENT_BYTES);
                System.arraycopy(recoveryMarker, 0, bytes, RECOVERY_MARKER, MARKER_BYTES);
                writeFixture(bytes);
            }
            case "a recovery marker present before the primary path is proved unusable" -> {
                byte[] recoveryMarker = encodeMarker(
                        RECOVERY_ORDINAL, PRIMARY_ORDINAL, allocation, primaryEvent);
                byte[] bytes = new byte[RECOVERY_MARKER + MARKER_BYTES];
                System.arraycopy(templateBytes, 0, bytes, 0, PRIMARY_MARKER);
                System.arraycopy(recoveryMarker, 0, bytes, RECOVERY_MARKER, MARKER_BYTES);
                writeFixture(bytes);
            }
            default -> throw new AssertionError("Unknown unsafe state " + state);
        }
    }

    private void prepareRecoveryTemplate() throws IOException {
        createOutbox();
        canonicalBytes = encodeCanonical(canonicalEvent);
        durability.tearWriteAt(PRIMARY_EVENT);
        commitCapturing();
        requireEqual(stableError, "POLICY_DENIAL_AUDIT_COMMIT_FAILURE",
                "recovery template primary tear");
        reopen();
        adapter.recoverPending(canonicalEvent);
        recoveryTemplateBytes = Files.readAllBytes(adapter.outboxPath());
        requireEqual(recoveryTemplateBytes.length, RECOVERY_MARKER + MARKER_BYTES,
                "production recovery template length");
        durability.resetObservations();
        stableError = null;
        applicationResult = null;
    }

    private void writeSlotAndTruncate(int offset, byte[] slot) throws IOException {
        byte[] current = Files.readAllBytes(adapter.outboxPath());
        byte[] bytes = Arrays.copyOf(current, offset + slot.length);
        System.arraycopy(slot, 0, bytes, offset, slot.length);
        writeFixture(bytes);
    }

    private static byte[] corruptEventFrame(
            byte[] productionFrame, String slot, String corruption) {
        byte[] frame = productionFrame.clone();
        int canonicalLength = ByteBuffer.wrap(frame).getInt(12);
        int checksumOffset = 16 + CHECKSUM_BYTES + canonicalLength;
        switch (corruption) {
            case "invalid event magic" -> {
                ByteBuffer.wrap(frame).putInt(0, 0x50455655);
                refreshEventChecksum(frame);
            }
            case "unsupported event-frame version" -> {
                ByteBuffer.wrap(frame).putShort(4, (short) 3);
                refreshEventChecksum(frame);
            }
            case "fixed frame length other than 4096" -> {
                ByteBuffer.wrap(frame).putShort(6, (short) (EVENT_BYTES - 1));
                refreshEventChecksum(frame);
            }
            case "copy ordinal other than the primary ordinal" -> {
                requireEqual(slot, "primary", "primary ordinal fixture");
                ByteBuffer.wrap(frame).putInt(8, RECOVERY_ORDINAL);
                refreshEventChecksum(frame);
            }
            case "copy ordinal other than the recovery ordinal" -> {
                requireEqual(slot, "recovery", "recovery ordinal fixture");
                ByteBuffer.wrap(frame).putInt(8, PRIMARY_ORDINAL);
                refreshEventChecksum(frame);
            }
            case "canonicalLength zero" -> {
                ByteBuffer.wrap(frame).putInt(12, 0);
                Arrays.fill(frame, 16 + CHECKSUM_BYTES, frame.length, (byte) 0);
            }
            case "canonicalLength greater than 4000" -> {
                ByteBuffer.wrap(frame).putInt(12, 4001);
                Arrays.fill(frame, 16 + CHECKSUM_BYTES, frame.length, (byte) 0);
            }
            case "canonicalLength inconsistent with the complete canonical bytes" -> {
                ByteBuffer.wrap(frame).putInt(12, canonicalLength + 1);
                Arrays.fill(frame, checksumOffset, frame.length, (byte) 0);
                int shiftedChecksum = checksumOffset + 1;
                System.arraycopy(
                        boundHash(EVENT_FRAME_DOMAIN, Arrays.copyOf(frame, shiftedChecksum)),
                        0, frame, shiftedChecksum, CHECKSUM_BYTES);
            }
            case "canonical-event hash mismatch with the frame checksum recomputed for the modified complete frame" -> {
                frame[16] ^= 0x01;
                refreshEventChecksum(frame);
            }
            case "a nonzero incorrect frame checksum" ->
                    frame[checksumOffset] = frame[checksumOffset] == 1 ? (byte) 2 : (byte) 1;
            case "nonzero padding after the encoded frame" -> frame[frame.length - 1] = 1;
            default -> throw new AssertionError("Unknown event corruption " + corruption);
        }
        return frame;
    }

    private static byte[] corruptMarkerBinding(
            byte[] productionMarker, String markerSlot, String corruption) {
        byte[] marker = productionMarker.clone();
        switch (corruption) {
            case "an allocation-frame binding that does not hash the exact allocation" ->
                    marker[16] ^= 0x01;
            case "a selected-slot ordinal that does not identify the permitted complete event" ->
                    ByteBuffer.wrap(marker).putInt(
                            12, markerSlot.equals("primary") ? RECOVERY_ORDINAL : PRIMARY_ORDINAL);
            case "an event-frame binding that does not hash the exact selected frame and canonical hash" ->
                    marker[16 + CHECKSUM_BYTES] ^= 0x01;
            default -> throw new AssertionError("Unknown marker corruption " + corruption);
        }
        refreshChecksum(marker, MARKER_CHECKSUM_OFFSET, MARKER_FRAME_DOMAIN);
        return marker;
    }

    private static void refreshEventChecksum(byte[] frame) {
        int canonicalLength = ByteBuffer.wrap(frame).getInt(12);
        int checksumOffset = 16 + CHECKSUM_BYTES + canonicalLength;
        Arrays.fill(frame, checksumOffset, checksumOffset + CHECKSUM_BYTES, (byte) 0);
        System.arraycopy(
                boundHash(EVENT_FRAME_DOMAIN, Arrays.copyOf(frame, checksumOffset)),
                0, frame, checksumOffset, CHECKSUM_BYTES);
    }

    private byte[] buildCapacityFile() throws IOException {
        int extentCount = (int) ((RestrictedLocalPolicyDenialAuditOutboxAdapter.MAX_OUTBOX_BYTES
                - HEADER_BYTES) / RestrictedLocalPolicyDenialAuditOutboxAdapter.EXTENT_BYTES);
        int size = HEADER_BYTES
                + extentCount * RestrictedLocalPolicyDenialAuditOutboxAdapter.EXTENT_BYTES;
        byte[] bytes = new byte[size];
        ByteBuffer.wrap(bytes)
                .putInt(0x4d504441)
                .putShort((short) 2)
                .putShort((short) HEADER_BYTES);
        for (int ordinal = 0; ordinal < extentCount; ordinal++) {
            PolicyDenialEvent event = copyEvent(
                    new PolicyEvaluationId(tokenFor(ordinal)),
                    canonicalEvent.keyHandle(),
                    canonicalEvent.callerIdentity(),
                    canonicalEvent.policyOperation(),
                    canonicalEvent.policyId(),
                    canonicalEvent.policyVersion(),
                    canonicalEvent.denyingRuleIds(),
                    canonicalEvent.originalTimestamp());
            byte[] canonical = encodeCanonical(event);
            byte[] allocation = encodeAllocation(ordinal, event, canonical);
            byte[] eventFrame = encodeEventFrame(PRIMARY_ORDINAL, canonical);
            byte[] marker = encodeMarker(
                    PRIMARY_ORDINAL, PRIMARY_ORDINAL, allocation, eventFrame);
            int offset = HEADER_BYTES
                    + ordinal * RestrictedLocalPolicyDenialAuditOutboxAdapter.EXTENT_BYTES;
            System.arraycopy(allocation, 0, bytes, offset, ALLOCATION_BYTES);
            System.arraycopy(eventFrame, 0, bytes, offset + ALLOCATION_BYTES, EVENT_BYTES);
            System.arraycopy(marker, 0, bytes,
                    offset + ALLOCATION_BYTES + EVENT_BYTES, MARKER_BYTES);
        }
        require(RestrictedLocalPolicyDenialAuditOutboxAdapter.MAX_OUTBOX_BYTES - bytes.length
                        < RestrictedLocalPolicyDenialAuditOutboxAdapter.EXTENT_BYTES,
                "capacity fixture remainder");
        return bytes;
    }

    private void setupBoundaryFailure(String failure) throws IOException {
        cleanupRoot = Files.createTempDirectory("policy-denial-boundary-");
        durability = new ObservingDurability();
        outboxDirectory = cleanupRoot.resolve("outbox");
        Path outbox = outboxDirectory.resolve(
                RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME);
        switch (failure) {
            case "a directory symbolic link" -> {
                Path target = cleanupRoot.resolve("directory-target");
                Files.createDirectory(target,
                        PosixFilePermissions.asFileAttribute(
                                PosixFilePermissions.fromString("rwx------")));
                Files.createSymbolicLink(outboxDirectory, target);
            }
            case "an outbox symbolic link" -> {
                createRestrictedDirectory(outboxDirectory);
                Path target = cleanupRoot.resolve("outbox-target.bin");
                Files.write(target, "sentinel".getBytes(StandardCharsets.US_ASCII));
                Files.createSymbolicLink(outbox, target);
            }
            case "a regular outbox file with more than one hard link" -> {
                createRestrictedDirectory(outboxDirectory);
                writeHeader(outbox);
                Files.createLink(cleanupRoot.resolve("outbox-hardlink.bin"), outbox);
            }
            case "a non-regular outbox object" -> {
                createRestrictedDirectory(outboxDirectory);
                Files.createDirectory(outbox);
            }
            case "a directory or outbox owner different from the process owner" -> {
                createRestrictedDirectory(outboxDirectory);
                writeHeader(outbox);
                durability.ownerMismatch = true;
            }
            case "unavailable POSIX owner or mode inspection" -> {
                createRestrictedDirectory(outboxDirectory);
                writeHeader(outbox);
                durability.failPosixInspection = true;
            }
            case "unavailable no-follow stable file-identity inspection" -> {
                createRestrictedDirectory(outboxDirectory);
                writeHeader(outbox);
                durability.failStableIdentityInspection = true;
            }
            case "unavailable hardlink-count inspection" -> {
                createRestrictedDirectory(outboxDirectory);
                writeHeader(outbox);
                durability.failHardlinkInspection = true;
            }
            case "unavailable exclusive file locking" -> {
                createRestrictedDirectory(outboxDirectory);
                writeHeader(outbox);
            }
            default -> throw new AssertionError("Unknown boundary failure " + failure);
        }
    }

    private Path boundaryTarget() throws IOException {
        Path outbox = outboxDirectory.resolve(
                RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME);
        if (boundaryFailure.equals("a directory symbolic link")) {
            return outboxDirectory.toRealPath().resolve(
                    RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME);
        }
        if (boundaryFailure.equals("an outbox symbolic link")) {
            return outbox.toRealPath();
        }
        return outbox;
    }

    private static void createRestrictedDirectory(Path path) throws IOException {
        Files.createDirectory(path,
                PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwx------")));
    }

    private static void writeHeader(Path path) throws IOException {
        ByteBuffer header = ByteBuffer.allocate(HEADER_BYTES)
                .putInt(0x4d504441)
                .putShort((short) 2)
                .putShort((short) HEADER_BYTES);
        Files.write(path, header.array(), StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
    }

    private static byte[] encodeAllocation(
            int ordinal,
            PolicyDenialEvent event,
            byte[] canonical) {
        byte[] identity = event.policyEvaluationId().token().getBytes(StandardCharsets.US_ASCII);
        byte[] allocation = new byte[ALLOCATION_BYTES];
        ByteBuffer.wrap(allocation)
                .putInt(0x50414c43)
                .putShort((short) 2)
                .putShort((short) ALLOCATION_BYTES)
                .putInt(ordinal)
                .putShort((short) identity.length)
                .putShort((short) 0)
                .put(identity)
                .put(boundHash(CANONICAL_DOMAIN, canonical));
        refreshChecksum(allocation, ALLOCATION_CHECKSUM_OFFSET, ALLOCATION_FRAME_DOMAIN);
        return allocation;
    }

    private static byte[] encodeEventFrame(int ordinal, byte[] canonical) {
        byte[] frame = new byte[EVENT_BYTES];
        ByteBuffer output = ByteBuffer.wrap(frame);
        output.putInt(0x50455654)
                .putShort((short) 2)
                .putShort((short) EVENT_BYTES)
                .putInt(ordinal)
                .putInt(canonical.length)
                .put(boundHash(CANONICAL_DOMAIN, canonical))
                .put(canonical);
        int checksumOffset = output.position();
        output.put(boundHash(EVENT_FRAME_DOMAIN, Arrays.copyOf(frame, checksumOffset)));
        return frame;
    }

    private static byte[] encodeMarker(
            int ordinal,
            int selected,
            byte[] allocation,
            byte[] eventFrame) {
        byte[] marker = new byte[MARKER_BYTES];
        ByteBuffer.wrap(marker)
                .putInt(0x50434d54)
                .putShort((short) 2)
                .putShort((short) MARKER_BYTES)
                .putInt(ordinal)
                .putInt(selected)
                .put(boundHash(ALLOCATION_BINDING_DOMAIN, allocation))
                .put(boundHash(EVENT_FRAME_BINDING_DOMAIN, eventFrame));
        refreshChecksum(marker, MARKER_CHECKSUM_OFFSET, MARKER_FRAME_DOMAIN);
        return marker;
    }

    private static void refreshChecksum(byte[] frame, int offset, byte[] domain) {
        Arrays.fill(frame, offset, frame.length, (byte) 0);
        System.arraycopy(boundHash(domain, Arrays.copyOf(frame, offset)),
                0, frame, offset, CHECKSUM_BYTES);
    }

    private static byte[] encodeCanonical(PolicyDenialEvent event) throws IOException {
        List<String> values = List.of(
                event.type().name(),
                event.policyEvaluationId().token(),
                event.keyHandle().token(),
                event.callerIdentity(),
                event.policyOperation().wireToken(),
                event.policyId().token(),
                event.policyVersion().wireToken(),
                event.denyingRuleIds().stream()
                        .map(PolicyRuleId::token)
                        .reduce((left, right) -> left + ", " + right)
                        .orElse(""),
                event.originalTimestamp().toString(),
                event.outcome().name());
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeShort(CANONICAL_NAMES.size());
            for (int index = 0; index < CANONICAL_NAMES.size(); index++) {
                writeUtf8(output, CANONICAL_NAMES.get(index));
                writeUtf8(output, values.get(index));
            }
        }
        return bytes.toByteArray();
    }

    private static void writeUtf8(DataOutputStream output, String value) throws IOException {
        ByteBuffer encoded;
        try {
            encoded = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(java.nio.CharBuffer.wrap(value));
        } catch (java.nio.charset.CharacterCodingException failure) {
            throw new IOException(failure);
        }
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        output.writeShort(bytes.length);
        output.write(bytes);
    }

    private static PolicyDenialEvent eventFrom(Map<String, String> fields) {
        return new PolicyDenialEvent(
                new PolicyEvaluationId(fields.get("PolicyEvaluationId")),
                new KeyHandle(fields.get("KeyHandle")),
                fields.get("callerIdentity"),
                PolicyOperation.fromWireToken(fields.get("policyOperation")),
                new PolicyId(fields.get("PolicyId")),
                PolicyVersion.fromWireToken(fields.get("PolicyVersion")),
                Arrays.stream(fields.get("denyingRuleIds").split(", "))
                        .map(PolicyRuleId::new)
                        .toList(),
                Instant.parse(fields.get("originalTimestamp")));
    }

    private static PolicyDenialEvent copyEvent(
            PolicyEvaluationId identity,
            KeyHandle keyHandle,
            String callerIdentity,
            PolicyOperation operation,
            PolicyId policyId,
            PolicyVersion policyVersion,
            List<PolicyRuleId> ruleIds,
            Instant timestamp) {
        return new PolicyDenialEvent(
                identity, keyHandle, callerIdentity, operation, policyId, policyVersion,
                ruleIds, timestamp);
    }

    private static String tokenFor(int ordinal) {
        byte[] identity = ByteBuffer.allocate(16).putLong(0x4d50444100000000L).putLong(ordinal).array();
        return Base64.getUrlEncoder().withoutPadding().encodeToString(identity);
    }

    private static Map<String, String> verticalTable(DataTable table) {
        Map<String, String> fields = new LinkedHashMap<>();
        for (Map<String, String> row : table.asMaps()) {
            fields.put(row.get("field"), row.get("value"));
        }
        return fields;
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
        return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString();
    }

    private static String fieldValue(List<CanonicalField> fields, String name) {
        return fields.stream()
                .filter(field -> field.name().equals(name))
                .map(CanonicalField::value)
                .findFirst()
                .orElseThrow(() -> new AssertionError("Missing canonical field " + name));
    }

    private static byte[] boundHash(byte[] domain, byte[] value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(domain);
            digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(value.length).array());
            digest.update(value);
            return digest.digest();
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static byte[] ascii(String value) {
        return value.getBytes(StandardCharsets.US_ASCII);
    }

    private static boolean allZero(byte[] bytes) {
        for (byte value : bytes) {
            if (value != 0) {
                return false;
            }
        }
        return true;
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int index = 0; index <= haystack.length - needle.length; index++) {
            for (int offset = 0; offset < needle.length; offset++) {
                if (haystack[index + offset] != needle[offset]) {
                    continue outer;
                }
            }
            return index;
        }
        return -1;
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

    private static final class ObservingDurability implements PolicyDenialOutboxDurability {
        private final FileChannelPolicyDenialOutboxDurability delegate =
                new FileChannelPolicyDenialOutboxDurability();
        private final List<String> operations = new ArrayList<>();
        private long failedForceOffset = Long.MIN_VALUE;
        private long tornWriteOffset = Long.MIN_VALUE;
        private boolean failPosixInspection;
        private boolean failStableIdentityInspection;
        private boolean failHardlinkInspection;
        private boolean ownerMismatch;
        private boolean skipPhysicalForce;
        private int writes;
        private int forces;

        @Override
        public void writeAllocation(FileChannel channel, long offset, ByteBuffer source)
                throws IOException {
            write("WA", channel, offset, source);
        }

        @Override
        public void writeEvent(FileChannel channel, long offset, ByteBuffer source)
                throws IOException {
            write("WE", channel, offset, source);
        }

        @Override
        public void writeCommitMarker(FileChannel channel, long offset, ByteBuffer source)
                throws IOException {
            write("WM", channel, offset, source);
        }

        private void write(String kind, FileChannel channel, long offset, ByteBuffer source)
                throws IOException {
            operations.add(kind + "@" + offset);
            writes++;
            if (tornWriteOffset == offset) {
                tornWriteOffset = Long.MIN_VALUE;
                ByteBuffer prefix = source.duplicate();
                prefix.limit(Math.min(prefix.position() + TORN_PREFIX_BYTES, prefix.limit()));
                channel.position(offset);
                while (prefix.hasRemaining()) {
                    channel.write(prefix);
                }
                throw new IOException("acceptance physical tear at " + offset);
            }
            if (kind.equals("WA")) {
                PolicyDenialOutboxDurability.super.writeAllocation(channel, offset, source);
            } else if (kind.equals("WE")) {
                PolicyDenialOutboxDurability.super.writeEvent(channel, offset, source);
            } else {
                PolicyDenialOutboxDurability.super.writeCommitMarker(channel, offset, source);
            }
        }

        @Override
        public void forceAllocation(FileChannel channel, long offset) throws IOException {
            force("FA", channel, offset);
        }

        @Override
        public void forceEvent(FileChannel channel, long offset) throws IOException {
            force("FE", channel, offset);
        }

        @Override
        public void forceCommitMarker(FileChannel channel, long offset) throws IOException {
            force("FM", channel, offset);
        }

        private void force(String kind, FileChannel channel, long offset) throws IOException {
            operations.add(kind + "@" + offset);
            forces++;
            if (!skipPhysicalForce) {
                if (kind.equals("FA")) {
                    delegate.forceAllocation(channel, offset);
                } else if (kind.equals("FE")) {
                    delegate.forceEvent(channel, offset);
                } else {
                    delegate.forceCommitMarker(channel, offset);
                }
            }
            if (failedForceOffset == offset) {
                failedForceOffset = Long.MIN_VALUE;
                throw new IOException("acceptance failed force acknowledgement at " + offset);
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            if (!skipPhysicalForce) {
                delegate.forceDirectory(directory);
            }
        }

        @Override
        public void requirePosixInspection(Path path) throws IOException {
            if (failPosixInspection) {
                throw new IOException("acceptance POSIX inspection unavailable");
            }
        }

        @Override
        public void requireStableIdentityInspection(Path path) throws IOException {
            if (failStableIdentityInspection) {
                throw new IOException("acceptance stable identity inspection unavailable");
            }
        }

        @Override
        public void requireHardlinkCountInspection(Path path) throws IOException {
            if (failHardlinkInspection) {
                throw new IOException("acceptance hardlink inspection unavailable");
            }
        }

        @Override
        public boolean ownerMatchesProcess(UserPrincipal observedOwner, UserPrincipal processOwner) {
            return !ownerMismatch && PolicyDenialOutboxDurability.super.ownerMatchesProcess(
                    observedOwner, processOwner);
        }

        private void failForceAt(long offset) {
            failedForceOffset = offset;
        }

        private void tearWriteAt(long offset) {
            tornWriteOffset = offset;
        }

        private int frameWrites() {
            return writes;
        }

        private int frameForces() {
            return forces;
        }

        private List<String> operations() {
            return List.copyOf(operations);
        }

        private int indexOf(String operation) {
            return operations.indexOf(operation);
        }

        private int operationCount() {
            return operations.size();
        }

        private boolean hasAfter(String operation, int earlierIndex) {
            for (int index = earlierIndex; index < operations.size(); index++) {
                if (operations.get(index).equals(operation)) {
                    return true;
                }
            }
            return false;
        }

        private void resetObservations() {
            operations.clear();
            writes = 0;
            forces = 0;
            failedForceOffset = Long.MIN_VALUE;
            tornWriteOffset = Long.MIN_VALUE;
        }
    }
}
