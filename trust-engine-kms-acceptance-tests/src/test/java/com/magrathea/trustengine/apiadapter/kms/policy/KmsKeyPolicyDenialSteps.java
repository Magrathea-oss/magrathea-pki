package com.magrathea.trustengine.apiadapter.kms.policy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicyDeniedException;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.signing.PolicyEnforcedAuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.audit.PolicyEvaluationIdConflictException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.infrastructure.kms.audit.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.FileChannelPolicyDenialOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.audit.PolicyDenialOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalPolicyDenialAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalDurability;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRule;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.policy.PolicyVersion;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.UserPrincipal;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public class KmsKeyPolicyDenialSteps {
    private static final Instant ORIGINAL_TIMESTAMP =
            Instant.parse("2026-07-16T10:15:30.123456789Z");
    private static final SigningOperationId SIGNING_OPERATION_ID =
            new SigningOperationId("c2lnbmluZy1vcC0wMDAwNQ");

    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-policy-denial-" + UUID.randomUUID());
    private final List<String> protocolOrder = new ArrayList<>();

    private PolicyEvaluationId evaluationId;
    private String originalCaller;
    private KeyHandle originalKeyHandle;
    private PolicyId policyId;
    private PolicyVersion policyVersion;
    private PolicyRuleId denyingRuleId;
    private PolicySnapshot snapshot;
    private PolicyDenialEvent originalEvent;
    private String requestCaller;
    private KeyHandle requestKeyHandle;
    private PolicyOperation requestOperation;
    private String priorEvidence;
    private String commitBehavior;

    private PlainFileKeyStoreAdapter custody;
    private DenialDurability denialDurability;
    private RestrictedLocalPolicyDenialAuditOutboxAdapter denialOutbox;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter signingOutbox;
    private CountingJournalDurability journalDurability;
    private CountingAuditDurability signingAuditDurability;
    private CountingClock clock;
    private byte[] denialBytesBefore;
    private byte[] journalBytesBefore;
    private byte[] signingAuditBytesBefore;
    private byte[] originalCanonical;
    private int snapshotReads;
    private int providerInvocations;
    private String resultCode;
    private PolicyDenialEvent releasedDenial;
    private boolean successfulResultReleased;

    @Given("authorization, ENABLED lifecycle, and intrinsic SIGN usage allow configured-policy evaluation")
    public void prePolicyAdmissionAllowsEvaluation() throws IOException {
        Files.createDirectory(fixtureRoot);
    }

    @Given("the original denial binding uses PolicyEvaluationId {string}, caller {string}, KeyHandle {string}, and SIGN_CONTENT")
    public void originalDenialBinding(String identity, String caller, String keyHandle) {
        evaluationId = new PolicyEvaluationId(identity);
        originalCaller = caller;
        originalKeyHandle = new KeyHandle(keyHandle);
        assertNotEquals(SIGNING_OPERATION_ID.token(), evaluationId.token());
    }

    @Given("a new evaluation would pin PolicyId {string}, canonical version {int}, and DENY rule {string}")
    public void newEvaluationWouldDeny(String identity, int version, String ruleIdentity) {
        policyId = new PolicyId(identity);
        policyVersion = new PolicyVersion(version);
        denyingRuleId = new PolicyRuleId(ruleIdentity);
        snapshot = new PolicySnapshot(
                policyId,
                policyVersion,
                List.of(new PolicyRule(
                        denyingRuleId, PolicyEffect.DENY, PolicyOperation.SIGN_CONTENT)));
        originalEvent = new PolicyDenialEvent(
                evaluationId,
                originalKeyHandle,
                originalCaller,
                PolicyOperation.SIGN_CONTENT,
                policyId,
                policyVersion,
                List.of(denyingRuleId),
                ORIGINAL_TIMESTAMP);
    }

    @Given("the policy-denial audit state is {string}")
    public void policyDenialAuditState(String evidence) throws IOException {
        priorEvidence = evidence;
        denialDurability = new DenialDurability();
        denialOutbox = new RestrictedLocalPolicyDenialAuditOutboxAdapter(
                fixtureRoot.resolve("policy-denial-outbox"), denialDurability);
        if (evidence.startsWith("the exact original event committed at ")) {
            assertTrue(evidence.endsWith(ORIGINAL_TIMESTAMP.toString()));
            denialOutbox.commitOnce(originalEvent);
            originalCanonical = denialOutbox.canonicalSerialization(evaluationId);
        } else {
            assertEquals("no committed event for " + evaluationId.token(), evidence);
        }
        denialBytesBefore = Files.readAllBytes(denialOutbox.outboxPath());
        denialDurability.resetObservations();
    }

    @Given("the current request uses {string}")
    public void currentRequestUses(String binding) {
        requestCaller = originalCaller;
        requestKeyHandle = originalKeyHandle;
        requestOperation = PolicyOperation.SIGN_CONTENT;
        if (binding.startsWith("caller audit-service")) {
            requestCaller = "audit-service";
        } else if (binding.contains("KeyHandle a2V5LWhhbmRsZS0wMDAwMg")) {
            requestKeyHandle = new KeyHandle("a2V5LWhhbmRsZS0wMDAwMg");
        } else if (binding.endsWith("SIGN_PREHASHED")) {
            requestOperation = PolicyOperation.SIGN_PREHASHED;
        } else {
            assertEquals(
                    "the original caller, KeyHandle, and SIGN_CONTENT binding", binding);
        }
    }

    @Given("a required new denial-event commit {string}")
    public void requiredCommitBehavior(String behavior) {
        commitBehavior = behavior;
        if (behavior.equals("is refused before durability is established")) {
            denialDurability.mode = DenialMode.REFUSE_EVENT_WRITE;
        } else if (behavior.equals("has an uncertain force acknowledgement")) {
            denialDurability.mode = DenialMode.UNCERTAIN_MARKER_FORCE;
        } else {
            assertTrue(behavior.equals("succeeds")
                    || behavior.equals("is not needed")
                    || behavior.equals("is not permitted"));
        }
    }

    @When("the application reconciles PolicyEvaluationId before ADR {word} admission or provider entry")
    public void applicationReconcilesBeforeSigningAdmission(String adrNumber) throws IOException {
        assertEquals("0011", adrNumber);
        createUsableKey();
        SigningResultJournalKeys keys = acceptanceJournalKeys();
        SigningResultJournalKeyProvider keyProvider = new SigningResultJournalKeyProvider() {
            @Override
            public SigningResultJournalKeys currentKeys() {
                return keys;
            }

            @Override
            public SigningResultJournalKeys keysFor(String keyIdentifier) {
                return keys.keyIdentifier().equals(keyIdentifier) ? keys : null;
            }
        };
        journalDurability = new CountingJournalDurability();
        journal = new RestrictedLocalSigningResultJournalAdapter(
                fixtureRoot.resolve("signing-journal"), keyProvider, journalDurability);
        signingAuditDurability = new CountingAuditDurability();
        signingOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                fixtureRoot.resolve("signing-outbox"), signingAuditDurability);
        JcaContentSigningAdapter actualProvider = new JcaContentSigningAdapter(custody);
        clock = new CountingClock(ORIGINAL_TIMESTAMP);
        AuditedSignContentUseCase auditedSigning = new AuditedSignContentUseCase(
                (caller, keyHandle) -> {
                    assertEquals(requestCaller, caller);
                    assertEquals(requestKeyHandle, keyHandle);
                    protocolOrder.add("authorized");
                },
                custody,
                keyProvider,
                journal,
                signingOutbox,
                (keyHandle, algorithm, content) -> {
                    providerInvocations++;
                    protocolOrder.add("provider-invoked");
                    return actualProvider.signContent(keyHandle, algorithm, content);
                },
                new RestrictedLocalAuditedSigningProtocolLockAdapter(
                        fixtureRoot.resolve("signing-lock")),
                Clock.fixed(ORIGINAL_TIMESTAMP, ZoneOffset.UTC));
        PolicyEnforcedAuditedSignContentUseCase useCase =
                new PolicyEnforcedAuditedSignContentUseCase(
                        auditedSigning,
                        () -> {
                            snapshotReads++;
                            protocolOrder.add("policy-snapshot-read");
                            return snapshot;
                        },
                        denialOutbox,
                        clock);

        journalBytesBefore = Files.readAllBytes(journal.journalPath());
        signingAuditBytesBefore = Files.readAllBytes(signingOutbox.outboxPath());
        journalDurability.reset();
        signingAuditDurability.reset();
        protocolOrder.clear();
        denialDurability.protocolOrder = protocolOrder;
        try {
            if (requestOperation == PolicyOperation.SIGN_PREHASHED) {
                useCase.reconcileCommittedEvaluation(
                        requestCaller, evaluationId, requestKeyHandle, requestOperation);
            } else {
                useCase.signContent(
                        requestCaller,
                        evaluationId,
                        SIGNING_OPERATION_ID,
                        requestKeyHandle,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        "denied-content".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                successfulResultReleased = true;
            }
        } catch (KeyPolicyDeniedException denied) {
            resultCode = denied.code();
            releasedDenial = denied.denialEvent();
            protocolOrder.add("denial-released");
        } catch (PolicyEvaluationIdConflictException conflict) {
            resultCode = conflict.code();
        } catch (PolicyDenialAuditCommitFailureException commitFailure) {
            resultCode = commitFailure.code();
        }
    }

    @Then("the application returns {string}")
    public void applicationReturns(String expectedCode) {
        assertEquals(expectedCode, resultCode);
        assertFalse(successfulResultReleased);
    }

    @Then("the active snapshot is read and evaluated exactly once")
    public void snapshotReadAndEvaluatedOnce() {
        assertEquals(1, snapshotReads);
        assertEquals(policyId, snapshot.policyId());
        assertEquals(policyVersion, snapshot.version());
    }

    @Then("no active snapshot is read or evaluated")
    public void noSnapshotRead() {
        assertEquals(0, snapshotReads);
    }

    @Then("the injected clock is read exactly once")
    public void clockReadOnce() {
        assertEquals(1, clock.reads);
        assertEquals(ORIGINAL_TIMESTAMP, clock.lastInstant);
    }

    @Then("the injected clock is not read")
    public void clockNotRead() {
        assertEquals(0, clock.reads);
    }

    @Then("exactly one canonical denial event is durably appended")
    public void denialEventDurablyAppended() {
        assertEquals(1, denialDurability.eventWriteAttempts);
        assertEquals(1, denialDurability.markerForceAttempts);
        assertEquals(List.of(releasedDenial), denialOutbox.readCommitted());
        assertEquals(evaluationId, releasedDenial.policyEvaluationId());
        assertEquals(originalCaller, releasedDenial.callerIdentity());
        assertEquals(originalKeyHandle, releasedDenial.keyHandle());
        assertEquals(PolicyOperation.SIGN_CONTENT, releasedDenial.policyOperation());
        assertEquals(policyId, releasedDenial.policyId());
        assertEquals(policyVersion, releasedDenial.policyVersion());
        assertEquals(List.of(denyingRuleId), releasedDenial.denyingRuleIds());
        assertEquals(ORIGINAL_TIMESTAMP, releasedDenial.originalTimestamp());
    }

    @Then("no append is attempted and the durable bytes remain unchanged")
    public void noAppendAndBytesUnchanged() throws IOException {
        assertEquals(0, denialDurability.eventWriteAttempts);
        assertEquals(0, denialDurability.markerForceAttempts);
        assertArrayEquals(denialBytesBefore, Files.readAllBytes(denialOutbox.outboxPath()));
    }

    @Then("the required matching durable commit is not established")
    public void durableCommitNotEstablished() {
        assertTrue(denialDurability.eventWriteAttempts > 0);
        assertTrue(denialOutbox.readCommitted().isEmpty());
    }

    @Then("the required matching durable commit cannot be established by the call")
    public void uncertainCommitNotEstablishedByCall() {
        assertEquals(1, denialDurability.markerForceAttempts);
        assertTrue(denialOutbox.readCommitted().isEmpty());
    }

    @Then("the matching event is durable before KEY_POLICY_DENIED is released")
    public void evidencePrecedesDenialRelease() {
        assertOrdered("policy-denial-marker-forced", "denial-released");
    }

    @Then("the original policy, version, rule IDs, timestamp, and denial are replayed unchanged")
    public void originalDenialReplayedUnchanged() {
        assertEquals(originalEvent, releasedDenial);
        assertArrayEquals(originalCanonical, denialOutbox.canonicalSerialization(evaluationId));
    }

    @Then("the original committed event is preserved and no requested denial is released")
    public void conflictPreservesOriginalEvent() {
        assertEquals("POLICY_EVALUATION_ID_CONFLICT", resultCode);
        assertEquals(null, releasedDenial);
        assertEquals(List.of(originalEvent), denialOutbox.readCommitted());
        assertArrayEquals(originalCanonical, denialOutbox.canonicalSerialization(evaluationId));
    }

    @Then("KEY_POLICY_DENIED and every successful operation result are withheld")
    public void denialAndSuccessAreWithheld() {
        assertEquals("POLICY_DENIAL_AUDIT_COMMIT_FAILURE", resultCode);
        assertEquals(null, releasedDenial);
        assertFalse(successfulResultReleased);
    }

    @Then("no ADR {word} signing-journal reservation, KEY_SIGNING_INTENT, or terminal signing result is created")
    public void noSigningStoreMutation(String adrNumber) throws IOException {
        assertEquals("0011", adrNumber);
        assertEquals(0, journalDurability.reservationCommitForces);
        assertEquals(0, journalDurability.terminalCommitForces);
        assertEquals(0, signingAuditDurability.fileForces);
        assertArrayEquals(journalBytesBefore, Files.readAllBytes(journal.journalPath()));
        assertArrayEquals(signingAuditBytesBefore, Files.readAllBytes(signingOutbox.outboxPath()));
        assertTrue(journal.findCommittedAuditedOperation(SIGNING_OPERATION_ID).isEmpty());
        assertTrue(signingOutbox.readSigningCommitted().isEmpty());
        assertEquals(0, providerInvocations);
    }

    @After("@REQ-KMS-KEY-POLICY-005")
    public void removeFixture() throws IOException {
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var paths = Files.walk(fixtureRoot)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private void createUsableKey() {
        ArrayDeque<KeyHandle> handles = new ArrayDeque<>();
        handles.add(originalKeyHandle);
        if (!requestKeyHandle.equals(originalKeyHandle)) {
            handles.add(requestKeyHandle);
        }
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        fixtureRoot.resolve("custody"),
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                () -> handles.removeFirst().token(),
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        GenerateKeyUseCase generateKey = new GenerateKeyUseCase(
                custody,
                new RestrictedLocalKeyAuditOutboxAdapter(
                        fixtureRoot.resolve("generation-outbox")),
                Clock.fixed(ORIGINAL_TIMESTAMP, ZoneOffset.UTC));
        var generated = generateKey.generate(new GenerateKeyCommand(
                "policy-denial-acceptance",
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "policy-denial-key"));
        assertEquals(originalKeyHandle, generated.keyHandle());
        assertTrue(generated.metadata().permitsContentSigning());
        if (!requestKeyHandle.equals(originalKeyHandle)) {
            var secondKey = generateKey.generate(new GenerateKeyCommand(
                    "policy-denial-acceptance",
                    KmsKeyAlgorithm.EC_P256,
                    Set.of(KmsKeyUsage.SIGN),
                    "policy-denial-conflict-key"));
            assertEquals(requestKeyHandle, secondKey.keyHandle());
            assertTrue(secondKey.metadata().permitsContentSigning());
        }
    }

    private static SigningResultJournalKeys acceptanceJournalKeys() {
        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] bindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        Arrays.fill(encryptionKey, (byte) 0x45);
        Arrays.fill(bindingKey, (byte) 0x72);
        return new SigningResultJournalKeys(
                "policy-denial-acceptance-v1", encryptionKey, bindingKey);
    }

    private void assertOrdered(String... events) {
        int previous = -1;
        for (String event : events) {
            int current = protocolOrder.indexOf(event);
            assertTrue(current > previous, "Expected ordered event " + event + ": " + protocolOrder);
            previous = current;
        }
    }

    private enum DenialMode {
        NORMAL,
        REFUSE_EVENT_WRITE,
        UNCERTAIN_MARKER_FORCE
    }

    private static final class CountingClock extends Clock {
        private final Instant fixedInstant;
        private int reads;
        private Instant lastInstant;

        private CountingClock(Instant fixedInstant) {
            this.fixedInstant = fixedInstant;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            reads++;
            lastInstant = fixedInstant;
            return fixedInstant;
        }
    }

    private static final class DenialDurability implements PolicyDenialOutboxDurability {
        private final FileChannelPolicyDenialOutboxDurability delegate =
                new FileChannelPolicyDenialOutboxDurability();
        private DenialMode mode = DenialMode.NORMAL;
        private int eventWriteAttempts;
        private int markerForceAttempts;
        private List<String> protocolOrder = new ArrayList<>();

        private void resetObservations() {
            eventWriteAttempts = 0;
            markerForceAttempts = 0;
        }

        @Override
        public void writeAllocation(FileChannel channel, long offset, ByteBuffer source)
                throws IOException {
            PolicyDenialOutboxDurability.super.writeAllocation(channel, offset, source);
        }

        @Override
        public void writeEvent(FileChannel channel, long offset, ByteBuffer source)
                throws IOException {
            eventWriteAttempts++;
            if (mode == DenialMode.REFUSE_EVENT_WRITE) {
                throw new IOException("Acceptance refusal before event mutation");
            }
            PolicyDenialOutboxDurability.super.writeEvent(channel, offset, source);
        }

        @Override
        public void writeCommitMarker(FileChannel channel, long offset, ByteBuffer source)
                throws IOException {
            PolicyDenialOutboxDurability.super.writeCommitMarker(channel, offset, source);
        }

        @Override
        public void forceAllocation(FileChannel channel, long offset) throws IOException {
            delegate.forceAllocation(channel, offset);
        }

        @Override
        public void forceEvent(FileChannel channel, long offset) throws IOException {
            delegate.forceEvent(channel, offset);
        }

        @Override
        public void forceCommitMarker(FileChannel channel, long offset) throws IOException {
            markerForceAttempts++;
            delegate.forceCommitMarker(channel, offset);
            protocolOrder.add("policy-denial-marker-forced");
            if (mode == DenialMode.UNCERTAIN_MARKER_FORCE) {
                throw new IOException("Acceptance uncertain force acknowledgement");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }

        @Override
        public void requirePosixInspection(Path path) throws IOException {
            delegate.requirePosixInspection(path);
        }

        @Override
        public void requireStableIdentityInspection(Path path) throws IOException {
            delegate.requireStableIdentityInspection(path);
        }

        @Override
        public void requireHardlinkCountInspection(Path path) throws IOException {
            delegate.requireHardlinkCountInspection(path);
        }

        @Override
        public boolean ownerMatchesProcess(UserPrincipal observedOwner, UserPrincipal processOwner) {
            return delegate.ownerMatchesProcess(observedOwner, processOwner);
        }
    }

    private static final class CountingJournalDurability implements SigningResultJournalDurability {
        private final FileChannelSigningResultJournalDurability delegate =
                new FileChannelSigningResultJournalDurability();
        private int reservationCommitForces;
        private int terminalCommitForces;

        private void reset() {
            reservationCommitForces = 0;
            terminalCommitForces = 0;
        }

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
        }

        @Override
        public void forceReservedCapacity(FileChannel channel) throws IOException {
            delegate.forceReservedCapacity(channel);
        }

        @Override
        public void forceReservationCommit(FileChannel channel) throws IOException {
            reservationCommitForces++;
            delegate.forceReservationCommit(channel);
        }

        @Override
        public void forceTerminalCommit(FileChannel channel) throws IOException {
            terminalCommitForces++;
            delegate.forceTerminalCommit(channel);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private static final class CountingAuditDurability implements AuditOutboxDurability {
        private final FileChannelAuditOutboxDurability delegate =
                new FileChannelAuditOutboxDurability();
        private int fileForces;

        private void reset() {
            fileForces = 0;
        }

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            fileForces++;
            delegate.forceFile(channel);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }
}
