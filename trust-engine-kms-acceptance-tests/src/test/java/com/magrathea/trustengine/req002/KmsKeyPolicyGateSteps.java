package com.magrathea.trustengine.req002;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.lifecycle.DisableKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicyDeniedException;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicySnapshotInvalidException;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicySnapshotUnavailableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.signing.PolicyEnforcedAuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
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
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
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
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.UserPrincipal;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public class KmsKeyPolicyGateSteps {
    private static final Instant FIXED_TIME = Instant.parse("2026-07-16T10:15:30.123456789Z");
    private static final KeyHandle KEY_HANDLE = new KeyHandle("a2V5LWhhbmRsZS0wMDAwMQ");
    private static final SigningOperationId SIGNING_OPERATION_ID =
            new SigningOperationId("c2lnbmluZy1vcC0wMDAwMg");
    private static final String ALLOW_RULE_ID = "cnVsZS1hbGxvdy0wMDAwMQ";
    private static final String DENY_RULE_ID_1 = "cnVsZS1kZW55LS0wMDAwMQ";
    private static final String DENY_RULE_ID_2 = "cnVsZS1kZW55LS0wMDAwMg";

    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-policy-gate-" + UUID.randomUUID());
    private final List<String> protocolOrder = new ArrayList<>();

    private String caller;
    private PolicyEvaluationId evaluationId;
    private String prePolicyState;
    private String snapshotState;
    private PolicyId policyId;
    private PolicyVersion policyVersion;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalPolicyDenialAuditOutboxAdapter denialOutbox;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter signingOutbox;
    private SigningResultJournalKeyProvider journalKeyProvider;
    private CountingPolicyDenialDurability denialDurability;
    private CountingJournalDurability journalDurability;
    private CountingAuditDurability signingAuditDurability;
    private PolicyEnforcedAuditedSignContentUseCase useCase;
    private RuntimeException releasedFailure;
    private PolicyDenialEvent releasedDenial;
    private byte[] journalBefore;
    private byte[] signingAuditBefore;
    private int authorizationReads;
    private int custodyReads;
    private int snapshotReads;
    private int providerInvocations;
    private String assertedStoppingGate;

    @Given("caller identity {string} is supplied by the trusted inbound application context without claiming authentication")
    public void callerIdentityIsSupplied(String identity) {
        caller = identity;
    }

    @Given("PolicyEvaluationId {string} is supplied by the caller before evaluation and is not derived from request data")
    public void policyEvaluationIdIsSupplied(String identity) {
        evaluationId = new PolicyEvaluationId(identity);
        assertFalse(evaluationId.token().equals(SIGNING_OPERATION_ID.token()));
    }

    @Given("an EC_P256 key and SIGN_CONTENT request have pre-policy admission state {string}")
    public void prePolicyAdmissionState(String state) throws IOException {
        prePolicyState = state;
        Files.createDirectory(fixtureRoot);
    }

    @Given("the trusted snapshot port is configured with {string}")
    public void trustedSnapshotPortIsConfigured(String state) {
        snapshotState = state;
    }

    @Given("every supplied snapshot identifies PolicyId {string} and canonical version {int}")
    public void suppliedSnapshotIdentity(String identity, int version) {
        policyId = new PolicyId(identity);
        policyVersion = new PolicyVersion(version);
    }

    @When("the caller attempts audited signContent with SHA_256_WITH_ECDSA")
    public void callerAttemptsAuditedSignContent() throws IOException {
        createRealCustodyAndKey();
        createRealDurableStores();
        createProductionUseCase();

        journalBefore = Files.readAllBytes(journal.journalPath());
        signingAuditBefore = Files.readAllBytes(signingOutbox.outboxPath());
        journalDurability.reset();
        signingAuditDurability.reset();
        denialDurability.reset();
        protocolOrder.clear();

        try {
            useCase.signContent(
                    caller,
                    evaluationId,
                    SIGNING_OPERATION_ID,
                    KEY_HANDLE,
                    ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                    "policy-gate-content".getBytes(StandardCharsets.UTF_8));
        } catch (RuntimeException failure) {
            releasedFailure = failure;
            if (failure instanceof KeyPolicyDeniedException denied) {
                releasedDenial = denied.denialEvent();
                protocolOrder.add("policy-denial-released");
            }
        }
    }

    @Then("the KMS returns {string}")
    public void kmsReturnsStableCode(String expectedCode) {
        assertEquals(expectedCode, stableCode(releasedFailure));
        if (!(releasedFailure instanceof KeyUsageDeniedException)) {
            assertEquals(expectedCode, releasedFailure.getMessage());
        }
        if (releasedFailure instanceof KeyUsageDeniedException denied) {
            assertEquals(KEY_HANDLE, denied.keyHandle());
            assertEquals(KmsKeyUsage.SIGN, denied.requiredUsage());
        }
        if (releasedFailure instanceof KeyPolicySnapshotUnavailableException
                || releasedFailure instanceof KeyPolicySnapshotInvalidException) {
            assertNull(releasedFailure.getCause(), "snapshot boundary details must be sanitized");
        }
    }

    @Then("the KMS returns the existing authorization denial")
    public void kmsReturnsExistingAuthorizationDenial() {
        ExistingAuthorizationDenial denial = assertInstanceOf(
                ExistingAuthorizationDenial.class, releasedFailure);
        assertSame(ExistingAuthorizationDenial.INSTANCE, denial);
    }

    @Then("the KMS returns the existing typed lifecycle denial")
    public void kmsReturnsExistingLifecycleDenial() {
        KeyNotUsableException denial = assertInstanceOf(KeyNotUsableException.class, releasedFailure);
        assertEquals(KEY_HANDLE, denial.keyHandle());
        assertEquals(KeyLifecycleState.DISABLED, denial.lifecycleState());
    }

    @Then("evaluation stops at the {word} gate")
    public void evaluationStopsAtSingleWordGate(String gate) {
        evaluationStopsAtGate(gate);
    }

    @Then("evaluation stops at the configured policy gate")
    public void evaluationStopsAtConfiguredPolicyGate() {
        evaluationStopsAtGate("configured policy");
    }

    @Then("evaluation stops at the configured policy snapshot acquisition gate")
    public void evaluationStopsAtSnapshotAcquisitionGate() {
        evaluationStopsAtGate("configured policy snapshot acquisition");
    }

    @Then("evaluation stops at the configured policy snapshot validation gate")
    public void evaluationStopsAtSnapshotValidationGate() {
        evaluationStopsAtGate("configured policy snapshot validation");
    }

    @Then("evaluation stops at the lifecycle eligibility gate")
    public void evaluationStopsAtLifecycleGate() {
        evaluationStopsAtGate("lifecycle eligibility");
    }

    @Then("evaluation stops at the intrinsic metadata usage gate")
    public void evaluationStopsAtIntrinsicUsageGate() {
        evaluationStopsAtGate("intrinsic metadata usage");
    }

    @Then("no admission gate after the {word} gate is evaluated")
    public void noGateAfterSingleWordGate(String gate) {
        noGateAfter(gate);
    }

    @Then("no admission gate after the configured policy gate is evaluated")
    public void noGateAfterConfiguredPolicy() {
        noGateAfter("configured policy");
    }

    @Then("no admission gate after the configured policy snapshot acquisition gate is evaluated")
    public void noGateAfterSnapshotAcquisition() {
        noGateAfter("configured policy snapshot acquisition");
    }

    @Then("no admission gate after the configured policy snapshot validation gate is evaluated")
    public void noGateAfterSnapshotValidation() {
        noGateAfter("configured policy snapshot validation");
    }

    @Then("no admission gate after the lifecycle eligibility gate is evaluated")
    public void noGateAfterLifecycle() {
        noGateAfter("lifecycle eligibility");
    }

    @Then("no admission gate after the intrinsic metadata usage gate is evaluated")
    public void noGateAfterIntrinsicUsage() {
        noGateAfter("intrinsic metadata usage");
    }

    @Then("^the active policy snapshot port is read (\\d+) time\\(s\\)$")
    public void activeSnapshotPortReadCount(int expectedReads) {
        assertEquals(expectedReads, snapshotReads);
    }

    @Then("exactly one durable POLICY_DENIED_OPERATION contains cnVsZS1kZW55LS0wMDAwMQ then cnVsZS1kZW55LS0wMDAwMg as its denying rule IDs")
    public void durableDenialContainsAllSortedRuleIds() throws IOException {
        assertDurableDenial(List.of(
                new PolicyRuleId(DENY_RULE_ID_1), new PolicyRuleId(DENY_RULE_ID_2)));
    }

    @Then("exactly one durable POLICY_DENIED_OPERATION has an empty denying-rule-ID list")
    public void durableNoMatchDenialHasEmptyRuleIds() throws IOException {
        assertDurableDenial(List.of());
    }

    @Then("no POLICY_DENIED_OPERATION exists")
    public void noPolicyDenialExists() {
        assertTrue(denialOutbox.readCommitted().isEmpty());
        assertEquals(0, denialDurability.markerForces);
        assertNull(releasedDenial);
    }

    @Then("no ADR {word} journal reservation or KEY_SIGNING_INTENT is committed")
    public void noAdrSigningMutation(String adrNumber) throws IOException {
        assertEquals("0011", adrNumber);
        assertEquals(0, journalDurability.reservationCommitForces);
        assertEquals(0, journalDurability.terminalCommitForces);
        assertEquals(0, signingAuditDurability.fileForces);
        assertArrayEquals(journalBefore, Files.readAllBytes(journal.journalPath()));
        assertArrayEquals(signingAuditBefore, Files.readAllBytes(signingOutbox.outboxPath()));
        assertTrue(journal.findCommittedAuditedOperation(SIGNING_OPERATION_ID).isEmpty());
        assertTrue(signingOutbox.readSigningCommitted().isEmpty());
    }

    @Then("the signing provider is not invoked")
    public void signingProviderIsNotInvoked() {
        assertEquals(0, providerInvocations);
        assertFalse(protocolOrder.contains("provider-invoked"));
    }

    @After("@REQ-KMS-KEY-POLICY-002")
    public void removeFixture() throws IOException {
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var paths = Files.walk(fixtureRoot)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private void createRealCustodyAndKey() {
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        fixtureRoot.resolve("custody"),
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                () -> KEY_HANDLE.token(),
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        var generated = new GenerateKeyUseCase(
                        custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(
                                fixtureRoot.resolve("generation-outbox")),
                        Clock.fixed(FIXED_TIME, ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        caller,
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "policy-gate-key"));
        assertEquals(KEY_HANDLE, generated.keyHandle());
        if (prePolicyState.endsWith("lifecycle state DISABLED")) {
            new DisableKeyUseCase(custody, custody).disable(KEY_HANDLE);
        }
    }

    private void createRealDurableStores() {
        SigningResultJournalKeys keys = acceptanceJournalKeys();
        journalKeyProvider = new SigningResultJournalKeyProvider() {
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
                fixtureRoot.resolve("signing-journal"), journalKeyProvider, journalDurability);
        signingAuditDurability = new CountingAuditDurability();
        signingOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                fixtureRoot.resolve("signing-outbox"), signingAuditDurability);
        denialDurability = new CountingPolicyDenialDurability(protocolOrder);
        denialOutbox = new RestrictedLocalPolicyDenialAuditOutboxAdapter(
                fixtureRoot.resolve("policy-denial-outbox"), denialDurability);
    }

    private void createProductionUseCase() {
        RecoverableKeyCustodyPort observedCustody = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                custodyReads++;
                protocolOrder.add("custody-metadata-read");
                RecoveredCustodiedKey recovered = custody.recoverCommitted(keyHandle);
                if (!prePolicyState.endsWith("intrinsic usages omit SIGN")) {
                    return recovered;
                }
                KeyMetadata committed = recovered.metadata();
                KeyMetadata withoutSign = new KeyMetadata(
                        committed.algorithm(),
                        Set.of(),
                        committed.label(),
                        committed.state(),
                        committed.origin(),
                        committed.createdAt());
                return new RecoveredCustodiedKey(
                        recovered.keyHandle(), recovered.subjectPublicKeyInfo(), withoutSign);
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return custody.recoverAllCommitted();
            }
        };
        JcaContentSigningAdapter realProvider = new JcaContentSigningAdapter(custody);
        AuditedSignContentUseCase auditedSigning = new AuditedSignContentUseCase(
                (authenticatedCaller, keyHandle) -> {
                    authorizationReads++;
                    protocolOrder.add("authorization");
                    if (prePolicyState.startsWith("authorization denies")) {
                        throw ExistingAuthorizationDenial.INSTANCE;
                    }
                    assertEquals(caller, authenticatedCaller);
                    assertEquals(KEY_HANDLE, keyHandle);
                },
                observedCustody,
                journalKeyProvider,
                journal,
                signingOutbox,
                (keyHandle, algorithm, exactContent) -> {
                    providerInvocations++;
                    protocolOrder.add("provider-invoked");
                    return realProvider.signContent(keyHandle, algorithm, exactContent);
                },
                new RestrictedLocalAuditedSigningProtocolLockAdapter(
                        fixtureRoot.resolve("signing-lock")),
                Clock.fixed(FIXED_TIME, ZoneOffset.UTC));
        useCase = new PolicyEnforcedAuditedSignContentUseCase(
                auditedSigning,
                () -> {
                    snapshotReads++;
                    protocolOrder.add("policy-snapshot-read");
                    return configuredSnapshot();
                },
                denialOutbox,
                Clock.fixed(FIXED_TIME, ZoneOffset.UTC));
    }

    private PolicySnapshot configuredSnapshot() {
        if (snapshotState.startsWith("no snapshot")) {
            throw new IllegalStateException(
                    "Sensitive snapshot service endpoint /private/policies is unavailable");
        }
        if (snapshotState.endsWith("an empty rule set")) {
            return new PolicySnapshot(policyId, policyVersion, List.of());
        }
        if (snapshotState.startsWith("two SIGN_CONTENT rules")) {
            PolicyRuleId duplicate = new PolicyRuleId(DENY_RULE_ID_1);
            return new PolicySnapshot(
                    policyId,
                    policyVersion,
                    List.of(
                            new PolicyRule(duplicate, PolicyEffect.ALLOW, PolicyOperation.SIGN_CONTENT),
                            new PolicyRule(duplicate, PolicyEffect.DENY, PolicyOperation.SIGN_CONTENT)));
        }
        if (snapshotState.startsWith("ALLOW SIGN_CONTENT plus DENY SIGN_CONTENT")) {
            return new PolicySnapshot(
                    policyId,
                    policyVersion,
                    List.of(
                            new PolicyRule(
                                    new PolicyRuleId(DENY_RULE_ID_2),
                                    PolicyEffect.DENY,
                                    PolicyOperation.SIGN_CONTENT),
                            new PolicyRule(
                                    new PolicyRuleId(ALLOW_RULE_ID),
                                    PolicyEffect.ALLOW,
                                    PolicyOperation.SIGN_CONTENT),
                            new PolicyRule(
                                    new PolicyRuleId(DENY_RULE_ID_1),
                                    PolicyEffect.DENY,
                                    PolicyOperation.SIGN_CONTENT)));
        }
        if (snapshotState.startsWith("one ALLOW SIGN_PREHASHED")) {
            return new PolicySnapshot(
                    policyId,
                    policyVersion,
                    List.of(new PolicyRule(
                            new PolicyRuleId(ALLOW_RULE_ID),
                            PolicyEffect.ALLOW,
                            PolicyOperation.SIGN_PREHASHED)));
        }
        assertEquals("a valid DENY SIGN_CONTENT rule", snapshotState);
        return new PolicySnapshot(
                policyId,
                policyVersion,
                List.of(new PolicyRule(
                        new PolicyRuleId(DENY_RULE_ID_1),
                        PolicyEffect.DENY,
                        PolicyOperation.SIGN_CONTENT)));
    }

    private void evaluationStopsAtGate(String gate) {
        assertedStoppingGate = gate;
        switch (gate) {
            case "authorization" -> assertInstanceOf(ExistingAuthorizationDenial.class, releasedFailure);
            case "lifecycle eligibility" -> assertInstanceOf(KeyNotUsableException.class, releasedFailure);
            case "intrinsic metadata usage" -> assertInstanceOf(KeyUsageDeniedException.class, releasedFailure);
            case "configured policy" -> assertInstanceOf(KeyPolicyDeniedException.class, releasedFailure);
            case "configured policy snapshot acquisition" ->
                    assertInstanceOf(KeyPolicySnapshotUnavailableException.class, releasedFailure);
            case "configured policy snapshot validation" ->
                    assertInstanceOf(KeyPolicySnapshotInvalidException.class, releasedFailure);
            default -> throw new AssertionError("Unexpected stopping gate " + gate);
        }
    }

    private void noGateAfter(String gate) {
        assertEquals(assertedStoppingGate, gate);
        assertEquals(1, authorizationReads);
        if (gate.equals("authorization")) {
            assertEquals(0, custodyReads);
            assertEquals(0, snapshotReads);
        } else {
            assertEquals(1, custodyReads);
        }
        assertEquals(0, providerInvocations);
        assertEquals(0, journalDurability.reservationCommitForces);
        assertEquals(0, journalDurability.terminalCommitForces);
        assertEquals(0, signingAuditDurability.fileForces);
    }

    private void assertDurableDenial(List<PolicyRuleId> expectedRuleIds) throws IOException {
        assertInstanceOf(KeyPolicyDeniedException.class, releasedFailure);
        assertEquals(List.of(releasedDenial), denialOutbox.readCommitted());
        assertEquals(evaluationId, releasedDenial.policyEvaluationId());
        assertEquals(KEY_HANDLE, releasedDenial.keyHandle());
        assertEquals(caller, releasedDenial.callerIdentity());
        assertEquals(PolicyOperation.SIGN_CONTENT, releasedDenial.policyOperation());
        assertEquals(policyId, releasedDenial.policyId());
        assertEquals(policyVersion, releasedDenial.policyVersion());
        assertEquals(expectedRuleIds, releasedDenial.denyingRuleIds());
        assertEquals(FIXED_TIME, releasedDenial.originalTimestamp());
        assertEquals(1, denialDurability.markerForces);
        assertOrdered("policy-denial-marker-forced", "policy-denial-released");
        assertEquals(RestrictedLocalPolicyDenialAuditOutboxAdapter.FILE_NAME,
                denialOutbox.outboxPath().getFileName().toString());
        ByteBuffer header = ByteBuffer.wrap(Files.readAllBytes(denialOutbox.outboxPath()))
                .order(ByteOrder.BIG_ENDIAN);
        assertEquals(0x4d504441, header.getInt());
        assertEquals(2, header.getShort());
    }

    private void assertOrdered(String... events) {
        int prior = -1;
        for (String event : events) {
            int current = protocolOrder.indexOf(event);
            assertTrue(current > prior, "Expected ordered event " + event + ": " + protocolOrder);
            prior = current;
        }
    }

    private static String stableCode(RuntimeException failure) {
        if (failure instanceof KeyPolicyDeniedException denied) {
            return denied.code();
        }
        if (failure instanceof KeyPolicySnapshotUnavailableException unavailable) {
            return unavailable.code();
        }
        if (failure instanceof KeyPolicySnapshotInvalidException invalid) {
            return invalid.code();
        }
        if (failure instanceof KeyUsageDeniedException) {
            return "KEY_USAGE_DENIED";
        }
        throw new AssertionError("Failure has no stable policy-gate code", failure);
    }

    private static SigningResultJournalKeys acceptanceJournalKeys() {
        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] bindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        Arrays.fill(encryptionKey, (byte) 0x31);
        Arrays.fill(bindingKey, (byte) 0x52);
        return new SigningResultJournalKeys("policy-gate-v1", encryptionKey, bindingKey);
    }

    private static final class ExistingAuthorizationDenial extends RuntimeException {
        private static final ExistingAuthorizationDenial INSTANCE =
                new ExistingAuthorizationDenial();

        private ExistingAuthorizationDenial() {
            super("EXISTING_AUTHORIZATION_DENIAL");
        }
    }

    private static final class CountingPolicyDenialDurability
            implements PolicyDenialOutboxDurability {
        private final FileChannelPolicyDenialOutboxDurability delegate =
                new FileChannelPolicyDenialOutboxDurability();
        private final List<String> protocolOrder;
        private int markerForces;

        private CountingPolicyDenialDurability(List<String> protocolOrder) {
            this.protocolOrder = protocolOrder;
        }

        private void reset() {
            markerForces = 0;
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
            delegate.forceCommitMarker(channel, offset);
            markerForces++;
            protocolOrder.add("policy-denial-marker-forced");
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
