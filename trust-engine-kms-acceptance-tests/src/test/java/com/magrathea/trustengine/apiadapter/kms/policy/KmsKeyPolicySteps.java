package com.magrathea.trustengine.apiadapter.kms.policy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.encryption.ActivePolicySnapshotPort;
import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.apiadapter.kms.KmsAcceptanceUseCaseFactory;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.signing.PolicyEnforcedAuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;

import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.SigningResultJournalDurability;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.policy.PolicyDecisionEffect;
import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyEvaluator;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRule;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.policy.PolicyVersion;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import io.cucumber.datatable.DataTable;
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
import java.security.KeyFactory;
import java.security.MessageDigest;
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

public class KmsKeyPolicySteps {
    private static final KeyHandle KEY_HANDLE =
            new KeyHandle("YXVkaXRlZC1zaWduLWtleQ");
    private static final SigningOperationId SIGNING_OPERATION_ID =
            new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
    private static final Instant FIXED_TIME = Instant.parse("2026-07-16T10:15:30Z");

    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-key-policy-" + UUID.randomUUID());
    private final Path custodyDirectory = fixtureRoot.resolve("custody");
    private final Path generationOutboxDirectory = fixtureRoot.resolve("generation-outbox");
    private final Path signingOutboxDirectory = fixtureRoot.resolve("signing-outbox");
    private final Path journalDirectory = fixtureRoot.resolve("signing-journal");
    private final List<String> protocolOrder = new ArrayList<>();

    private String callerIdentity;
    private PolicyEvaluationId policyEvaluationId;
    private boolean authorizationAllowed;
    private byte[] content;
    private PolicyId policyId;
    private PolicyVersion policyVersion;
    private List<PolicyRule> policyRules;
    private PolicySnapshot policySnapshot;
    private PlainFileKeyStoreAdapter custody;
    private GenerateKeyResult generatedKey;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter signingOutbox;
    private PolicyEnforcedAuditedSignContentUseCase policySigning;
    private byte[] releasedSignature;
    private int providerInvocations;
    private int snapshotReads;
    private int journalForces;
    private int auditForces;
    private boolean protocolActive;
    private boolean rejectFurtherSnapshotReads;
    private PolicySnapshot pinnedSnapshot;

    @Given("caller identity {string} is supplied by the trusted inbound application context without claiming authentication")
    public void callerIdentityIsSupplied(String callerIdentity) {
        this.callerIdentity = callerIdentity;
    }

    @Given("PolicyEvaluationId {string} is supplied by the caller before evaluation and is not derived from request data")
    public void policyEvaluationIdIsSupplied(String token) {
        policyEvaluationId = new PolicyEvaluationId(token);
        assertNotEquals(SIGNING_OPERATION_ID.token(), policyEvaluationId.token());
    }

    @Given("the authorization gate allows the request")
    public void authorizationGateAllowsRequest() {
        authorizationAllowed = true;
    }

    @Given("an ENABLED key exists with algorithm EC_P256 and intrinsic usage SIGN")
    public void enabledEcP256SigningKeyExists() throws IOException {
        Files.createDirectory(fixtureRoot);
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        custodyDirectory,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                KEY_HANDLE::token,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        RestrictedLocalKeyAuditOutboxAdapter generationOutbox =
                new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory);
        generatedKey = new GenerateKeyUseCase(
                        custody,
                        generationOutbox,
                        Clock.fixed(FIXED_TIME, ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "policy-acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "policy-allowed-signing-key"));
        assertEquals(KEY_HANDLE, generatedKey.keyHandle());
        assertEquals(KeyLifecycleState.ENABLED, generatedKey.metadata().state());
        assertEquals(KmsKeyAlgorithm.EC_P256, generatedKey.metadata().algorithm());
        assertEquals(Set.of(KmsKeyUsage.SIGN), generatedKey.metadata().usages());
    }

    @Given("the client supplies the original UTF-{int} content bytes of {string}")
    public void clientSuppliesOriginalUtfContent(int utfBits, String value) {
        assertEquals(8, utfBits);
        content = value.getBytes(StandardCharsets.UTF_8);
    }

    @Given("the active immutable policy snapshot has PolicyId {string} and canonical version {int}")
    public void activeSnapshotHasIdentity(String token, int version) {
        policyId = new PolicyId(token);
        policyVersion = new PolicyVersion(version);
    }

    @Given("the snapshot contains these typed rules in canonical PolicyRuleId order:")
    public void snapshotContainsTypedRules(DataTable table) {
        List<Map<String, String>> rows = table.asMaps(String.class, String.class);
        policyRules = rows.stream()
                .map(row -> new PolicyRule(
                        new PolicyRuleId(row.get("PolicyRuleId")),
                        PolicyEffect.valueOf(row.get("effect")),
                        PolicyOperation.valueOf(row.get("operation"))))
                .toList();
        List<String> suppliedIds = policyRules.stream().map(rule -> rule.id().token()).toList();
        assertEquals(suppliedIds.stream().sorted().toList(), suppliedIds);
        policySnapshot = new PolicySnapshot(policyId, policyVersion, policyRules);
    }

    @When("the caller requests audited signContent with SHA_{int}_WITH_ECDSA")
    public void callerRequestsAuditedSignContent(int digestBits) {
        assertEquals(256, digestBits);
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
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingJournalDurability());
        signingOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                signingOutboxDirectory, new ObservingAuditDurability());

        RecoverableKeyCustodyPort observedCustody = new RecoverableKeyCustodyPort() {
            @Override
            public com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey
                    recoverCommitted(KeyHandle keyHandle) {
                var recovered = custody.recoverCommitted(keyHandle);
                protocolOrder.add("lifecycle-and-intrinsic-eligible");
                return recovered;
            }

            @Override
            public List<com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey>
                    recoverAllCommitted() {
                return custody.recoverAllCommitted();
            }
        };
        JcaContentSigningAdapter jcaProvider = new JcaContentSigningAdapter(custody);
        ContentSigningProviderPort observedProvider = (keyHandle, algorithm, exactContent) -> {
            assertOrdered(
                    "policy-snapshot-read",
                    "journal-reservation-durable",
                    "signing-intent-durable");
            providerInvocations++;
            protocolOrder.add("provider-invoked");
            return jcaProvider.signContent(keyHandle, algorithm, exactContent);
        };
        AuditedSignContentUseCase auditedSigning = KmsAcceptanceUseCaseFactory.auditedSigning(
                (caller, keyHandle) -> {
                    assertTrue(authorizationAllowed);
                    assertEquals(callerIdentity, caller);
                    assertEquals(KEY_HANDLE, keyHandle);
                    protocolOrder.add("authorized");
                },
                observedCustody,
                keyProvider,
                journal,
                signingOutbox,
                observedProvider,
                new RestrictedLocalAuditedSigningProtocolLockAdapter(
                        fixtureRoot.resolve("signing-lock")),
                Clock.fixed(FIXED_TIME, ZoneOffset.UTC));
        ActivePolicySnapshotPort activeSnapshot = () -> {
            if (rejectFurtherSnapshotReads) {
                throw new IllegalStateException("Terminal replay consulted current policy");
            }
            snapshotReads++;
            pinnedSnapshot = policySnapshot;
            protocolOrder.add("policy-snapshot-read");
            return pinnedSnapshot;
        };
        policySigning =
                new PolicyEnforcedAuditedSignContentUseCase(auditedSigning, activeSnapshot);

        protocolActive = true;
        releasedSignature = policySigning.signContent(
                callerIdentity,
                policyEvaluationId,
                SIGNING_OPERATION_ID,
                KEY_HANDLE,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                content);
        protocolOrder.add("signature-released");
        protocolActive = false;
    }

    @Then("the active policy snapshot is read exactly once and remains pinned to PolicyId {string} and version {int}")
    public void activeSnapshotIsReadOnceAndPinned(String token, int version) {
        assertEquals(1, snapshotReads);
        assertSame(policySnapshot, pinnedSnapshot);
        assertEquals(new PolicyId(token), pinnedSnapshot.policyId());
        assertEquals(new PolicyVersion(version), pinnedSnapshot.version());
        assertEquals(policyRules, pinnedSnapshot.rules());
    }

    @Then("configured policy returns ALLOW for SIGN_CONTENT before any ADR {word} journal reservation, signing intent, or provider invocation")
    public void policyAllowsBeforeAdrAdmission(String adrNumber) {
        assertEquals("0011", adrNumber);
        assertEquals(
                PolicyDecisionEffect.ALLOW,
                new PolicyEvaluator()
                        .evaluate(pinnedSnapshot, PolicyOperation.SIGN_CONTENT)
                        .effect());
        assertOrdered(
                "authorized",
                "lifecycle-and-intrinsic-eligible",
                "policy-snapshot-read",
                "journal-reservation-durable",
                "signing-intent-durable",
                "provider-invoked");
    }

    @Then("the DENY SIGN_PREHASHED rule does not deny SIGN_CONTENT")
    public void prehashedDenyDoesNotDenyContent() {
        PolicyEvaluator evaluator = new PolicyEvaluator();
        assertEquals(
                PolicyDecisionEffect.ALLOW,
                evaluator.evaluate(pinnedSnapshot, PolicyOperation.SIGN_CONTENT).effect());
        assertEquals(
                PolicyDecisionEffect.DENY,
                evaluator.evaluate(pinnedSnapshot, PolicyOperation.SIGN_PREHASHED).effect());
    }

    @Then("SHA_{int}_WITH_ECDSA hashes the caller's original content exactly once inside KMS before ECDSA")
    public void contentIsHashedExactlyOnce(int digestBits) throws Exception {
        assertEquals(256, digestBits);
        var publicKey = KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(
                        ((GeneratedAsymmetricKey) generatedKey).subjectPublicKeyInfo()));
        Signature originalContentVerifier = Signature.getInstance("SHA256withECDSA");
        originalContentVerifier.initVerify(publicKey);
        originalContentVerifier.update(content);
        assertTrue(originalContentVerifier.verify(releasedSignature));

        Signature doubleHashVerifier = Signature.getInstance("SHA256withECDSA");
        doubleHashVerifier.initVerify(publicKey);
        doubleHashVerifier.update(MessageDigest.getInstance("SHA-256").digest(content));
        assertFalse(doubleHashVerifier.verify(releasedSignature));
    }

    @Then("the signing provider is invoked exactly once through the existing audited signing protocol")
    public void providerIsInvokedOnceThroughAuditedProtocol() throws IOException {
        List<SigningAuditEvent> beforeReplay = signingOutbox.readSigningCommitted();
        Map<String, byte[]> journalBeforeReplay = journalSnapshot();
        byte[] auditBeforeReplay = Files.readAllBytes(signingOutbox.outboxPath());
        int journalForcesBeforeReplay = journalForces;
        int auditForcesBeforeReplay = auditForces;
        assertEquals(2, beforeReplay.size());
        assertTrue(beforeReplay.getFirst() instanceof SigningIntentAuditEvent);
        assertTrue(beforeReplay.getLast() instanceof SigningSuccessAuditEvent);
        assertOrdered(
                "journal-reservation-durable",
                "signing-intent-durable",
                "provider-invoked",
                "terminal-result-durable",
                "signing-success-durable",
                "signature-released");

        rejectFurtherSnapshotReads = true;
        protocolActive = true;
        byte[] replayed;
        try {
            replayed = policySigning.signContent(
                    callerIdentity,
                    policyEvaluationId,
                    SIGNING_OPERATION_ID,
                    KEY_HANDLE,
                    ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                    content);
        } finally {
            protocolActive = false;
        }
        assertArrayEquals(releasedSignature, replayed);
        assertEquals(1, snapshotReads);
        assertEquals(1, providerInvocations);
        assertEquals(journalForcesBeforeReplay, journalForces);
        assertEquals(auditForcesBeforeReplay, auditForces);
        assertJournalUnchanged(journalBeforeReplay);
        assertArrayEquals(auditBeforeReplay, Files.readAllBytes(signingOutbox.outboxPath()));
        assertEquals(beforeReplay, signingOutbox.readSigningCommitted());
    }

    @Then("no POLICY_DENIED_OPERATION event is produced")
    public void noPolicyDeniedOperationIsProduced() throws IOException {
        assertEquals(2, signingOutbox.readSigningCommitted().size());
        assertTrue(signingOutbox.readSigningCommitted().stream()
                .noneMatch(event -> event.toString().contains("POLICY_DENIED_OPERATION")));
        String durableOutbox = new String(
                Files.readAllBytes(signingOutbox.outboxPath()), StandardCharsets.ISO_8859_1);
        assertFalse(durableOutbox.contains("POLICY_DENIED_OPERATION"));
    }

    private SigningResultJournalKeys acceptanceJournalKeys() {
        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] bindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        Arrays.fill(encryptionKey, (byte) 0x35);
        Arrays.fill(bindingKey, (byte) 0x6a);
        return new SigningResultJournalKeys("policy-acceptance-key-v1", encryptionKey, bindingKey);
    }

    private void assertOrdered(String... events) {
        int previous = -1;
        for (String event : events) {
            int current = protocolOrder.indexOf(event);
            assertTrue(current > previous,
                    "Expected " + event + " after index " + previous + ": " + protocolOrder);
            previous = current;
        }
    }

    @After("@REQ-KMS-KEY-POLICY-001")
    public void removeFixture() throws IOException {
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var paths = Files.walk(fixtureRoot)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private Map<String, byte[]> journalSnapshot() throws IOException {
        Map<String, byte[]> snapshot = new LinkedHashMap<>();
        for (Path path : journal.logicalJournalPaths()) {
            snapshot.put(path.getFileName().toString(), Files.readAllBytes(path));
        }
        return Map.copyOf(snapshot);
    }

    private void assertJournalUnchanged(Map<String, byte[]> expected) throws IOException {
        Map<String, byte[]> actual = journalSnapshot();
        assertEquals(expected.keySet(), actual.keySet());
        expected.forEach((name, bytes) -> assertArrayEquals(bytes, actual.get(name), name));
    }

    private final class ObservingJournalDurability implements SigningResultJournalDurability {
        private final FileChannelSigningResultJournalDurability delegate =
                new FileChannelSigningResultJournalDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (protocolActive) {
                journalForces++;
            }
        }

        @Override
        public void forceReservedCapacity(FileChannel channel) throws IOException {
            delegate.forceReservedCapacity(channel);
            if (protocolActive) {
                journalForces++;
            }
        }

        @Override
        public void forceReservationCommit(FileChannel channel) throws IOException {
            delegate.forceReservationCommit(channel);
            if (protocolActive) {
                journalForces++;
                protocolOrder.add("journal-reservation-durable");
            }
        }

        @Override
        public void forceTerminalCommit(FileChannel channel) throws IOException {
            delegate.forceTerminalCommit(channel);
            if (protocolActive) {
                journalForces++;
                protocolOrder.add("terminal-result-durable");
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
                auditForces++;
                protocolOrder.add(auditForces == 1
                        ? "signing-intent-durable"
                        : "signing-success-durable");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }
}
