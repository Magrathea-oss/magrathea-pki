package com.magrathea.trustengine.apiadapter.kms.policy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.encryption.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.encryption.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicyDeniedException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.encryption.LifecycleAdmittedAesProviderEntry;
import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.encryption.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.infrastructure.kms.audit.FileChannelPolicyDenialOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.PolicyDenialOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalPolicyDenialAuditOutboxAdapter;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.policy.PolicyAuditEventType;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRule;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.policy.PolicyVersion;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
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

public class KmsAesPolicyGateSteps {
    private static final String CALLER = "data-service";
    private static final KeyHandle KEY_HANDLE = new KeyHandle("a2V5LWhhbmRsZS0wMDAwMQ");
    private static final KeyHandle INCONSISTENT_RECOVERED_HANDLE =
            new KeyHandle("a2V5LWhhbmRsZS0wMDAwMg");
    private static final PolicyId POLICY_ID = new PolicyId("cG9saWN5LTAwMDAwMDAwMQ");
    private static final PolicyVersion POLICY_VERSION = new PolicyVersion(1);
    private static final Instant FIXED_TIME =
            Instant.parse("2026-07-18T09:30:45.123456789Z");
    private static final String ALLOW_ENCRYPT_RULE = "cnVsZS1hbGxvdy0wMDAwMg";
    private static final String ALLOW_DECRYPT_RULE = "cnVsZS1hbGxvdy0wMDAwMw";
    private static final String DENY_ENCRYPT_RULE = "cnVsZS1kZW55LS0wMDAwMg";
    private static final String DENY_DECRYPT_RULE = "cnVsZS1kZW55LS0wMDAwMw";

    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-aes-policy-gate-" + UUID.randomUUID());
    private final List<String> protocolOrder = new ArrayList<>();
    private final List<PolicyOperation> authorizationOperations = new ArrayList<>();
    private final List<PolicyOperation> providerOperations = new ArrayList<>();

    private PolicyEvaluationId policyEvaluationId;
    private PolicyOperation operation;
    private KmsEncryptionScheme encryptionScheme;
    private KeyMetadata metadata;
    private PolicySnapshot configuredSnapshot;
    private PolicySnapshot pinnedSnapshot;
    private RestrictedLocalPolicyDenialAuditOutboxAdapter denialOutbox;
    private CountingPolicyDenialDurability denialDurability;
    private RuntimeException releasedFailure;
    private PolicyDenialEvent releasedDenial;
    private int metadataReads;
    private int replayReads;
    private int snapshotReads;
    private int denialCommitCalls;

    @Given("PolicyEvaluationId {string} is supplied before evaluation and is not derived from operation data")
    public void policyEvaluationIdIsSupplied(String token) {
        policyEvaluationId = new PolicyEvaluationId(token);
        assertEquals(token, policyEvaluationId.token());
        assertFalse(token.equals(KEY_HANDLE.token()));
        assertFalse(token.equals(KmsEncryptionScheme.AES_256_GCM.wireToken()));
    }

    @Given("authorization and ENABLED lifecycle allow an AES_{int}_GCM {string} request for an AES_{int} key")
    public void aesRequestIsAuthorized(int schemeBits, String operationToken, int keyBits) {
        assertEquals(256, schemeBits);
        assertEquals(256, keyBits);
        operation = PolicyOperation.fromWireToken(operationToken);
        assertTrue(operation == PolicyOperation.ENCRYPT || operation == PolicyOperation.DECRYPT);
        encryptionScheme = KmsEncryptionScheme.fromWireToken("AES_" + schemeBits + "_GCM");
    }

    @Given("the key has intrinsic usages {string}")
    public void keyHasIntrinsicUsages(String usageTokens) {
        Set<KmsKeyUsage> usages = Arrays.stream(usageTokens.split(","))
                .map(KmsKeyUsage::valueOf)
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
        metadata = new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                usages,
                "aes-policy-admission-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                FIXED_TIME.minusSeconds(60));
    }

    @Given("the active immutable policy snapshot contains {string}")
    public void activeSnapshotContains(String configuredRules) {
        configuredSnapshot = switch (configuredRules) {
            case "ALLOW ENCRYPT under rule " + ALLOW_ENCRYPT_RULE -> snapshot(List.of(
                    rule(ALLOW_ENCRYPT_RULE, PolicyEffect.ALLOW, PolicyOperation.ENCRYPT)));
            case "ALLOW DECRYPT under rule " + ALLOW_DECRYPT_RULE -> snapshot(List.of(
                    rule(ALLOW_DECRYPT_RULE, PolicyEffect.ALLOW, PolicyOperation.DECRYPT)));
            case "ALLOW DECRYPT under rule " + ALLOW_DECRYPT_RULE + " and no ENCRYPT rule" ->
                    snapshot(List.of(rule(
                            ALLOW_DECRYPT_RULE, PolicyEffect.ALLOW, PolicyOperation.DECRYPT)));
            case "ALLOW ENCRYPT under rule " + ALLOW_ENCRYPT_RULE + " and no DECRYPT rule" ->
                    snapshot(List.of(rule(
                            ALLOW_ENCRYPT_RULE, PolicyEffect.ALLOW, PolicyOperation.ENCRYPT)));
            case "ALLOW ENCRYPT plus DENY ENCRYPT under canonical rule " + DENY_ENCRYPT_RULE ->
                    snapshot(List.of(
                            rule(ALLOW_ENCRYPT_RULE, PolicyEffect.ALLOW, PolicyOperation.ENCRYPT),
                            rule(DENY_ENCRYPT_RULE, PolicyEffect.DENY, PolicyOperation.ENCRYPT)));
            case "ALLOW DECRYPT plus DENY DECRYPT under canonical rule " + DENY_DECRYPT_RULE ->
                    snapshot(List.of(
                            rule(ALLOW_DECRYPT_RULE, PolicyEffect.ALLOW, PolicyOperation.DECRYPT),
                            rule(DENY_DECRYPT_RULE, PolicyEffect.DENY, PolicyOperation.DECRYPT)));
            default -> throw new AssertionError("Unexpected configured rules: " + configuredRules);
        };
    }

    @When("KMS evaluates authorization, lifecycle, the intrinsic {string} usage, configured {string} policy, and provider entry in that order")
    public void kmsEvaluatesOrderedAdmission(String intrinsicOperation, String policyOperation) {
        assertEquals(operation, PolicyOperation.fromWireToken(intrinsicOperation));
        assertEquals(operation, PolicyOperation.fromWireToken(policyOperation));
        createProductionComposition();

        try {
            if (operation == PolicyOperation.ENCRYPT) {
                useCase().admitEncrypt(
                        CALLER, policyEvaluationId, KEY_HANDLE, encryptionScheme);
            } else {
                useCase().admitDecrypt(
                        CALLER, policyEvaluationId, KEY_HANDLE, encryptionScheme);
            }
        } catch (RuntimeException failure) {
            releasedFailure = failure;
            if (failure instanceof KeyPolicyDeniedException denied) {
                releasedDenial = denied.denialEvent();
                protocolOrder.add("key-policy-denial-released");
            } else if (failure instanceof KeyUsageDeniedException) {
                protocolOrder.add("key-usage-denial-released");
            }
        }
        assertOrderedAdmissionTrace();
    }

    @Then("the result is {string}")
    public void resultIs(String expectedResult) {
        switch (expectedResult) {
            case "ALLOW" -> assertNull(releasedFailure);
            case "KEY_USAGE_DENIED" -> {
                KeyUsageDeniedException denied =
                        assertInstanceOf(KeyUsageDeniedException.class, releasedFailure);
                assertEquals(KEY_HANDLE, denied.keyHandle());
                assertEquals(intrinsicUsage(), denied.requiredUsage());
            }
            case "KEY_POLICY_DENIED" -> {
                KeyPolicyDeniedException denied =
                        assertInstanceOf(KeyPolicyDeniedException.class, releasedFailure);
                assertEquals(expectedResult, denied.code());
                assertSame(releasedDenial, denied.denialEvent());
            }
            default -> throw new AssertionError("Unexpected result: " + expectedResult);
        }
    }

    @Then("the active policy snapshot is read {int} time\\(s\\)")
    public void activePolicySnapshotReadCount(int expectedReads) {
        assertEquals(expectedReads, snapshotReads);
        if (expectedReads == 1) {
            assertSame(configuredSnapshot, pinnedSnapshot);
        } else {
            assertNull(pinnedSnapshot);
        }
    }

    @Then("no POLICY_DENIED_OPERATION exists because intrinsic usage stops evaluation before configured policy")
    public void noPolicyDenialBecauseIntrinsicUsageStopsEvaluation() {
        assertNoPolicyDenial();
        assertEquals(0, replayReads);
        assertEquals(0, snapshotReads);
    }

    @Then("no POLICY_DENIED_OPERATION exists")
    public void noPolicyDenialExists() {
        assertNoPolicyDenial();
    }

    @Then("exactly one empty-rule-ID POLICY_DENIED_OPERATION is durable under PolicyEvaluationId before denial is released")
    public void durableNoMatchDenialPrecedesRelease() {
        assertDurableDenial(List.of());
    }

    @Then("exactly one POLICY_DENIED_OPERATION with rule cnVsZS1kZW55LS0wMDAwMg is durable before denial is released")
    public void durableEncryptRuleDenialPrecedesRelease() {
        assertDurableDenial(List.of(new PolicyRuleId(DENY_ENCRYPT_RULE)));
    }

    @Then("exactly one POLICY_DENIED_OPERATION with rule cnVsZS1kZW55LS0wMDAwMw is durable before denial is released")
    public void durableDecryptRuleDenialPrecedesRelease() {
        assertDurableDenial(List.of(new PolicyRuleId(DENY_DECRYPT_RULE)));
    }

    @Then("the AES provider is invoked {int} time\\(s\\)")
    public void aesProviderInvocationCount(int expectedCalls) {
        assertEquals(expectedCalls, providerOperations.size());
        assertEquals(List.of(operation).subList(0, expectedCalls), providerOperations);
        assertEquals(List.of(operation), authorizationOperations);
        assertEquals(1, metadataReads);
    }

    @Then("no configured ALLOW grants a usage absent from metadata")
    public void configuredAllowDoesNotGrantAbsentIntrinsicUsage() {
        if (!metadataPermitsOperation()) {
            assertInstanceOf(KeyUsageDeniedException.class, releasedFailure);
            assertEquals(0, snapshotReads);
            assertEquals(0, denialCommitCalls);
            assertTrue(providerOperations.isEmpty());
        }
        assertInconsistentCustodyCannotSubstituteAnotherKeysMetadata();
    }

    private void assertInconsistentCustodyCannotSubstituteAnotherKeysMetadata() {
        int[] adversarialSnapshotReads = {0};
        int[] adversarialDenialReads = {0};
        int[] adversarialDenialCommits = {0};
        int[] adversarialProviderEntries = {0};
        KeyMetadata requestedKeysRestrictedMetadata = new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(operation == PolicyOperation.ENCRYPT
                        ? KmsKeyUsage.DECRYPT
                        : KmsKeyUsage.ENCRYPT),
                "requested-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                FIXED_TIME.minusSeconds(60));
        KeyMetadata otherKeysPermissiveMetadata = new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                "inconsistent-custody-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                FIXED_TIME.minusSeconds(30));
        assertFalse(operation == PolicyOperation.ENCRYPT
                ? requestedKeysRestrictedMetadata.permitsEncryption()
                : requestedKeysRestrictedMetadata.permitsDecryption());
        assertTrue(operation == PolicyOperation.ENCRYPT
                ? otherKeysPermissiveMetadata.permitsEncryption()
                : otherKeysPermissiveMetadata.permitsDecryption());

        AesOperationAuthorizationPort authorization = new AesOperationAuthorizationPort() {
            @Override
            public void authorizeEncrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme exactScheme) {
                assertEquals(KEY_HANDLE, keyHandle);
            }

            @Override
            public void authorizeDecrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme exactScheme) {
                assertEquals(KEY_HANDLE, keyHandle);
            }
        };
        RecoverableKeyCustodyPort inconsistentCustody = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                assertEquals(KEY_HANDLE, keyHandle);
                return new RecoveredCustodiedKey(
                        INCONSISTENT_RECOVERED_HANDLE,
                        new byte[0],
                        otherKeysPermissiveMetadata);
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                throw new AssertionError("Bulk custody recovery is outside this admission slice");
            }
        };
        PolicyDenialAuditPort denialAudit = new PolicyDenialAuditPort() {
            @Override
            public java.util.Optional<PolicyDenialEvent> findCommitted(
                    PolicyEvaluationId exactEvaluationId) {
                adversarialDenialReads[0]++;
                return java.util.Optional.empty();
            }

            @Override
            public void commitOnce(PolicyDenialEvent event) {
                adversarialDenialCommits[0]++;
            }
        };
        AesProviderEntryPort providerEntry = new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme exactScheme) {
                adversarialProviderEntries[0]++;
            }

            @Override
            public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme exactScheme) {
                adversarialProviderEntries[0]++;
            }
        };
        PolicySnapshot allowSnapshot = snapshot(List.of(rule(
                operation == PolicyOperation.ENCRYPT ? ALLOW_ENCRYPT_RULE : ALLOW_DECRYPT_RULE,
                PolicyEffect.ALLOW,
                operation)));
        PolicyEnforcedAesOperationAdmissionUseCase adversarialUseCase =
                new PolicyEnforcedAesOperationAdmissionUseCase(
                        authorization,
                        inconsistentCustody,
                        () -> {
                            adversarialSnapshotReads[0]++;
                            return allowSnapshot;
                        },
                        denialAudit,
                        new LifecycleAdmittedAesProviderEntry(
                                new InProcessKeyUseAdmissionCoordinator(), providerEntry),
                        Clock.fixed(FIXED_TIME, ZoneOffset.UTC));

        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> {
            if (operation == PolicyOperation.ENCRYPT) {
                adversarialUseCase.admitEncrypt(
                        CALLER, policyEvaluationId, KEY_HANDLE, encryptionScheme);
            } else {
                adversarialUseCase.admitDecrypt(
                        CALLER, policyEvaluationId, KEY_HANDLE, encryptionScheme);
            }
        });

        assertEquals("RECOVERED_KEY_HANDLE_MISMATCH", failure.getMessage());
        assertEquals(0, adversarialSnapshotReads[0]);
        assertEquals(0, adversarialDenialReads[0]);
        assertEquals(0, adversarialDenialCommits[0]);
        assertEquals(0, adversarialProviderEntries[0]);
    }

    @Then("neither intrinsic metadata nor configured policy uses or infers a generic ENCRYPT_DECRYPT value")
    public void noGenericEncryptDecryptValueExists() {
        assertFalse(Arrays.stream(KmsKeyUsage.values())
                .anyMatch(value -> value.name().equals("ENCRYPT_DECRYPT")));
        assertFalse(Arrays.stream(PolicyOperation.values())
                .anyMatch(value -> value.name().equals("ENCRYPT_DECRYPT")));
        assertTrue(metadata.usages().stream()
                .allMatch(value -> value == KmsKeyUsage.ENCRYPT
                        || value == KmsKeyUsage.DECRYPT));
        assertTrue(configuredSnapshot.rules().stream()
                .allMatch(rule -> rule.operation() == PolicyOperation.ENCRYPT
                        || rule.operation() == PolicyOperation.DECRYPT));
    }

    @Then("PolicyEvaluationId supplies only configured-denial commitment and replay identity, not operation idempotency or successful-result replay")
    public void policyEvaluationIdHasOnlyDenialProtocolMeaning() throws IOException {
        for (Method method : AesProviderEntryPort.class.getDeclaredMethods()) {
            assertEquals(void.class, method.getReturnType());
            assertEquals(List.of(KeyHandle.class, KmsEncryptionScheme.class),
                    List.of(method.getParameterTypes()));
            assertFalse(Arrays.asList(method.getParameterTypes()).contains(PolicyEvaluationId.class));
        }
        if (releasedDenial != null) {
            assertEquals(policyEvaluationId, releasedDenial.policyEvaluationId());
            assertExactDenialReplayDoesNotBecomeOperationReplay();
        }
        removeFixture();
    }

    private void assertExactDenialReplayDoesNotBecomeOperationReplay() {
        byte[] durableBefore = denialOutbox.canonicalSerialization(policyEvaluationId);
        int snapshotReadsBefore = snapshotReads;
        int providerCallsBefore = providerOperations.size();
        int denialCommitsBefore = denialCommitCalls;
        int replayReadsBefore = replayReads;

        KeyPolicyDeniedException replayed = assertThrows(KeyPolicyDeniedException.class, () -> {
            if (operation == PolicyOperation.ENCRYPT) {
                useCase().admitEncrypt(
                        CALLER, policyEvaluationId, KEY_HANDLE, encryptionScheme);
            } else {
                useCase().admitDecrypt(
                        CALLER, policyEvaluationId, KEY_HANDLE, encryptionScheme);
            }
        });

        assertEquals(releasedDenial, replayed.denialEvent());
        assertEquals(snapshotReadsBefore, snapshotReads);
        assertEquals(providerCallsBefore, providerOperations.size());
        assertEquals(denialCommitsBefore, denialCommitCalls);
        assertEquals(replayReadsBefore + 1, replayReads);
        assertArrayEquals(
                durableBefore, denialOutbox.canonicalSerialization(policyEvaluationId));
    }

    private PolicyEnforcedAesOperationAdmissionUseCase useCase() {
        AesOperationAuthorizationPort authorization = new AesOperationAuthorizationPort() {
            @Override
            public void authorizeEncrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme exactScheme) {
                recordAuthorization(
                        PolicyOperation.ENCRYPT, callerIdentity, keyHandle, exactScheme);
            }

            @Override
            public void authorizeDecrypt(
                    String callerIdentity,
                    KeyHandle keyHandle,
                    KmsEncryptionScheme exactScheme) {
                recordAuthorization(
                        PolicyOperation.DECRYPT, callerIdentity, keyHandle, exactScheme);
            }
        };
        RecoverableKeyCustodyPort custody = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                assertEquals(KEY_HANDLE, keyHandle);
                metadataReads++;
                protocolOrder.add("metadata-read");
                return new RecoveredCustodiedKey(KEY_HANDLE, new byte[0], metadata);
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                throw new AssertionError("Bulk custody recovery is outside this admission slice");
            }
        };
        PolicyDenialAuditPort observedDenialPort = new PolicyDenialAuditPort() {
            @Override
            public java.util.Optional<PolicyDenialEvent> findCommitted(
                    PolicyEvaluationId exactEvaluationId) {
                replayReads++;
                protocolOrder.add("denial-replay-read");
                return denialOutbox.findCommitted(exactEvaluationId);
            }

            @Override
            public void commitOnce(PolicyDenialEvent event) {
                denialCommitCalls++;
                protocolOrder.add("denial-commit-requested");
                denialOutbox.commitOnce(event);
            }
        };
        AesProviderEntryPort providerEntry = new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme exactScheme) {
                recordProviderEntry(PolicyOperation.ENCRYPT, keyHandle, exactScheme);
            }

            @Override
            public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme exactScheme) {
                recordProviderEntry(PolicyOperation.DECRYPT, keyHandle, exactScheme);
            }
        };
        return new PolicyEnforcedAesOperationAdmissionUseCase(
                authorization,
                custody,
                () -> {
                    snapshotReads++;
                    protocolOrder.add("policy-snapshot-read");
                    pinnedSnapshot = configuredSnapshot;
                    return configuredSnapshot;
                },
                observedDenialPort,
                new LifecycleAdmittedAesProviderEntry(
                        new InProcessKeyUseAdmissionCoordinator(), providerEntry),
                Clock.fixed(FIXED_TIME, ZoneOffset.UTC));
    }

    private void createProductionComposition() {
        protocolOrder.clear();
        denialDurability = new CountingPolicyDenialDurability(protocolOrder);
        denialOutbox = new RestrictedLocalPolicyDenialAuditOutboxAdapter(
                fixtureRoot, denialDurability);
    }

    private void recordAuthorization(
            PolicyOperation exactOperation,
            String callerIdentity,
            KeyHandle keyHandle,
            KmsEncryptionScheme exactScheme) {
        assertEquals(operation, exactOperation);
        assertEquals(CALLER, callerIdentity);
        assertEquals(KEY_HANDLE, keyHandle);
        assertEquals(encryptionScheme, exactScheme);
        authorizationOperations.add(exactOperation);
        protocolOrder.add("authorization-" + exactOperation.wireToken());
    }

    private void recordProviderEntry(
            PolicyOperation exactOperation,
            KeyHandle keyHandle,
            KmsEncryptionScheme exactScheme) {
        assertEquals(operation, exactOperation);
        assertEquals(KEY_HANDLE, keyHandle);
        assertEquals(encryptionScheme, exactScheme);
        providerOperations.add(exactOperation);
        protocolOrder.add("provider-entry-" + exactOperation.wireToken());
    }

    private void assertOrderedAdmissionTrace() {
        String authorization = "authorization-" + operation.wireToken();
        if (!metadataPermitsOperation()) {
            assertEquals(
                    List.of(authorization, "metadata-read", "key-usage-denial-released"),
                    protocolOrder);
            return;
        }
        if (releasedFailure == null) {
            assertEquals(
                    List.of(
                            authorization,
                            "metadata-read",
                            "denial-replay-read",
                            "policy-snapshot-read",
                            "provider-entry-" + operation.wireToken()),
                    protocolOrder);
            return;
        }
        assertInstanceOf(KeyPolicyDeniedException.class, releasedFailure);
        assertEquals(
                List.of(
                        authorization,
                        "metadata-read",
                        "denial-replay-read",
                        "policy-snapshot-read",
                        "denial-commit-requested",
                        "policy-denial-event-forced",
                        "policy-denial-marker-forced",
                        "key-policy-denial-released"),
                protocolOrder);
    }

    private void assertNoPolicyDenial() {
        assertTrue(denialOutbox.readCommitted().isEmpty());
        assertEquals(0, denialCommitCalls);
        assertEquals(0, denialDurability.eventForces);
        assertEquals(0, denialDurability.markerForces);
        assertNull(releasedDenial);
    }

    private void assertDurableDenial(List<PolicyRuleId> expectedRuleIds) {
        assertInstanceOf(KeyPolicyDeniedException.class, releasedFailure);
        assertEquals(1, denialCommitCalls);
        assertEquals(1, denialDurability.eventForces);
        assertEquals(1, denialDurability.markerForces);
        assertEquals(List.of(releasedDenial), denialOutbox.readCommitted());
        assertEquals(PolicyAuditEventType.POLICY_DENIED_OPERATION, releasedDenial.type());
        assertEquals(policyEvaluationId, releasedDenial.policyEvaluationId());
        assertEquals(KEY_HANDLE, releasedDenial.keyHandle());
        assertEquals(CALLER, releasedDenial.callerIdentity());
        assertEquals(operation, releasedDenial.policyOperation());
        assertEquals(POLICY_ID, releasedDenial.policyId());
        assertEquals(POLICY_VERSION, releasedDenial.policyVersion());
        assertEquals(expectedRuleIds, releasedDenial.denyingRuleIds());
        assertEquals(FIXED_TIME, releasedDenial.originalTimestamp());
        assertOrdered(
                "policy-denial-event-forced",
                "policy-denial-marker-forced",
                "key-policy-denial-released");
    }

    private void assertOrdered(String... events) {
        int previous = -1;
        for (String event : events) {
            int current = protocolOrder.indexOf(event);
            assertTrue(current > previous, "Expected ordered event " + event + ": " + protocolOrder);
            previous = current;
        }
    }

    private boolean metadataPermitsOperation() {
        return switch (operation) {
            case ENCRYPT -> metadata.permitsEncryption();
            case DECRYPT -> metadata.permitsDecryption();
            default -> false;
        };
    }

    private KmsKeyUsage intrinsicUsage() {
        return switch (operation) {
            case ENCRYPT -> KmsKeyUsage.ENCRYPT;
            case DECRYPT -> KmsKeyUsage.DECRYPT;
            default -> throw new AssertionError("Unexpected AES operation " + operation);
        };
    }

    private static PolicySnapshot snapshot(List<PolicyRule> rules) {
        return new PolicySnapshot(POLICY_ID, POLICY_VERSION, rules);
    }

    private static PolicyRule rule(
            String id, PolicyEffect effect, PolicyOperation policyOperation) {
        return new PolicyRule(new PolicyRuleId(id), effect, policyOperation);
    }

    private void removeFixture() throws IOException {
        if (Files.exists(fixtureRoot)) {
            try (var paths = Files.walk(fixtureRoot)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private static final class CountingPolicyDenialDurability
            implements PolicyDenialOutboxDurability {
        private final FileChannelPolicyDenialOutboxDurability delegate =
                new FileChannelPolicyDenialOutboxDurability();
        private final List<String> protocolOrder;
        private int eventForces;
        private int markerForces;

        private CountingPolicyDenialDurability(List<String> protocolOrder) {
            this.protocolOrder = protocolOrder;
        }

        @Override
        public void forceAllocation(FileChannel channel, long offset) throws IOException {
            delegate.forceAllocation(channel, offset);
        }

        @Override
        public void forceEvent(FileChannel channel, long offset) throws IOException {
            delegate.forceEvent(channel, offset);
            eventForces++;
            protocolOrder.add("policy-denial-event-forced");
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
}
