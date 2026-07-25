package com.magrathea.trustengine.apiadapter.kms.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.encryption.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.encryption.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.encryption.DurableNonceEncryptionProviderEntry;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.encryption.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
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
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

public class KmsAesIntrinsicUsageSteps {
    private static final String CALLER = "data-service";
    private static final KeyHandle KEY_HANDLE = new KeyHandle("a2V5LWhhbmRsZS0wMDAwMQ");
    private static final PolicyEvaluationId EVALUATION_ID =
            new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwMQ");
    private static final PolicyId POLICY_ID = new PolicyId("cG9saWN5LTAwMDAwMDAwMQ");
    private static final Instant FIXED_TIME = Instant.parse("2026-07-19T02:00:00Z");
    private static final RecoveredSecretCustodyContext CUSTODY_CONTEXT =
            new RecoveredSecretCustodyContext(
                    new NonceFixedField(new byte[] {1, 2, 3, 4, 5, 6, 7, 8}), 0);

    private final List<String> admissionTrace = new ArrayList<>();
    private final List<PolicyDenialEvent> denialEvents = new ArrayList<>();

    private PolicyOperation operation;
    private KmsEncryptionScheme encryptionScheme;
    private KeyMetadata metadata;
    private PolicySnapshot configuredSnapshot;
    private RuntimeException result;
    private int authorizationCalls;
    private int custodyRecoveries;
    private int snapshotReads;
    private int denialReplayReads;
    private int denialStores;
    private int authorityInitializations;
    private int nonceReservations;
    private int authorityRecoveries;
    private int authorityClosures;
    private int encryptionProviderEntries;
    private int decryptionProviderEncryptEntries;
    private int decryptionProviderEntries;

    @Given("authorization allows an AES_256_GCM {string} request")
    public void authorizationAllowsAesRequest(String operationToken) {
        operation = PolicyOperation.fromWireToken(operationToken);
        assertTrue(operation == PolicyOperation.ENCRYPT || operation == PolicyOperation.DECRYPT);
        encryptionScheme = KmsEncryptionScheme.AES_256_GCM;
    }

    @Given("the AES_256 key is ENABLED with intrinsic usages {string}")
    public void enabledKeyHasIntrinsicUsages(String usageToken) {
        KmsKeyUsage suppliedUsage = KmsKeyUsage.valueOf(usageToken);
        assertEquals(oppositeUsage(), suppliedUsage);
        metadata = new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(suppliedUsage),
                "aes-intrinsic-usage-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                FIXED_TIME.minusSeconds(60));
    }

    @Given("configured policy would contain an ALLOW rule for {string}")
    public void configuredPolicyWouldAllow(String operationToken) {
        assertEquals(operation, PolicyOperation.fromWireToken(operationToken));
        configuredSnapshot = new PolicySnapshot(
                POLICY_ID,
                new PolicyVersion(1),
                List.of(new PolicyRule(
                        new PolicyRuleId(operation == PolicyOperation.ENCRYPT
                                ? "cnVsZS1hbGxvdy0wMDAwMg"
                                : "cnVsZS1hbGxvdy0wMDAwMw"),
                        PolicyEffect.ALLOW,
                        operation)));
    }

    @When("KMS evaluates the request in the required admission order")
    public void kmsEvaluatesTheRequestInOrder() {
        try {
            if (operation == PolicyOperation.ENCRYPT) {
                useCase().admitEncrypt(CALLER, EVALUATION_ID, KEY_HANDLE, encryptionScheme);
            } else {
                useCase().admitDecrypt(CALLER, EVALUATION_ID, KEY_HANDLE, encryptionScheme);
            }
        } catch (RuntimeException failure) {
            result = failure;
        }
    }

    @Then("the result is exactly KEY_USAGE_DENIED")
    public void resultIsExactlyKeyUsageDenied() {
        KeyUsageDeniedException denial = assertInstanceOf(KeyUsageDeniedException.class, result);
        assertEquals(KEY_HANDLE, denial.keyHandle());
        assertEquals(requiredUsage(), denial.requiredUsage());
        assertEquals("KEY_USAGE_DENIED", stableResult(denial));
    }

    @Then("evaluation stops at intrinsic {string} usage")
    public void evaluationStopsAtIntrinsicUsage(String operationToken) {
        assertEquals(operation, PolicyOperation.fromWireToken(operationToken));
        assertEquals(KeyLifecycleState.ENABLED, metadata.state());
        assertEquals(Set.of(oppositeUsage()), metadata.usages());
        assertFalse(metadataPermitsRequestedOperation());
        assertTrue(metadataPermitsOppositeOperation());
        assertEquals(1, authorizationCalls);
        assertEquals(1, custodyRecoveries);
        assertEquals(
                List.of("authorization-" + operation.wireToken(), "custody-recovery"),
                admissionTrace);
    }

    @Then("the configured-policy snapshot is not read")
    public void configuredPolicySnapshotIsNotRead() {
        assertEquals(0, snapshotReads);
        assertEquals(0, denialReplayReads);
        assertEquals(0, denialStores);
    }

    @Then("no POLICY_DENIED_OPERATION is produced")
    public void noPolicyDeniedOperationIsProduced() {
        assertTrue(denialEvents.isEmpty());
        assertEquals(0, denialReplayReads);
        assertEquals(0, denialStores);
    }

    @Then("no nonce is reserved and the AES provider is not invoked")
    public void noNonceOrProviderEntryOccurs() {
        assertEquals(0, authorityInitializations);
        assertEquals(0, nonceReservations);
        assertEquals(0, authorityRecoveries);
        assertEquals(0, authorityClosures);
        assertEquals(0, encryptionProviderEntries);
        assertEquals(0, decryptionProviderEncryptEntries);
        assertEquals(0, decryptionProviderEntries);
    }

    private PolicyEnforcedAesOperationAdmissionUseCase useCase() {
        RecoverableKeyCustodyPort custody = custody();
        return new PolicyEnforcedAesOperationAdmissionUseCase(
                authorization(),
                custody,
                () -> {
                    snapshotReads++;
                    admissionTrace.add("policy-snapshot-read");
                    return configuredSnapshot;
                },
                denialAudit(),
                new DurableNonceEncryptionProviderEntry(
                        new InProcessKeyUseAdmissionCoordinator(),
                        custody,
                        authority(),
                        (keyHandle, exactScheme, nonce) -> encryptionProviderEntries++,
                        decryptionProvider()),
                Clock.fixed(FIXED_TIME, ZoneOffset.UTC));
    }

    private AesOperationAuthorizationPort authorization() {
        return new AesOperationAuthorizationPort() {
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
    }

    private RecoverableKeyCustodyPort custody() {
        return new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                assertEquals(KEY_HANDLE, keyHandle);
                custodyRecoveries++;
                admissionTrace.add("custody-recovery");
                return new RecoveredCustodiedKey(
                        KEY_HANDLE, new byte[0], metadata, Optional.of(CUSTODY_CONTEXT));
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                throw new AssertionError("Bulk custody recovery is outside this scenario");
            }
        };
    }

    private PolicyDenialAuditPort denialAudit() {
        return new PolicyDenialAuditPort() {
            @Override
            public Optional<PolicyDenialEvent> findCommitted(PolicyEvaluationId evaluationId) {
                denialReplayReads++;
                admissionTrace.add("policy-denial-replay-read");
                return Optional.empty();
            }

            @Override
            public void commitOnce(PolicyDenialEvent event) {
                denialStores++;
                denialEvents.add(event);
                admissionTrace.add("policy-denial-store");
            }
        };
    }

    private NonceAuthorityPort authority() {
        return new NonceAuthorityPort() {
            @Override
            public void initialize(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                authorityInitializations++;
            }

            @Override
            public Reservation reserve(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                nonceReservations++;
                return new Reservation(0, new byte[12]);
            }

            @Override
            public AuthorityStatus recover(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                authorityRecoveries++;
                return AuthorityStatus.OPEN;
            }

            @Override
            public AuthorityStatus recoverLifecycleClosure(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                authorityRecoveries++;
                return AuthorityStatus.LIFECYCLE_CLOSED;
            }

            @Override
            public void close(
                    KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
                authorityClosures++;
            }
        };
    }

    private AesProviderEntryPort decryptionProvider() {
        return new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme exactScheme) {
                decryptionProviderEncryptEntries++;
            }

            @Override
            public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme exactScheme) {
                decryptionProviderEntries++;
            }
        };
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
        authorizationCalls++;
        admissionTrace.add("authorization-" + exactOperation.wireToken());
    }

    private boolean metadataPermitsRequestedOperation() {
        return operation == PolicyOperation.ENCRYPT
                ? metadata.permitsEncryption()
                : metadata.permitsDecryption();
    }

    private boolean metadataPermitsOppositeOperation() {
        return operation == PolicyOperation.ENCRYPT
                ? metadata.permitsDecryption()
                : metadata.permitsEncryption();
    }

    private KmsKeyUsage requiredUsage() {
        return operation == PolicyOperation.ENCRYPT ? KmsKeyUsage.ENCRYPT : KmsKeyUsage.DECRYPT;
    }

    private KmsKeyUsage oppositeUsage() {
        return operation == PolicyOperation.ENCRYPT ? KmsKeyUsage.DECRYPT : KmsKeyUsage.ENCRYPT;
    }

    private static String stableResult(RuntimeException failure) {
        return failure instanceof KeyUsageDeniedException ? "KEY_USAGE_DENIED" : "UNEXPECTED";
    }
}
