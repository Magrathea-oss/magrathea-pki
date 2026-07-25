package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.policy.InvalidPolicySnapshotException;
import com.magrathea.trustengine.kms.policy.PolicyDecision;
import com.magrathea.trustengine.kms.policy.PolicyDecisionEffect;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyEvaluator;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicyDeniedException;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicySnapshotInvalidException;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicySnapshotUnavailableException;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.audit.PolicyEvaluationIdConflictException;
/**
 * Admits an AES operation through authorization, lifecycle, intrinsic usage, configured policy,
 * and the provider-entry boundary in that order.
 *
 * <p>The distinct encrypt and decrypt methods deliberately stop at provider entry. They accept no
 * plaintext, ciphertext, nonce, AAD, or result identity and perform no cryptography. The required
 * provider boundary owns the single authoritative lifecycle lease, avoiding a second coordinator
 * in policy composition. A caller's {@link PolicyEvaluationId} identifies only configured-denial
 * commitment and replay. Intrinsic
 * denial occurs before a policy snapshot or denial-replay read. A new configured denial is released
 * only after its {@link PolicyDenialEvent} is durably committed.</p>
 *
 * <p>Traceability: UC-KMS-AES-ADMISSION, REQ-KMS-KEY-POLICY-006; {@code
 * features/kms/key-policy.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class PolicyEnforcedAesOperationAdmissionUseCase {
    private static final String RECOVERED_KEY_HANDLE_MISMATCH =
            "RECOVERED_KEY_HANDLE_MISMATCH";

    private final AesOperationAuthorizationPort authorization;
    private final RecoverableKeyCustodyPort custody;
    private final ActivePolicySnapshotPort activePolicySnapshot;
    private final PolicyDenialAuditPort policyDenialAudit;
    private final LifecycleAdmittedAesProviderEntryPort providerEntry;
    private final Clock clock;
    private final PolicyEvaluator policyEvaluator;

    public PolicyEnforcedAesOperationAdmissionUseCase(
            AesOperationAuthorizationPort authorization,
            RecoverableKeyCustodyPort custody,
            ActivePolicySnapshotPort activePolicySnapshot,
            PolicyDenialAuditPort policyDenialAudit,
            LifecycleAdmittedAesProviderEntryPort providerEntry,
            Clock clock) {
        this.authorization = Objects.requireNonNull(authorization, "authorization");
        this.custody = Objects.requireNonNull(custody, "custody");
        this.activePolicySnapshot =
                Objects.requireNonNull(activePolicySnapshot, "activePolicySnapshot");
        this.policyDenialAudit = Objects.requireNonNull(policyDenialAudit, "policyDenialAudit");
        this.providerEntry = Objects.requireNonNull(providerEntry, "providerEntry");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.policyEvaluator = new PolicyEvaluator();
    }

    public void admitEncrypt(
            String callerIdentity,
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme) {
        admit(
                callerIdentity,
                policyEvaluationId,
                keyHandle,
                encryptionScheme,
                PolicyOperation.ENCRYPT,
                KmsKeyUsage.ENCRYPT);
    }

    public void admitDecrypt(
            String callerIdentity,
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme) {
        admit(
                callerIdentity,
                policyEvaluationId,
                keyHandle,
                encryptionScheme,
                PolicyOperation.DECRYPT,
                KmsKeyUsage.DECRYPT);
    }

    /**
     * Executes one request-scoped encryption operation while retaining the authoritative key-use
     * lease across committed custody recovery, all admission gates, and the complete operation.
     */
    public <T> T executeAdmittedEncrypt(
            String callerIdentity,
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            AdmittedEncryptOperation<T> operation) {
        String caller = requireCaller(callerIdentity);
        PolicyEvaluationId exactEvaluationId =
                Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        KeyHandle exactKeyHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        KmsEncryptionScheme exactScheme =
                Objects.requireNonNull(encryptionScheme, "encryptionScheme");
        AdmittedEncryptOperation<T> exactOperation = Objects.requireNonNull(operation, "operation");

        authorize(caller, exactKeyHandle, exactScheme, PolicyOperation.ENCRYPT);
        try (KeyUseAdmissionPort.Admission ignored = providerEntry
                .keyUseAdmissionPort()
                .admitCryptographicUse(exactKeyHandle)) {
            RecoveredCustodiedKey recoveredKey = recoverExact(exactKeyHandle);
            KeyMetadata metadata = recoveredKey.metadata();
            requireLifecycleEligibility(exactKeyHandle, metadata);
            requireIntrinsicUsage(
                    exactKeyHandle, metadata, PolicyOperation.ENCRYPT, KmsKeyUsage.ENCRYPT);
            reconcileOrEvaluate(
                    caller, exactEvaluationId, exactKeyHandle, PolicyOperation.ENCRYPT);
            return exactOperation.execute(exactKeyHandle, exactScheme, recoveredKey);
        }
    }

    /**
     * Executes one request-scoped decryption operation while retaining the authoritative key-use
     * lease across committed custody recovery, all ordered admission gates, and the complete
     * authenticated operation.
     */
    public <T> T executeAdmittedDecrypt(
            String callerIdentity,
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            AdmittedDecryptOperation<T> operation) {
        String caller = requireCaller(callerIdentity);
        PolicyEvaluationId exactEvaluationId =
                Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        KeyHandle exactKeyHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        KmsEncryptionScheme exactScheme =
                Objects.requireNonNull(encryptionScheme, "encryptionScheme");
        AdmittedDecryptOperation<T> exactOperation = Objects.requireNonNull(operation, "operation");

        authorize(caller, exactKeyHandle, exactScheme, PolicyOperation.DECRYPT);
        try (KeyUseAdmissionPort.Admission ignored = providerEntry
                .keyUseAdmissionPort()
                .admitCryptographicUse(exactKeyHandle)) {
            RecoveredCustodiedKey recoveredKey = recoverExact(exactKeyHandle);
            KeyMetadata metadata = recoveredKey.metadata();
            requireLifecycleEligibility(exactKeyHandle, metadata);
            requireIntrinsicUsage(
                    exactKeyHandle, metadata, PolicyOperation.DECRYPT, KmsKeyUsage.DECRYPT);
            reconcileOrEvaluate(
                    caller, exactEvaluationId, exactKeyHandle, PolicyOperation.DECRYPT);
            return exactOperation.execute(exactKeyHandle, exactScheme, recoveredKey);
        }
    }

    private void admit(
            String callerIdentity,
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            PolicyOperation policyOperation,
            KmsKeyUsage intrinsicUsage) {
        String caller = requireCaller(callerIdentity);
        PolicyEvaluationId exactEvaluationId =
                Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        KeyHandle exactKeyHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        KmsEncryptionScheme exactScheme =
                Objects.requireNonNull(encryptionScheme, "encryptionScheme");

        authorize(caller, exactKeyHandle, exactScheme, policyOperation);
        RecoveredCustodiedKey recoveredKey = recoverExact(exactKeyHandle);
        KeyMetadata metadata = recoveredKey.metadata();
        requireLifecycleEligibility(exactKeyHandle, metadata);
        requireIntrinsicUsage(exactKeyHandle, metadata, policyOperation, intrinsicUsage);
        reconcileOrEvaluate(caller, exactEvaluationId, exactKeyHandle, policyOperation);
        enterProvider(exactKeyHandle, exactScheme, policyOperation);
    }

    private RecoveredCustodiedKey recoverExact(KeyHandle exactKeyHandle) {
        RecoveredCustodiedKey recoveredKey = Objects.requireNonNull(
                custody.recoverCommitted(exactKeyHandle), "recoveredKey");
        if (!exactKeyHandle.equals(recoveredKey.keyHandle())) {
            throw new IllegalStateException(RECOVERED_KEY_HANDLE_MISMATCH);
        }
        return recoveredKey;
    }

    private void authorize(
            String caller,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            PolicyOperation operation) {
        switch (operation) {
            case ENCRYPT -> authorization.authorizeEncrypt(caller, keyHandle, encryptionScheme);
            case DECRYPT -> authorization.authorizeDecrypt(caller, keyHandle, encryptionScheme);
            default -> throw new IllegalArgumentException("Unsupported AES policy operation");
        }
    }

    private static void requireLifecycleEligibility(KeyHandle keyHandle, KeyMetadata metadata) {
        if (!metadata.state().permitsCryptographicUse()) {
            throw new KeyNotUsableException(keyHandle, metadata.state());
        }
    }

    private static void requireIntrinsicUsage(
            KeyHandle keyHandle,
            KeyMetadata metadata,
            PolicyOperation operation,
            KmsKeyUsage intrinsicUsage) {
        boolean permitted = switch (operation) {
            case ENCRYPT -> metadata.permitsEncryption();
            case DECRYPT -> metadata.permitsDecryption();
            default -> false;
        };
        if (!permitted) {
            throw new KeyUsageDeniedException(keyHandle, intrinsicUsage);
        }
    }

    private void reconcileOrEvaluate(
            String caller,
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            PolicyOperation policyOperation) {
        PolicyDenialEvent committed =
                policyDenialAudit.findCommitted(policyEvaluationId).orElse(null);
        if (committed != null) {
            replayOrReject(committed, caller, keyHandle, policyOperation);
        }

        PolicySnapshot pinnedSnapshot = readValidatedSnapshot();
        PolicyDecision decision = policyEvaluator.evaluate(pinnedSnapshot, policyOperation);
        if (decision.effect() == PolicyDecisionEffect.ALLOW) {
            return;
        }

        Instant originalTimestamp = clock.instant();
        PolicyDenialEvent denialEvent = new PolicyDenialEvent(
                policyEvaluationId,
                keyHandle,
                caller,
                policyOperation,
                pinnedSnapshot.policyId(),
                pinnedSnapshot.version(),
                decision.denyingRuleIds(),
                originalTimestamp);
        policyDenialAudit.commitOnce(denialEvent);
        throw new KeyPolicyDeniedException(denialEvent);
    }

    private PolicySnapshot readValidatedSnapshot() {
        try {
            PolicySnapshot snapshot = activePolicySnapshot.readActiveSnapshot();
            if (snapshot == null) {
                throw new KeyPolicySnapshotUnavailableException();
            }
            return snapshot;
        } catch (InvalidPolicySnapshotException invalidSnapshot) {
            throw new KeyPolicySnapshotInvalidException();
        } catch (KeyPolicySnapshotUnavailableException unavailableSnapshot) {
            throw unavailableSnapshot;
        } catch (RuntimeException unavailableSnapshotPort) {
            throw new KeyPolicySnapshotUnavailableException();
        }
    }

    private static void replayOrReject(
            PolicyDenialEvent committed,
            String caller,
            KeyHandle keyHandle,
            PolicyOperation policyOperation) {
        if (!committed.callerIdentity().equals(caller)
                || !committed.keyHandle().equals(keyHandle)
                || committed.policyOperation() != policyOperation) {
            throw new PolicyEvaluationIdConflictException();
        }
        throw new KeyPolicyDeniedException(committed);
    }

    private void enterProvider(
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            PolicyOperation operation) {
        switch (operation) {
            case ENCRYPT -> providerEntry.enterEncrypt(keyHandle, encryptionScheme);
            case DECRYPT -> providerEntry.enterDecrypt(keyHandle, encryptionScheme);
            default -> throw new IllegalArgumentException("Unsupported AES policy operation");
        }
    }

    @FunctionalInterface
    public interface AdmittedEncryptOperation<T> {
        T execute(
                KeyHandle keyHandle,
                KmsEncryptionScheme encryptionScheme,
                RecoveredCustodiedKey recoveredKey);
    }

    @FunctionalInterface
    public interface AdmittedDecryptOperation<T> {
        T execute(
                KeyHandle keyHandle,
                KmsEncryptionScheme encryptionScheme,
                RecoveredCustodiedKey recoveredKey);
    }

    private static String requireCaller(String caller) {
        if (caller == null || caller.isBlank()) {
            throw new IllegalArgumentException("Trusted caller identity is required");
        }
        return caller;
    }
}
