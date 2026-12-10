package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.application.kms.signing.profile.ContentSigningProfile;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.InvalidPolicySnapshotException;
import com.magrathea.trustengine.kms.policy.PolicyDecision;
import com.magrathea.trustengine.kms.policy.PolicyDecisionEffect;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyEvaluator;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

import com.magrathea.trustengine.application.kms.destruction.KeyPolicyDeniedException;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicySnapshotInvalidException;
import com.magrathea.trustengine.application.kms.destruction.KeyPolicySnapshotUnavailableException;
import com.magrathea.trustengine.application.kms.encryption.ActivePolicySnapshotPort;
import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.audit.PolicyEvaluationIdConflictException;
/**
 * Applies configured-policy admission to a new audited {@code signContent} operation.
 *
 * <p>The caller-supplied {@link PolicyEvaluationId} remains nominally distinct from the ADR 0011
 * {@link SigningOperationId}. After authorization, lifecycle, and intrinsic-usage admission, this
 * use case reads one immutable active snapshot and evaluates {@link PolicyOperation#SIGN_CONTENT}
 * before any new journal reservation. It first reconciles the caller-supplied policy-evaluation
 * identity against committed denial evidence. An exact denial replays its original immutable
 * evidence without consulting current policy; conflicting identity reuse fails closed. A new DENY
 * reads the clock once and releases {@code KEY_POLICY_DENIED} only after the denial event is
 * durably acknowledged. Exact ADR 0011 terminal replay is resolved first and does not consult
 * current policy. The pre-existing {@link AuditedSignContentUseCase#signContent(String,
 * SigningOperationId, KeyHandle, ContentSigningAlgorithm, byte[])} entry point deliberately
 * remains the bounded compatibility path for callers that have not configured key policy; it does
 * not claim configured-policy enforcement.</p>
 *
 * <p>Snapshot absence or a snapshot-port failure is mapped to the sanitized fail-closed
 * {@code KEY_POLICY_SNAPSHOT_UNAVAILABLE} result. A snapshot rejected by the domain boundary is
 * mapped to {@code KEY_POLICY_SNAPSHOT_INVALID}. Neither result is a policy decision, so neither
 * creates denial evidence. Policy administration remains outside this use case.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-POLICY-001, REQ-KMS-KEY-POLICY-002,
 * REQ-KMS-KEY-POLICY-005; {@code
 * features/kms/key-policy.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class PolicyEnforcedAuditedSignContentUseCase {
    private final AuditedSignContentUseCase auditedSigning;
    private final ActivePolicySnapshotPort activePolicySnapshot;
    private final PolicyDenialAuditPort policyDenialAudit;
    private final Clock clock;
    private final PolicyEvaluator policyEvaluator;

    public PolicyEnforcedAuditedSignContentUseCase(
            AuditedSignContentUseCase auditedSigning,
            ActivePolicySnapshotPort activePolicySnapshot) {
        this(
                auditedSigning,
                activePolicySnapshot,
                new UnconfiguredPolicyDenialAuditPort(),
                Clock.systemUTC());
    }

    public PolicyEnforcedAuditedSignContentUseCase(
            AuditedSignContentUseCase auditedSigning,
            ActivePolicySnapshotPort activePolicySnapshot,
            PolicyDenialAuditPort policyDenialAudit,
            Clock clock) {
        this.auditedSigning = Objects.requireNonNull(auditedSigning, "auditedSigning");
        this.activePolicySnapshot =
                Objects.requireNonNull(activePolicySnapshot, "activePolicySnapshot");
        this.policyDenialAudit = Objects.requireNonNull(policyDenialAudit, "policyDenialAudit");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.policyEvaluator = new PolicyEvaluator();
    }

    public byte[] signContent(
            String authenticatedCallerIdentity,
            PolicyEvaluationId policyEvaluationId,
            SigningOperationId signingOperationId,
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content) {
        return signBound(authenticatedCallerIdentity, policyEvaluationId, signingOperationId, keyHandle,
                algorithm, null, content);
    }

    public byte[] signProfiled(String caller, PolicyEvaluationId policyEvaluationId,
            SigningOperationId signingOperationId, KeyHandle keyHandle, ContentSigningProfile profile, byte[] content) {
        return signBound(caller, policyEvaluationId, signingOperationId, keyHandle, profile.algorithm(),
                profile.revision(), content);
    }

    private byte[] signBound(String authenticatedCallerIdentity, PolicyEvaluationId policyEvaluationId,
            SigningOperationId signingOperationId, KeyHandle keyHandle, ContentSigningAlgorithm algorithm,
            String profileRevision, byte[] content) {
        PolicyEvaluationId exactPolicyEvaluationId =
                Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        String caller = requireCaller(authenticatedCallerIdentity);
        KeyHandle exactKeyHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        return auditedSigning.signContent(
                caller,
                signingOperationId,
                exactKeyHandle,
                algorithm,
                profileRevision,
                content,
                () -> reconcileOrEvaluate(
                        caller,
                        exactPolicyEvaluationId,
                        exactKeyHandle,
                        PolicyOperation.SIGN_CONTENT));
    }

    /**
     * Reconciles an already committed evaluation identity for another typed operation while holding
     * the same protocol lock used by audited signing. It performs no new policy evaluation.
     */
    public void reconcileCommittedEvaluation(
            String authenticatedCallerIdentity,
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            PolicyOperation policyOperation) {
        String caller = requireCaller(authenticatedCallerIdentity);
        PolicyEvaluationId exactEvaluationId =
                Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        KeyHandle exactKeyHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        PolicyOperation exactOperation = Objects.requireNonNull(policyOperation, "policyOperation");
        auditedSigning.runAfterEligibilityWhileProtocolLocked(caller, exactKeyHandle, () -> {
            PolicyDenialEvent committed = policyDenialAudit
                    .findCommitted(exactEvaluationId)
                    .orElseThrow(() -> new IllegalStateException(
                            "No committed policy evaluation exists for reconciliation"));
            replayOrReject(committed, caller, exactKeyHandle, exactOperation);
        });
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

    private static String requireCaller(String caller) {
        if (caller == null || caller.isBlank()) {
            throw new IllegalArgumentException("Authenticated caller identity is required");
        }
        return caller;
    }

    private static final class UnconfiguredPolicyDenialAuditPort
            implements PolicyDenialAuditPort {
        @Override
        public Optional<PolicyDenialEvent> findCommitted(PolicyEvaluationId policyEvaluationId) {
            Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
            return Optional.empty();
        }

        @Override
        public void commitOnce(PolicyDenialEvent event) {
            Objects.requireNonNull(event, "event");
            throw new PolicyDenialAuditCommitFailureException();
        }
    }
}
