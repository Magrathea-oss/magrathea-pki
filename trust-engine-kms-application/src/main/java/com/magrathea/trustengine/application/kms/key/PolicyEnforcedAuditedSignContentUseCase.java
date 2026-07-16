package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyDecision;
import com.magrathea.trustengine.kms.policy.PolicyDecisionEffect;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyEvaluator;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.util.Objects;

/**
 * Applies configured-policy admission to a new audited {@code signContent} operation.
 *
 * <p>The caller-supplied {@link PolicyEvaluationId} remains nominally distinct from the ADR 0011
 * {@link SigningOperationId}. After authorization, lifecycle, and intrinsic-usage admission, this
 * use case reads one immutable active snapshot and evaluates {@link PolicyOperation#SIGN_CONTENT}
 * before any new journal reservation. Exact ADR 0011 terminal replay is resolved first and does
 * not consult current policy. The pre-existing {@link AuditedSignContentUseCase#signContent(String,
 * SigningOperationId, KeyHandle, ContentSigningAlgorithm, byte[])} entry point deliberately
 * remains the bounded compatibility path for callers that have not configured key policy; it does
 * not claim configured-policy enforcement.</p>
 *
 * <p>This slice admits only an explicit ALLOW. Stable denial results, denial audit, snapshot
 * unavailable/invalid mapping, and policy administration are outside this use case.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-POLICY-001; {@code
 * features/kms/key-policy.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class PolicyEnforcedAuditedSignContentUseCase {
    private final AuditedSignContentUseCase auditedSigning;
    private final ActivePolicySnapshotPort activePolicySnapshot;
    private final PolicyEvaluator policyEvaluator;

    public PolicyEnforcedAuditedSignContentUseCase(
            AuditedSignContentUseCase auditedSigning,
            ActivePolicySnapshotPort activePolicySnapshot) {
        this.auditedSigning = Objects.requireNonNull(auditedSigning, "auditedSigning");
        this.activePolicySnapshot =
                Objects.requireNonNull(activePolicySnapshot, "activePolicySnapshot");
        this.policyEvaluator = new PolicyEvaluator();
    }

    public byte[] signContent(
            String authenticatedCallerIdentity,
            PolicyEvaluationId policyEvaluationId,
            SigningOperationId signingOperationId,
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content) {
        PolicyEvaluationId exactPolicyEvaluationId =
                Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        return auditedSigning.signContent(
                authenticatedCallerIdentity,
                signingOperationId,
                keyHandle,
                algorithm,
                content,
                () -> requireExplicitAllow(exactPolicyEvaluationId));
    }

    private void requireExplicitAllow(PolicyEvaluationId policyEvaluationId) {
        Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        PolicySnapshot pinnedSnapshot = Objects.requireNonNull(
                activePolicySnapshot.readActiveSnapshot(), "activePolicySnapshot");
        PolicyDecision decision =
                policyEvaluator.evaluate(pinnedSnapshot, PolicyOperation.SIGN_CONTENT);
        if (decision.effect() != PolicyDecisionEffect.ALLOW) {
            throw new IllegalStateException(
                    "Configured policy did not explicitly allow SIGN_CONTENT");
        }
    }
}
