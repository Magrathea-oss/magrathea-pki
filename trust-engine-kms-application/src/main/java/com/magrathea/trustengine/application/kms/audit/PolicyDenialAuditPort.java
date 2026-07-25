package com.magrathea.trustengine.application.kms.audit;

import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import java.util.Optional;
/**
 * Durable application boundary for one canonical policy-denial event.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-004; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public interface PolicyDenialAuditPort {
    /** Reads the exact marker-committed event for an identity without mutating durable state. */
    Optional<PolicyDenialEvent> findCommitted(PolicyEvaluationId policyEvaluationId);

    /** Commits the event once, treating an exact replay as an idempotent no-op. */
    void commitOnce(PolicyDenialEvent event);
}
