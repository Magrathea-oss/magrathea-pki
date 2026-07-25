package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditPort;
/**
 * Commits denial evidence before releasing the stable application denial result.
 *
 * <p>This coordinator does not authenticate callers, persist policy, invoke a cryptographic
 * provider, or integrate configured denial into signing. Those boundaries remain outside this
 * isolated audit slice.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-004; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class CommitPolicyDenialUseCase {
    public static final String DENIAL_RESULT = "KEY_POLICY_DENIED";

    private final PolicyDenialAuditPort auditPort;

    public CommitPolicyDenialUseCase(PolicyDenialAuditPort auditPort) {
        this.auditPort = Objects.requireNonNull(auditPort, "auditPort");
    }

    /** Returns the denial result only after the exact event is durably committed. */
    public String commitAndReturnDenial(PolicyDenialEvent event) {
        auditPort.commitOnce(Objects.requireNonNull(event, "event"));
        return DENIAL_RESULT;
    }
}
