package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.util.Optional;

/**
 * Durable exact-result boundary for one audited signing operation.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-009 through REQ-KMS-KEY-AUDIT-011,
 * REQ-KMS-KEY-AUDIT-015, REQ-KMS-KEY-AUDIT-016;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public interface SigningResultJournal {
    /** Durably reserves one operation and its maximum bounded terminal-result capacity. */
    void reserve(SigningRequestBinding binding);

    /** Durably reserves an audited operation and returns its complete-frame commitment. */
    String reserveAudited(SigningRequestBinding binding);

    void commit(SigningRequestBinding binding, SigningTerminalResult result);

    /**
     * Durably commits an exact result linked to intent and returns its complete-frame commitment.
     */
    String commitAudited(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment);

    /** Finds and authenticates an exact durable reservation without changing the journal. */
    Optional<CommittedSigningReservation> findCommittedReservation(SigningRequestBinding binding);

    /**
     * Finds the exact versioned key identifier retained for an occupied operation identity.
     *
     * <p>This structural lookup does not decrypt a result or establish replay eligibility. It lets
     * the application request the historical request-binding key before authenticated replay.</p>
     */
    Optional<String> retainedKeyIdentifier(SigningOperationId operationId);

    /** Finds a complete authenticated binding and terminal result without changing the journal. */
    Optional<CommittedSigningOperation> findCommittedOperation(SigningOperationId operationId);

    /** Finds a complete successful-protocol record with all three cross-store commitments. */
    Optional<CommittedAuditedSigningOperation> findCommittedAuditedOperation(
            SigningOperationId operationId);

    SigningTerminalResult committedResult(SigningRequestBinding binding);
}
