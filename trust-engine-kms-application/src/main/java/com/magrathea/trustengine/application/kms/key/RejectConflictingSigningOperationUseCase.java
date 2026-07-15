package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestBindingRelation;
import java.util.Objects;

/**
 * Rejects a reused signing operation identity when its durable request binding differs.
 *
 * <p>This narrow use case performs no reservation, audit append, provider call, result replay, or
 * successful signing coordination.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-009;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RejectConflictingSigningOperationUseCase {
    private final SigningResultJournal journal;

    public RejectConflictingSigningOperationUseCase(SigningResultJournal journal) {
        this.journal = Objects.requireNonNull(journal, "journal");
    }

    public void rejectConflict(SigningRequestBinding requestedBinding) {
        SigningRequestBinding requested = Objects.requireNonNull(requestedBinding, "requestedBinding");
        journal.findCommittedOperation(requested.operationId()).ifPresent(committed -> {
            if (committed.binding().relationTo(requested)
                    == SigningRequestBindingRelation.OPERATION_ID_CONFLICT) {
                throw new SigningOperationIdConflictException();
            }
        });
    }
}
