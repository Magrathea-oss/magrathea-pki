package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import java.util.Objects;

/**
 * Reserves durable journal capacity before audited content-signing admission may continue.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-011;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class ReserveAuditedSignContentAdmissionUseCase {
    private final SigningResultJournal journal;

    public ReserveAuditedSignContentAdmissionUseCase(SigningResultJournal journal) {
        this.journal = Objects.requireNonNull(journal, "journal");
    }

    public void reserve(SigningRequestBinding binding) {
        journal.reserve(Objects.requireNonNull(binding, "binding"));
    }
}
