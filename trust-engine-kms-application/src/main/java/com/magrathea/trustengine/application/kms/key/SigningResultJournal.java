package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;

/**
 * Durable exact-result boundary for one audited signing operation.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-010;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public interface SigningResultJournal {
    void commit(SigningRequestBinding binding, SigningTerminalResult result);

    SigningTerminalResult committedResult(SigningRequestBinding binding);
}
