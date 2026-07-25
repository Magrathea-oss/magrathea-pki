package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
/**
 * Trusted application authorization boundary for audited content signing.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-002; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
@FunctionalInterface
public interface AuditedSigningAuthorizationPort {
    void authorize(String authenticatedCallerIdentity, KeyHandle keyHandle);
}
