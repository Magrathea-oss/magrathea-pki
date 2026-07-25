package com.magrathea.trustengine.application.kms.signing;

/**
 * Exclusive local lease covering one complete audited-signing or recovery protocol.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-012, ADR-0011; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
@FunctionalInterface
public interface AuditedSigningProtocolLock {
    /** Acquires the exclusive lease without waiting or throws a stable unavailable error. */
    Lease acquire();

    /** One exclusive protocol lease. Closing it releases local ownership. */
    @FunctionalInterface
    interface Lease extends AutoCloseable {
        @Override
        void close();
    }
}
