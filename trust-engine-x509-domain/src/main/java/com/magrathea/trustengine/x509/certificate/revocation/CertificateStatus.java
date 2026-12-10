package com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * The status of one issuer-scoped certificate for OCSP decisions.
 *
 * @param certificateId the issuer and numeric serial identity
 * @param status the certificate status: good, revoked, or unknown
 * @param revocationReason the revocation reason, present only when status is revoked
 * @param revocationTime the time of revocation, present only when status is revoked
 */
public record CertificateStatus(
        CertificateId certificateId,
        CertificateStatusValue status,
        Optional<RevocationReason> revocationReason,
        Optional<Instant> revocationTime) {

    public CertificateStatus {
        Objects.requireNonNull(certificateId, "certificateId must not be null");
        Objects.requireNonNull(status, "status must not be null");
        Objects.requireNonNull(revocationReason, "revocationReason must not be null");
        Objects.requireNonNull(revocationTime, "revocationTime must not be null");
        if (status != CertificateStatusValue.REVOKED && revocationReason.isPresent()) {
            throw new IllegalArgumentException("revocationReason must be present only for revoked status");
        }
        if ((status == CertificateStatusValue.REVOKED) != revocationTime.isPresent()) {
            throw new IllegalArgumentException("revocationTime must be present only for revoked status");
        }
    }

    public enum CertificateStatusValue {
        GOOD,
        REVOKED,
        UNKNOWN
    }
}
