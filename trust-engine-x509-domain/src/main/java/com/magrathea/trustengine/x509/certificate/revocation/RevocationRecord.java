package com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import java.time.Instant;
import java.util.Objects;

/**
 * A record of a certificate revocation event.
 *
 * @param certificateId the issuer-scoped identity of the revoked certificate
 * @param revocationDate the date/time when the revocation occurred
 * @param reason        the reason for revocation
 */
public record RevocationRecord(
        CertificateId certificateId,
        Instant revocationDate,
        RevocationReason reason) {

    public RevocationRecord {
        Objects.requireNonNull(certificateId, "certificateId must not be null");
        Objects.requireNonNull(revocationDate, "revocationDate must not be null");
        Objects.requireNonNull(reason, "reason must not be null");
    }
}
