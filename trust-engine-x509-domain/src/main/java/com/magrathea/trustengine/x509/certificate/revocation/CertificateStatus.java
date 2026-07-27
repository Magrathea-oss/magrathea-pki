package com.magrathea.trustengine.x509.certificate.revocation;

import java.util.Optional;

/**
 * The status of a certificate for OCSP response purposes.
 *
 * @param serialNumber     the certificate serial number
 * @param status           the certificate status: good, revoked, or unknown
 * @param revocationReason the revocation reason, present only when status is revoked
 */
public record CertificateStatus(
        String serialNumber,
        CertificateStatusValue status,
        Optional<RevocationReason> revocationReason) {

    public enum CertificateStatusValue {
        GOOD,
        REVOKED,
        UNKNOWN
    }
}
