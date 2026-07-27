package com.magrathea.trustengine.x509.certificate.revocation;

import java.util.Optional;

/**
 * An OCSP response for a single certificate.
 *
 * @param serialNumber     the serial number of the certificate
 * @param status           the certificate status: good, revoked, or unknown
 * @param revocationReason the revocation reason, present only when status is revoked
 * @param signedBytes      the signed OCSP response bytes
 */
public record OcspResponse(
        String serialNumber,
        CertificateStatus.CertificateStatusValue status,
        Optional<RevocationReason> revocationReason,
        byte[] signedBytes) {
}
