package com.magrathea.trustengine.x509.certificate.revocation;

import java.time.Instant;

/**
 * A single entry in a Certificate Revocation List (CRL).
 *
 * @param serialNumber   the serial number of the revoked certificate
 * @param revocationDate the date/time when the revocation occurred
 * @param reasonCode     the reason for revocation
 */
public record CrlEntry(
        String serialNumber,
        Instant revocationDate,
        RevocationReason reasonCode) {
}
