package com.magrathea.trustengine.x509.certificate.revocation;

import java.time.Instant;

/**
 * A record of a certificate revocation event.
 *
 * @param serialNumber  the serial number of the revoked certificate
 * @param revocationDate the date/time when the revocation occurred
 * @param reason        the reason for revocation
 */
public record RevocationRecord(
        String serialNumber,
        Instant revocationDate,
        RevocationReason reason) {
}
