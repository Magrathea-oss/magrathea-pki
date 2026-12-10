package com.magrathea.trustengine.x509.certificate.revocation;

import java.math.BigInteger;
import java.time.Instant;
import java.util.Objects;

/**
 * A single entry in a Certificate Revocation List (CRL).
 *
 * @param serialNumber   the serial number of the revoked certificate
 * @param revocationDate the date/time when the revocation occurred
 * @param reasonCode     the reason for revocation
 */
public record CrlEntry(
        BigInteger serialNumber,
        Instant revocationDate,
        RevocationReason reasonCode) {

    public CrlEntry {
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");
        Objects.requireNonNull(revocationDate, "revocationDate must not be null");
        Objects.requireNonNull(reasonCode, "reasonCode must not be null");
    }
}
