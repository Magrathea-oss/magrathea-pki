package com.magrathea.trustengine.x509.certificate.revocation;

import java.time.Instant;
import java.util.List;

/**
 * A Certificate Revocation List (CRL).
 *
 * @param issuer    the CA issuer name
 * @param thisUpdate the date/time when this CRL was generated
 * @param nextUpdate the date/time for the next CRL update
 * @param entries   the list of revoked certificate entries
 * @param signature the signed CRL bytes
 */
public record Crl(
        String issuer,
        Instant thisUpdate,
        Instant nextUpdate,
        List<CrlEntry> entries,
        byte[] signature) {
}
