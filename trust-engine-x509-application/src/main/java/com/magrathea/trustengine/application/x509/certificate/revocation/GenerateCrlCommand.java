package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;

import java.util.List;
import java.util.Objects;

/**
 * Command to generate a Certificate Revocation List (CRL).
 *
 * <p>Traceability: UC-X509-CRL-GENERATION; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-CRL-001.
 *
 * @param caIdentity      the CA issuer identity (subject DN or identifier)
 * @param revocationRecords the list of revocation records to include in the CRL
 */
public record GenerateCrlCommand(
        String caIdentity,
        List<RevocationRecord> revocationRecords) {

    public GenerateCrlCommand {
        Objects.requireNonNull(caIdentity, "caIdentity must not be null");
        Objects.requireNonNull(revocationRecords, "revocationRecords must not be null");
        // Defensive copy — immutable list
        revocationRecords = List.copyOf(revocationRecords);
    }
}
