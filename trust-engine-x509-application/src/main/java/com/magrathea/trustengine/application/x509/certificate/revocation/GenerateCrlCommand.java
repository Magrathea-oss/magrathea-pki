package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;

import java.util.List;
import java.util.Objects;

/**
 * Command to generate a Certificate Revocation List (CRL).
 *
 * <p>Traceability: UC-X509-CERT-REVOCATION; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * [[UC-X509-CERT-REVOCATION]] and [[REQ-X509-CERT-REVOCATION-001]] through
 * [[REQ-X509-CERT-REVOCATION-005]], [[REQ-X509-CERT-REVOCATION-009]].
 *
 * @param issuerCaId the stable CA identity used to scope revocation records
 * @param revocationRecords the list of issuer-scoped revocation records
 */
public record GenerateCrlCommand(CaId issuerCaId, List<RevocationRecord> revocationRecords) {

    public GenerateCrlCommand {
        Objects.requireNonNull(issuerCaId, "issuerCaId must not be null");
        Objects.requireNonNull(revocationRecords, "revocationRecords must not be null");
        // Defensive copy — immutable list
        revocationRecords = List.copyOf(revocationRecords);
    }
}
