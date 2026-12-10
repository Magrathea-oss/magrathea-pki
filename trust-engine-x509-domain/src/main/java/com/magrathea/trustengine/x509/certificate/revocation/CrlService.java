package com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/** Domain service for issuer-scoped CRL facts and validity windows. */
public class CrlService {

    /** Validate that the CRL belongs to the expected issuer. */
    public Optional<RevocationError> validateCrlScope(Crl crl, CaId expectedIssuer) {
        Objects.requireNonNull(crl, "crl must not be null");
        Objects.requireNonNull(expectedIssuer, "expectedIssuer must not be null");
        if (!crl.issuerCaId().equals(expectedIssuer)) {
            return Optional.of(new RevocationError.CrlScopeViolation(expectedIssuer, crl.issuerCaId()));
        }
        return Optional.empty();
    }

    /** Generate issuer-scoped CRL facts at the application-supplied instant. */
    public Crl generateCrlAt(CaId issuerCaId, List<RevocationRecord> records, Instant now) {
        Objects.requireNonNull(issuerCaId, "issuerCaId must not be null");
        Objects.requireNonNull(records, "records must not be null");
        Objects.requireNonNull(now, "now must not be null");

        List<CrlEntry> entries = records.stream()
                .filter(record -> record.certificateId().issuer().equals(issuerCaId))
                .map(record -> new CrlEntry(
                        record.certificateId().serial(), record.revocationDate(), record.reason()))
                .toList();

        return new Crl(issuerCaId, now, now.plus(30, ChronoUnit.DAYS), entries);
    }
}
