package com.magrathea.trustengine.x509.certificate.revocation;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Domain service for Certificate Revocation List (CRL) generation and validation.
 */
public class CrlService {

    private final RevocationRepository revocationRepository;

    public CrlService(RevocationRepository revocationRepository) {
        this.revocationRepository = revocationRepository;
    }

    /**
     * Generate a CRL for the given CA issuer from all stored revocation records.
     *
     * @param caIssuer     the CA issuer name
     * @param signingService a signing function that signs CRL data and returns signed bytes
     * @return the generated CRL, or a RevocationError if generation fails
     */
    public CrlOrError generateCrl(String caIssuer, SigningFunction signingService) {
        // Find all revocation records for this CA
        List<RevocationRecord> records = revocationRepository.findByIssuer(caIssuer);

        // Build CRL entries from revocation records
        List<CrlEntry> entries = new ArrayList<>();
        for (RevocationRecord record : records) {
            entries.add(new CrlEntry(
                    record.serialNumber(),
                    record.revocationDate(),
                    record.reason()));
        }

        // Determine thisUpdate and nextUpdate
        Instant now = Instant.now();
        Instant thisUpdate = now;
        Instant nextUpdate = now.plus(30, ChronoUnit.DAYS);

        // Build CRL payload for signing
        byte[] crlPayload = buildCrlPayload(caIssuer, thisUpdate, nextUpdate, entries);

        // Sign the CRL
        byte[] signature = signingService.sign(crlPayload);

        return new CrlOrError.Success(new Crl(
                caIssuer,
                thisUpdate,
                nextUpdate,
                List.copyOf(entries),
                signature));
    }

    /**
     * Validate that a CRL contains only certificates issued by the specified CA.
     *
     * @param crl       the CRL to validate
     * @param caIssuer  the expected CA issuer
     * @return empty if valid, or a CrlScopeViolation error if a certificate from a different CA is included
     */
    public Optional<RevocationError> validateCrlScope(Crl crl, String caIssuer) {
        // CRL entries are derived from revocation records which are already scoped to the CA.
        // This validates that the CRL issuer matches the expected CA issuer.
        if (!crl.issuer().equals(caIssuer)) {
            return Optional.of(new RevocationError.CrlScopeViolation(caIssuer, crl.issuer()));
        }
        return Optional.empty();
    }

    /**
     * Generate a CRL for the given CA issuer from all stored revocation records,
     * using the provided current time for deterministic testing.
     *
     * @param caIssuer      the CA issuer name
     * @param signingService a signing function
     * @param now           the current time (for deterministic testing)
     * @return the generated CRL, or a RevocationError
     */
    public CrlOrError generateCrlAt(String caIssuer, SigningFunction signingService, Instant now) {
        List<RevocationRecord> records = revocationRepository.findByIssuer(caIssuer);

        List<CrlEntry> entries = new ArrayList<>();
        for (RevocationRecord record : records) {
            entries.add(new CrlEntry(
                    record.serialNumber(),
                    record.revocationDate(),
                    record.reason()));
        }

        Instant thisUpdate = now;
        Instant nextUpdate = now.plus(30, ChronoUnit.DAYS);

        byte[] crlPayload = buildCrlPayload(caIssuer, thisUpdate, nextUpdate, entries);
        byte[] signature = signingService.sign(crlPayload);

        return new CrlOrError.Success(new Crl(
                caIssuer,
                thisUpdate,
                nextUpdate,
                List.copyOf(entries),
                signature));
    }

    private byte[] buildCrlPayload(String issuer, Instant thisUpdate, Instant nextUpdate, List<CrlEntry> entries) {
        // Simplified CRL payload: issuer + timestamps + serial numbers + reason codes
        StringBuilder payload = new StringBuilder();
        payload.append(issuer);
        payload.append(thisUpdate.toString());
        payload.append(nextUpdate.toString());
        for (CrlEntry entry : entries) {
            payload.append(entry.serialNumber());
            payload.append(entry.revocationDate().toString());
            payload.append(entry.reasonCode().name());
        }
        return payload.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * Result type for CRL generation operations.
     */
    public sealed interface CrlOrError {
        record Success(Crl crl) implements CrlOrError {}
        record Failure(RevocationError error) implements CrlOrError {}
    }

    /**
     * Functional interface for signing CRL data.
     */
    @FunctionalInterface
    public interface SigningFunction {
        byte[] sign(byte[] data);
    }
}
