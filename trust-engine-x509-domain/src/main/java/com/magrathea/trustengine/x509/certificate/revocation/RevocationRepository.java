package com.magrathea.trustengine.x509.certificate.revocation;

import java.util.List;
import java.util.Optional;

/**
 * Repository interface for storing and querying revocation records.
 */
public interface RevocationRepository {

    /**
     * Store a revocation record.
     */
    void store(RevocationRecord record);

    /**
     * Find all revocation records for certificates issued by a given CA.
     */
    List<RevocationRecord> findByIssuer(String caIssuer);

    /**
     * Find a revocation record by certificate serial number.
     */
    Optional<RevocationRecord> findBySerialNumber(String serialNumber);
}
