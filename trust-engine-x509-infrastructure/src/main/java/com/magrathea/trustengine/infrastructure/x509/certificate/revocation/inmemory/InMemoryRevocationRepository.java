package com.magrathea.trustengine.infrastructure.x509.certificate.revocation.inmemory;

import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRepository;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * In-memory implementation of {@link RevocationRepository}.
 *
 * <p>Stores revocation records in a flat list indexed by serial number. The
 * {@code findByIssuer} method returns all stored records because the domain
 * {@link RevocationRecord} carries no issuer field — the caller is responsible
 * for scoping queries to the appropriate CA context.
 *
 * <p>This adapter is suitable for testing, development, and single-node
 * deployments where persistence is not required.
 *
 * <p>Traceability: UC-X509-CRL-GENERATION, UC-X509-OCSP-STATUS; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-CRL-001, REQ-X509-REVOCATION-OCSP-001.
 */
public final class InMemoryRevocationRepository implements RevocationRepository {

    private final Map<String, RevocationRecord> serialIndex = new HashMap<>();
    private final Map<String, Set<String>> issuerSerials = new HashMap<>();

    @Override
    public void store(RevocationRecord record) {
        Objects.requireNonNull(record, "record must not be null");
        serialIndex.put(record.serialNumber(), record);
    }

    /**
     * Register a serial number as belonging to a specific CA issuer.
     * Used by acceptance tests to scope CRL generation correctly.
     */
    public void registerIssuer(String serialNumber, String caIssuer) {
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");
        Objects.requireNonNull(caIssuer, "caIssuer must not be null");
        issuerSerials.computeIfAbsent(caIssuer, k -> new HashSet<>()).add(serialNumber);
    }

    @Override
    public List<RevocationRecord> findByIssuer(String caIssuer) {
        Objects.requireNonNull(caIssuer, "caIssuer must not be null");
        Set<String> serials = issuerSerials.getOrDefault(caIssuer, Collections.emptySet());
        return serialIndex.values().stream()
                .filter(r -> serials.contains(r.serialNumber()))
                .collect(Collectors.toList());
    }

    @Override
    public Optional<RevocationRecord> findBySerialNumber(String serialNumber) {
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");
        return Optional.ofNullable(serialIndex.get(serialNumber));
}
}
