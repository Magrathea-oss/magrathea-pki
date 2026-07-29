package com.magrathea.trustengine.infrastructure.x509.certificate.csr.inmemory;

import com.magrathea.trustengine.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.x509.certificate.csr.CsrRepository;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * In-memory implementation of {@link CsrRepository}.
 *
 * <p>Stores CSRs in a flat map indexed by subject DN. This adapter is suitable
 * for testing, development, and single-node deployments where persistent
 * storage is not required.
 *
 * <p>Traceability: UC-X509-CSR-HANDLING; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-PARSE-001.
 */
public final class InMemoryCsrRepository implements CsrRepository {

    private final Map<String, CertificateSigningRequest> subjectIndex = new HashMap<>();

    @Override
    public void save(CertificateSigningRequest csr) {
        Objects.requireNonNull(csr, "csr must not be null");
        subjectIndex.put(csr.subject(), csr);
    }

    @Override
    public Optional<CertificateSigningRequest> findBySubject(String subject) {
        Objects.requireNonNull(subject, "subject must not be null");
        return Optional.ofNullable(subjectIndex.get(subject));
    }
}
