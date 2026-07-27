package com.magrathea.trustengine.x509.certificate.csr;

import java.util.Optional;

/**
 * Repository interface for storing and querying CSRs.
 */
public interface CsrRepository {
    void save(CertificateSigningRequest csr);
    Optional<CertificateSigningRequest> findBySubject(String subject);
}
