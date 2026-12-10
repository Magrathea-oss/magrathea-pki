package com.magrathea.trustengine.apiadapter.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** In-memory revocation fixture for acceptance tests; not a production persistence adapter. */
final class InMemoryRevocationRepository {

    private final Map<CertificateId, RevocationRecord> revocations = new HashMap<>();

    void store(RevocationRecord record) {
        Objects.requireNonNull(record, "record must not be null");
        revocations.put(record.certificateId(), record);
    }

    List<RevocationRecord> findByIssuer(CaId issuerCaId) {
        Objects.requireNonNull(issuerCaId, "issuerCaId must not be null");
        return revocations.values().stream()
                .filter(record -> record.certificateId().issuer().equals(issuerCaId))
                .toList();
    }
}
