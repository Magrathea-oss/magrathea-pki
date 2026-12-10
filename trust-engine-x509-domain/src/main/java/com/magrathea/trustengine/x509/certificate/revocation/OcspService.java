package com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/** Domain decision service for the current status of one certificate identity. */
public final class OcspService {

    public CertificateStatus determineStatus(
            CertificateId certificateId,
            Optional<CertificateStatus> status) {
        Objects.requireNonNull(certificateId, "certificateId must not be null");
        Objects.requireNonNull(status, "status must not be null");
        if (status.isPresent() && !status.get().certificateId().equals(certificateId)) {
            throw new IllegalArgumentException("certificate status identity must match the query");
        }
        CertificateStatus.CertificateStatusValue value = status
                .map(CertificateStatus::status)
                .orElse(CertificateStatus.CertificateStatusValue.UNKNOWN);
        Optional<RevocationReason> reason = value == CertificateStatus.CertificateStatusValue.REVOKED
                ? status.flatMap(CertificateStatus::revocationReason)
                : Optional.empty();
        Optional<Instant> revocationTime = value == CertificateStatus.CertificateStatusValue.REVOKED
                ? status.flatMap(CertificateStatus::revocationTime)
                : Optional.empty();
        return new CertificateStatus(certificateId, value, reason, revocationTime);
    }
}
