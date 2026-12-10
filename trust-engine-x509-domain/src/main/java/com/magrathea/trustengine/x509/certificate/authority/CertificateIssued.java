package com.magrathea.trustengine.x509.certificate.authority;

import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.ca.authority.CaKeyGenerationId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;
import java.util.Objects;

public record CertificateIssued(
        CertificateId certificateId,
        CaId caId,
        CaKeyGenerationId caKeyGenerationId,
        CertificateProfileId profileId,
        Instant issuedAt,
        Instant timestamp) implements CertificateEvent {

    public CertificateIssued {
        Objects.requireNonNull(certificateId, "certificateId must not be null");
        Objects.requireNonNull(caId, "caId must not be null");
        if (!certificateId.issuer().equals(caId)) {
            throw new IllegalArgumentException("certificateId issuer must match caId");
        }
        Objects.requireNonNull(caKeyGenerationId, "caKeyGenerationId must not be null");
        Objects.requireNonNull(profileId, "profileId must not be null");
        Objects.requireNonNull(issuedAt, "issuedAt must not be null");
        Objects.requireNonNull(timestamp, "timestamp must not be null");
    }
}
