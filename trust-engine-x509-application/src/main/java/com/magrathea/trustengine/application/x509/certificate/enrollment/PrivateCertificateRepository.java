package com.magrathea.trustengine.application.x509.certificate.enrollment;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import java.util.List;
import java.util.Optional;
import reactor.core.publisher.Mono;

/** Current-state repository for committed leaves and their issuer-scoped revocation facts. */
public interface PrivateCertificateRepository {
    default Mono<RegisteredCertificate> register(RegisteredCertificate certificate) {
        return register(certificate, Optional.empty());
    }

    Mono<RegisteredCertificate> register(RegisteredCertificate certificate, Optional<CertificateOperationAudit> audit);

    Mono<RegisteredCertificate> find(CertificateId id);

    /** Commits the first revocation or returns that exact fact on a same-reason retry. */
    default Mono<RevocationRecord> revoke(RevocationRecord revocation) {
        return revoke(revocation, Optional.empty());
    }

    Mono<RevocationRecord> revoke(RevocationRecord revocation, Optional<CertificateOperationAudit> audit);

    /** Reads one issuer's revocations and fails when the complete set exceeds the supplied bound. */
    Mono<List<RevocationRecord>> revocations(CaId issuer, int limit);
}
