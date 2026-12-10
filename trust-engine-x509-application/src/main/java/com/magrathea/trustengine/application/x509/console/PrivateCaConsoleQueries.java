package com.magrathea.trustengine.application.x509.console;

import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import reactor.core.publisher.Mono;

/** Read-only application contract for committed certificate state and audit evidence. */
public interface PrivateCaConsoleQueries {
    int PAGE_SIZE = 25;

    Mono<Page<Certificate>> certificates(long through);

    Mono<Page<AuditEntry>> audit(long through);

    record Page<T>(List<T> entries, OptionalLong next) {
        public Page {
            entries = List.copyOf(entries);
        }
    }

    record Certificate(CertificateId id, CertificateProfileId profile, String subject, Instant validFrom,
            Instant validUntil, Optional<Revocation> revocation) {}

    record Revocation(RevocationReason reason, Instant at) {}

    record AuditEntry(CertificateId id, Operation operation, String actor, Instant at) {}

    enum Operation { ISSUED, REVOKED }
}
