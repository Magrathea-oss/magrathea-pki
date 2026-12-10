package com.magrathea.trustengine.application.x509.certificate.enrollment;

import com.magrathea.trustengine.application.x509.ca.authority.PrivateAuthorityRepository;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateException.Reason;
import com.magrathea.trustengine.application.x509.certificate.issuance.IssuerContentSigningPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlDocumentEncoderPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlSigningIssuerPort.Issuer;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlCommand;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlResult;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlUseCase;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import reactor.core.publisher.Mono;

/** Reads the registered chain and serves revocation evidence for the staged private hierarchy. */
public final class PrivateCertificateLifecycle {
    private final PrivateAuthorityRepository authorities;
    private final PrivateCertificateRepository certificates;
    private final GenerateCrlUseCase crls;
    private final Clock clock;
    private final int maxCrlEntries;

    public PrivateCertificateLifecycle(PrivateAuthorityRepository authorities, PrivateCertificateRepository certificates,
            SelectIssuerSigningProfileUseCase profiles, CrlDocumentEncoderPort encoder, IssuerContentSigningPort signer,
            Clock clock, int maxCrlEntries) {
        if (maxCrlEntries < 1) throw new IllegalArgumentException("CRL entry bound must be positive");
        this.authorities = authorities;
        this.certificates = certificates;
        this.clock = clock;
        this.maxCrlEntries = maxCrlEntries;
        crls = new GenerateCrlUseCase(new CrlService(),
                id -> authorities.find(id).filter(authority -> authority.activeAt(clock.instant()))
                        .map(authority -> new Issuer(authority.subject(), authority.signingKey(), authority.publicKeyInfo())),
                profiles, encoder, signer, clock);
    }

    public Mono<List<byte[]>> chain(CertificateId id) {
        return certificates.find(id)
                .switchIfEmpty(Mono.error(() -> new PrivateCertificateException(Reason.CERTIFICATE_NOT_FOUND)))
                .flatMap(leaf -> authorities.find(id.issuer())
                        .filter(issuer -> issuer.authority().parentCaId() != null)
                        .flatMap(issuer -> authorities.find(issuer.authority().parentCaId())
                                .filter(root -> root.authority().parentCaId() == null)
                                .map(root -> List.of(leaf.certificateDer(), issuer.certificateDer(), root.certificateDer())))
                        .switchIfEmpty(Mono.error(() -> new PrivateCertificateException(Reason.ISSUER_UNAVAILABLE))));
    }

    public Mono<RevocationRecord> revoke(CertificateId id, RevocationReason reason) {
        return revoke(id, reason, Optional.empty());
    }

    public Mono<RevocationRecord> revoke(CertificateId id, RevocationReason reason, String authenticatedActor) {
        return revoke(id, reason, Optional.of(authenticatedActor));
    }

    private Mono<RevocationRecord> revoke(CertificateId id, RevocationReason reason, Optional<String> actor) {
        if (reason == RevocationReason.REMOVE_FROM_CRL) {
            return Mono.error(new PrivateCertificateException(Reason.INVALID_REVOCATION_REASON));
        }
        return Mono.defer(() -> {
            var when = clock.instant().truncatedTo(ChronoUnit.SECONDS);
            return certificates.revoke(new RevocationRecord(id, when, reason),
                    actor.map(name -> new CertificateOperationAudit(name, when)));
        });
    }

    public Mono<GenerateCrlResult> crl(CaId issuer) {
        return certificates.revocations(issuer, maxCrlEntries)
                .flatMap(records -> crls.generateCrl(new GenerateCrlCommand(issuer, records)));
    }
}
