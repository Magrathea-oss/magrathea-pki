package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.SignOcspResponseUseCase;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import com.magrathea.trustengine.x509.certificate.revocation.OcspService;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import reactor.core.publisher.Mono;

/**
 * Use case that loads issuer-scoped status, decides its meaning, and delegates response encoding.
 *
 * <p>Traceability: UC-X509-OCSP-STATUS; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-OCSP-001.
 */
public final class CheckCertificateStatusUseCase implements OcspResponsePort {

    private final CertificateStatusLookupPort statusLookup;
    private final OcspService ocspService;
    private final SignOcspResponseUseCase responseSigning;
    private final Clock clock;

    public CheckCertificateStatusUseCase(
            CertificateStatusLookupPort statusLookup,
            OcspService ocspService,
            SignOcspResponseUseCase responseSigning,
            Clock clock) {
        this.statusLookup = Objects.requireNonNull(statusLookup, "statusLookup must not be null");
        this.ocspService = Objects.requireNonNull(ocspService, "ocspService must not be null");
        this.responseSigning = Objects.requireNonNull(responseSigning, "responseSigning");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @Override
    public Mono<CheckStatusResult> checkStatus(CheckStatusCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return statusLookup.findByCertificateId(command.certificateId())
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty())
                .flatMap(status -> encodeStatus(command, status));
    }

    private Mono<CheckStatusResult> encodeStatus(CheckStatusCommand command, Optional<CertificateStatus> status) {
        CertificateStatus decision = ocspService.determineStatus(command.certificateId(), status);
        Instant producedAt = clock.instant();
        return responseSigning.sign(decision, producedAt)
                .<CheckStatusResult>map(CheckStatusResult.Success::new)
                .onErrorResume(IssuerSigningProfileException.class,
                        failure -> Mono.just(new CheckStatusResult.Failure(
                                new StatusError.ResponderProfileRejected(failure.reason()))));
    }
}
