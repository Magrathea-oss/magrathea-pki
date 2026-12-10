package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.IssuerContentSigningPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningPolicyPort.Operation;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase.Selection;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlSigningIssuerPort.Issuer;
import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService;
import java.time.Clock;
import java.util.Objects;
import reactor.core.publisher.Mono;

/** Forms issuer-scoped revocation facts and signs the encoded CRL using the selected issuer profile. */
public final class GenerateCrlUseCase implements CrlGenerationPort {
    private final CrlService crlService;
    private final CrlSigningIssuerPort issuers;
    private final SelectIssuerSigningProfileUseCase profiles;
    private final CrlDocumentEncoderPort encoder;
    private final IssuerContentSigningPort signer;
    private final Clock clock;

    public GenerateCrlUseCase(CrlService crlService, CrlSigningIssuerPort issuers,
            SelectIssuerSigningProfileUseCase profiles, CrlDocumentEncoderPort encoder,
            IssuerContentSigningPort signer, Clock clock) {
        this.crlService = Objects.requireNonNull(crlService, "crlService");
        this.issuers = Objects.requireNonNull(issuers, "issuers");
        this.profiles = Objects.requireNonNull(profiles, "profiles");
        this.encoder = Objects.requireNonNull(encoder, "encoder");
        this.signer = Objects.requireNonNull(signer, "signer");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public Mono<GenerateCrlResult> generateCrl(GenerateCrlCommand command) {
        Objects.requireNonNull(command, "command");
        var issuerId = command.issuerCaId();
        return issuers.find(issuerId)
                .switchIfEmpty(Mono.error(() -> new CrlSigningKeyUnavailableException(issuerId)))
                .flatMap(issuer -> profiles.select(issuer.signingKey(), Operation.CRL_SIGNING)
                        .flatMap(selection -> sign(crlService.generateCrlAt(issuerId, command.revocationRecords(),
                                clock.instant()), issuer, selection)))
                .<GenerateCrlResult>map(GenerateCrlResult.Success::new)
                .onErrorResume(CrlSigningKeyUnavailableException.class,
                        ignored -> Mono.just(new GenerateCrlResult.Failure(new CrlError.CaKeyNotFound())))
                .onErrorResume(IssuerSigningProfileException.class, failure -> Mono.just(refused(failure)));
    }

    private static GenerateCrlResult.Failure refused(IssuerSigningProfileException refusal) {
        CrlError reason = refusal.reason() == IssuerSigningProfileException.Reason.KEY_UNAVAILABLE
                ? new CrlError.CaKeyNotFound() : new CrlError.ProfileRejected(refusal.reason());
        return new GenerateCrlResult.Failure(reason);
    }

    private Mono<CrlDocument> sign(Crl facts, Issuer issuer, Selection selection) {
        var suite = selection.profile().suite();
        return encoder.encodeTbs(facts, issuer, suite)
                .flatMap(tbs -> signer.signBound(issuer.signingKey(), tbs.clone(), suite, issuer.subjectPublicKeyInfo())
                        .flatMap(signature -> encoder.encodeSigned(tbs, signature)))
                .map(der -> new CrlDocument(facts, der, selection, issuer.signingKey()));
    }
}
