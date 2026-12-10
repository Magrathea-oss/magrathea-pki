package com.magrathea.trustengine.infrastructure.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlDocumentEncoderPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlSigningIssuerPort.Issuer;
import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import java.util.Objects;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

/** Bouncy Castle adapter for the RFC 5280 CRL wire format. */
public final class BouncyCastleCrlDocumentEncoderAdapter implements CrlDocumentEncoderPort {
    private final Scheduler encoderWorker;

    public BouncyCastleCrlDocumentEncoderAdapter(Scheduler encoderWorker) {
        this.encoderWorker = Objects.requireNonNull(encoderWorker, "encoderWorker");
    }

    @Override
    public Mono<byte[]> encodeTbs(Crl facts, Issuer issuer, IssuerSignatureSuite suite) {
        return Mono.fromCallable(() -> BouncyCastleCrlDerEncoder.encodeTbs(facts, issuer, suite))
                .subscribeOn(encoderWorker);
    }

    @Override
    public Mono<byte[]> encodeSigned(byte[] tbsDer, byte[] signature) {
        return Mono.fromCallable(() -> BouncyCastleCrlDerEncoder.encodeSigned(tbsDer, signature))
                .subscribeOn(encoderWorker);
    }
}
