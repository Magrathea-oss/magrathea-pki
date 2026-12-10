package com.magrathea.trustengine.infrastructure.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.revocation.OcspResponseEncoderPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspResponderCredentialPort.Credential;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspSigningProfile.CertificateIdDigest;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import java.time.Instant;
import java.util.Objects;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

/** Infrastructure adapter for validating delegated responder certificates and encoding OCSP DER. */
public final class BouncyCastleOcspResponseEncoderAdapter implements OcspResponseEncoderPort {
    private final Scheduler encoderWorker;

    public BouncyCastleOcspResponseEncoderAdapter(Scheduler encoderWorker) {
        this.encoderWorker = Objects.requireNonNull(encoderWorker, "encoderWorker");
    }

    @Override
    public Mono<UnsignedResponse> encodeTbs(CertificateStatus status, Instant producedAt, Credential credential,
            CertificateIdDigest digest) {
        return Mono.fromCallable(() -> BouncyCastleOcspResponseCodec.encodeTbs(status, producedAt, credential, digest))
                .subscribeOn(encoderWorker);
    }

    @Override
    public Mono<byte[]> encodeSigned(byte[] tbsDer, byte[] signature, Credential credential, IssuerSignatureSuite suite) {
        return Mono.fromCallable(() -> BouncyCastleOcspResponseCodec.encodeSigned(tbsDer, signature, credential, suite))
                .subscribeOn(encoderWorker);
    }
}
