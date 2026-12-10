package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspResponderCredentialPort.Credential;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspSigningProfile.CertificateIdDigest;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import java.time.Instant;
import reactor.core.publisher.Mono;

/** Validates delegated credentials and encodes the exact unsigned and signed RFC 6960 documents. */
public interface OcspResponseEncoderPort {
    Mono<UnsignedResponse> encodeTbs(CertificateStatus status, Instant producedAt, Credential credential,
            CertificateIdDigest digest);

    Mono<byte[]> encodeSigned(byte[] tbsDer, byte[] signature, Credential credential, IssuerSignatureSuite suite);

    record UnsignedResponse(byte[] tbsDer, byte[] responderPublicKeyInfo) {
        public UnsignedResponse {
            tbsDer = tbsDer.clone();
            responderPublicKeyInfo = responderPublicKeyInfo.clone();
        }

        @Override
        public byte[] tbsDer() {
            return tbsDer.clone();
        }

        @Override
        public byte[] responderPublicKeyInfo() {
            return responderPublicKeyInfo.clone();
        }
    }
}
