package com.magrathea.trustengine.application.x509.certificate.revocation.ocsp;

import com.magrathea.trustengine.application.x509.certificate.issuance.IssuerContentSigningPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningPolicyPort.Operation;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException.Reason;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.OcspResponseDocument;
import com.magrathea.trustengine.application.x509.certificate.revocation.OcspResponseEncoderPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspResponderCredentialPort.Credential;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import java.time.Instant;
import java.util.Objects;
import reactor.core.publisher.Mono;

/** Selects and authorizes the cryptography for the issuer's delegated OCSP responder. */
public final class SignOcspResponseUseCase {
    private final OcspResponderCredentialPort credentials;
    private final OcspSigningProfiles profiles;
    private final SelectIssuerSigningProfileUseCase issuerSigning;
    private final OcspResponseEncoderPort encoder;
    private final IssuerContentSigningPort signer;

    public SignOcspResponseUseCase(OcspResponderCredentialPort credentials, OcspSigningProfiles profiles,
            SelectIssuerSigningProfileUseCase issuerSigning, OcspResponseEncoderPort encoder,
            IssuerContentSigningPort signer) {
        this.credentials = Objects.requireNonNull(credentials, "credentials");
        this.profiles = Objects.requireNonNull(profiles, "profiles");
        this.issuerSigning = Objects.requireNonNull(issuerSigning, "issuerSigning");
        this.encoder = Objects.requireNonNull(encoder, "encoder");
        this.signer = Objects.requireNonNull(signer, "signer");
    }

    public Mono<OcspResponseDocument> sign(CertificateStatus status, Instant producedAt) {
        return credentials.findFor(status.certificateId().issuer())
                .switchIfEmpty(Mono.error(() -> new IssuerSigningProfileException(Reason.KEY_UNAVAILABLE)))
                .flatMap(credential -> profiles.findFor(credential.signingKey())
                        .switchIfEmpty(Mono.error(() -> new IssuerSigningProfileException(Reason.MISSING_PROFILE)))
                        .flatMap(profile -> sign(status, producedAt, credential, profile)));
    }

    private Mono<OcspResponseDocument> sign(CertificateStatus status, Instant producedAt, Credential credential,
            OcspSigningProfile profile) {
        return issuerSigning.authorize(credential.signingKey(), Operation.OCSP_RESPONSE, profile.signingProfile())
                .flatMap(selection -> {
                    var suite = selection.profile().suite();
                    return encoder.encodeTbs(status, producedAt, credential, profile.certificateIdDigest())
                            .flatMap(unsigned -> signer.signBound(credential.signingKey(), unsigned.tbsDer(), suite,
                                    unsigned.responderPublicKeyInfo()).flatMap(signature ->
                                            encoder.encodeSigned(unsigned.tbsDer(), signature, credential, suite)))
                            .map(der -> new OcspResponseDocument(status, producedAt, der, selection));
                });
    }
}
