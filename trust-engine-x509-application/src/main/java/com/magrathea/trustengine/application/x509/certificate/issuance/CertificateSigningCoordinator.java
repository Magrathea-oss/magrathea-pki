package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningPolicyPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase.Selection;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import java.math.BigInteger;
import java.util.Objects;
import reactor.core.publisher.Mono;

/** Coordinates application-owned TBS document formation, DER encoding, and PKI signing. */
public final class CertificateSigningCoordinator {
    private final TbsDerEncoderPort tbsEncoder;
    private final IssuerContentSigningPort signer;
    private final SelectIssuerSigningProfileUseCase profiles;
    private final CertificateSerialNumberPort serials;

    public CertificateSigningCoordinator(TbsDerEncoderPort tbsEncoder, IssuerContentSigningPort signer,
            SelectIssuerSigningProfileUseCase profiles, CertificateSerialNumberPort serials) {
        this.tbsEncoder = Objects.requireNonNull(tbsEncoder, "tbsEncoder must not be null");
        this.signer = Objects.requireNonNull(signer, "signer must not be null");
        this.profiles = Objects.requireNonNull(profiles, "profiles");
        this.serials = Objects.requireNonNull(serials, "serials");
    }

    public Mono<SignedCertificate> issue(
            CertificateIssuanceCommand request, CertificateProfile profile, String issuer) {
        return issue(request, profile, issuer, null);
    }

    public Mono<SignedCertificate> issueBound(CertificateIssuanceCommand request, CertificateProfile profile,
            String issuer, byte[] issuerPublicKey) {
        return issue(request, profile, issuer, issuerPublicKey.clone());
    }

    private Mono<SignedCertificate> issue(CertificateIssuanceCommand request, CertificateProfile profile,
            String issuer, byte[] issuerPublicKey) {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(profile, "profile must not be null");
        Objects.requireNonNull(issuer, "issuer must not be null");
        return profiles.select(request.caKeyReference(), IssuerSigningPolicyPort.Operation.CERTIFICATE_ISSUANCE)
                .flatMap(selected -> serials.reserve()
                        .switchIfEmpty(Mono.error(CertificateSerialAllocationException::new))
                        .flatMap(serial -> sign(request, profile, issuer, selected, serial, issuerPublicKey)));
    }

    public Mono<SignedCertificate> issueEndEntity(
            CertificateIssuanceCommand request,
            CertificateProfile profile,
            BasicConstraints caConstraints,
            String issuer) {
        IssuanceService.requireCaIssuer(caConstraints);
        return issue(request, profile, issuer);
    }

    public Mono<SignedCertificate> issueSelfIssuedRoot(
            CertificateIssuanceCommand request, CertificateProfile profile) {
        Objects.requireNonNull(request, "request must not be null");
        IssuanceService.requireSelfIssuedRoot(request.selfIssued());
        return issue(request, profile, request.subject());
    }

    private TbsCertificateStruct tbsDocument(
            CertificateIssuanceCommand request, CertificateProfile profile, String issuer, BigInteger serial) {
        return new TbsCertificateStruct(
                issuer, serial, request.subject(), request.notBefore(), request.notAfter(),
                request.subjectPublicKey(), IssuanceService.extensionValuesFromProfile(profile));
    }

    private Mono<SignedCertificate> sign(CertificateIssuanceCommand request, CertificateProfile profile,
            String issuer, Selection selected, BigInteger serial, byte[] issuerPublicKey) {
        TbsCertificateStruct tbs = tbsDocument(request, profile, issuer, serial);
        var suite = selected.profile().suite();
        return tbsEncoder.encodeTbsDer(tbs, suite).flatMap(tbsDer -> {
            Mono<byte[]> signatureResult = issuerPublicKey == null
                    ? signer.sign(request.caKeyReference(), tbsDer.clone(), suite)
                    : signer.signBound(request.caKeyReference(), tbsDer.clone(), suite, issuerPublicKey);
            return signatureResult.map(signature ->
                        new SignedCertificate(new IssuedCertificate(request.profileId(), request.caKeyReference(),
                                request.subject(), issuer, tbs, signature, profile.basicConstraints(),
                                request.notBefore(), request.notAfter()), tbsDer, selected));
        });
    }
}
