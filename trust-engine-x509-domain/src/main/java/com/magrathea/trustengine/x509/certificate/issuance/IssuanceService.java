package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
/** Orchestration service for certificate issuance. */
public final class IssuanceService {
    public static IssuedCertificate selfIssueRoot(
            IssuanceRequest request,
            CertificateProfile profile,
            SigningService signingService) {
        if (!request.selfIssued())
            throw new IllegalArgumentException("selfIssueRoot requires a self-issued request");
        byte[] tbsCertDer = TbsCertificateDerBuilder.buildTbsCertificateDer(request, profile, request.subject());
        byte[] sig = signingService.sign(request.caKeyReference(), tbsCertDer, "SHA-256-with-ECDSA");
        return new IssuedCertificate(request.profileId(), request.caKeyReference(),
                request.subject(), request.subject(), tbsCertDer, sig,
                profile.basicConstraints(), request.notBefore(), request.notAfter());
    }
    public static IssuedCertificate issueIntermediate(
            IssuanceRequest request, CertificateProfile profile,
            BasicConstraints caConstraints, String caSubject,
            SigningService signingService) {
        int rpl = profile.basicConstraints().pathLength();
        int cpl = caConstraints.pathLength();
        if (rpl > cpl)
            throw new IllegalArgumentException(
                    "Requested pathLength " + rpl + " exceeds CA pathLength " + cpl);
        byte[] tbsCertDer = TbsCertificateDerBuilder.buildTbsCertificateDer(request, profile, caSubject);
        byte[] sig = signingService.sign(request.caKeyReference(), tbsCertDer, "SHA-256-with-ECDSA");
        return new IssuedCertificate(request.profileId(), request.caKeyReference(),
                request.subject(), caSubject, tbsCertDer, sig,
                profile.basicConstraints(), request.notBefore(), request.notAfter());
    }
    public static IssuedCertificate issueEndEntity(
            IssuanceRequest request, CertificateProfile profile,
            BasicConstraints caConstraints, String caSubject,
            SigningService signingService) {
        if (!caConstraints.ca())
            throw new IllegalArgumentException("Issuing CA must have CA:TRUE basic constraint");
        byte[] tbsCertDer = TbsCertificateDerBuilder.buildTbsCertificateDer(request, profile, caSubject);
        byte[] sig = signingService.sign(request.caKeyReference(), tbsCertDer, "SHA-256-with-ECDSA");
        return new IssuedCertificate(request.profileId(), request.caKeyReference(),
                request.subject(), caSubject, tbsCertDer, sig,
                profile.basicConstraints(), request.notBefore(), request.notAfter());
    }
    private IssuanceService() {}
}
