package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/** Orchestration service for certificate issuance. */
public final class IssuanceService {
    public static IssuedCertificate selfIssueRoot(
            IssuanceRequest request,
            CertificateProfile profile,
            TbsDerEncoder tbsDerEncoder,
            SigningService signingService) {
        if (!request.selfIssued())
            throw new IllegalArgumentException("selfIssueRoot requires a self-issued request");
        TbsCertificateStruct tbsStruct = buildTbsStruct(request, profile, request.subject());
        byte[] tbsCertDer = tbsDerEncoder.encodeTbsDer(tbsStruct);
        byte[] sig = signingService.sign(request.caKeyReference(), tbsCertDer, "SHA-256-with-ECDSA");
        return new IssuedCertificate(request.profileId(), request.caKeyReference(),
                request.subject(), request.subject(), tbsStruct, sig,
                profile.basicConstraints(), request.notBefore(), request.notAfter());
    }
    public static IssuedCertificate issueIntermediate(
            IssuanceRequest request, CertificateProfile profile,
            BasicConstraints caConstraints, String caSubject,
            TbsDerEncoder tbsDerEncoder, SigningService signingService) {
        int rpl = profile.basicConstraints().pathLength();
        int cpl = caConstraints.pathLength();
        if (rpl > cpl)
            throw new IllegalArgumentException(
                    "Requested pathLength " + rpl + " exceeds CA pathLength " + cpl);
        TbsCertificateStruct tbsStruct = buildTbsStruct(request, profile, caSubject);
        byte[] tbsCertDer = tbsDerEncoder.encodeTbsDer(tbsStruct);
        byte[] sig = signingService.sign(request.caKeyReference(), tbsCertDer, "SHA-256-with-ECDSA");
        return new IssuedCertificate(request.profileId(), request.caKeyReference(),
                request.subject(), caSubject, tbsStruct, sig,
                profile.basicConstraints(), request.notBefore(), request.notAfter());
    }
    public static IssuedCertificate issueEndEntity(
            IssuanceRequest request, CertificateProfile profile,
            BasicConstraints caConstraints, String caSubject,
            TbsDerEncoder tbsDerEncoder, SigningService signingService) {
        if (!caConstraints.ca())
            throw new IllegalArgumentException("Issuing CA must have CA:TRUE basic constraint");
        TbsCertificateStruct tbsStruct = buildTbsStruct(request, profile, caSubject);
        byte[] tbsCertDer = tbsDerEncoder.encodeTbsDer(tbsStruct);
        byte[] sig = signingService.sign(request.caKeyReference(), tbsCertDer, "SHA-256-with-ECDSA");
        return new IssuedCertificate(request.profileId(), request.caKeyReference(),
                request.subject(), caSubject, tbsStruct, sig,
                profile.basicConstraints(), request.notBefore(), request.notAfter());
    }
    public static TbsCertificateStruct buildTbsStruct(
            IssuanceRequest request, CertificateProfile profile, String issuer) {
        return new TbsCertificateStruct(
                issuer,
                BigInteger.ONE,
                request.subject(),
                request.notBefore(),
                request.notAfter(),
                request.subjectPublicKey(),
                extensionsFromProfile(profile));
    }
    private static List<ExtensionSpec> extensionsFromProfile(
            CertificateProfile profile) {
        List<ExtensionSpec> extensions = new ArrayList<>();
        extensions.add(new ExtensionSpec("2.5.29.19", true,
                new ExtensionValue.BasicConstraintsValue(
                        profile.basicConstraints().ca(),
                        profile.basicConstraints().pathLength())));
        if (!profile.keyUsages().isEmpty()) {
            extensions.add(new ExtensionSpec("2.5.29.15", true,
                    new ExtensionValue.KeyUsageValue(profile.keyUsages())));
        }
        if (!profile.extendedKeyUsages().isEmpty()) {
            extensions.add(new ExtensionSpec("2.5.29.37", false,
                    new ExtensionValue.ExtendedKeyUsageValue(profile.extendedKeyUsages())));
        }
        return List.copyOf(extensions);
    }
    private IssuanceService() {}
}
