package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;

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
        TbsCertificateStruct tbsStruct = buildTbsStruct(request, profile, request.subject(), tbsDerEncoder);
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
        TbsCertificateStruct tbsStruct = buildTbsStruct(request, profile, caSubject, tbsDerEncoder);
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
        TbsCertificateStruct tbsStruct = buildTbsStruct(request, profile, caSubject, tbsDerEncoder);
        byte[] tbsCertDer = tbsDerEncoder.encodeTbsDer(tbsStruct);
        byte[] sig = signingService.sign(request.caKeyReference(), tbsCertDer, "SHA-256-with-ECDSA");
        return new IssuedCertificate(request.profileId(), request.caKeyReference(),
                request.subject(), caSubject, tbsStruct, sig,
                profile.basicConstraints(), request.notBefore(), request.notAfter());
    }
    public static TbsCertificateStruct buildTbsStruct(
            IssuanceRequest request, CertificateProfile profile, String issuer,
            TbsDerEncoder encoder) {
        return new TbsCertificateStruct(
                issuer,
                BigInteger.ONE,
                request.subject(),
                request.notBefore(),
                request.notAfter(),
                request.subjectPublicKey(),
                extensionsFromProfile(profile, encoder));
    }
    private static List<ExtensionSpec> extensionsFromProfile(
            CertificateProfile profile, TbsDerEncoder encoder) {
        List<ExtensionSpec> extensions = new ArrayList<>();
        if (profile.basicConstraints().ca()) {
            extensions.add(new ExtensionSpec("2.5.29.19", true,
                    encoder.encodeBasicConstraints(
                            profile.basicConstraints().ca(),
                            profile.basicConstraints().pathLength())));
        }
        if (!profile.keyUsages().isEmpty()) {
            extensions.add(new ExtensionSpec("2.5.29.15", true,
                    encoder.encodeKeyUsage(profile.keyUsages())));
        }
        if (!profile.extendedKeyUsages().isEmpty()) {
            extensions.add(new ExtensionSpec("2.5.29.37", false,
                    encoder.encodeExtendedKeyUsage(profile.extendedKeyUsages())));
        }
        return List.copyOf(extensions);
    }
    private IssuanceService() {}
}
