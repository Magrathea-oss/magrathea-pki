package com.magrathea.trustengine.infrastructure.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.revocation.OcspResponseEncoderPort.UnsignedResponse;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspResponderCredentialPort.Credential;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspSigningProfile.CertificateIdDigest;
import com.magrathea.trustengine.infrastructure.x509.certificate.IssuerAlgorithmIdentifiers;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.ocsp.BasicOCSPResponse;
import org.bouncycastle.asn1.ocsp.ResponderID;
import org.bouncycastle.asn1.ocsp.ResponseData;
import org.bouncycastle.asn1.ocsp.SingleResponse;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

final class BouncyCastleOcspResponseCodec {
    private BouncyCastleOcspResponseCodec() {
    }

    static UnsignedResponse encodeTbs(CertificateStatus status, Instant producedAt, Credential credential,
            CertificateIdDigest digest) throws Exception {
        var certificates = OcspResponderCertificates.read(credential);
        certificates.requireValidAt(producedAt);
        var digestAlgorithm = switch (digest) {
            case SHA_1 -> CertificateID.HASH_SHA1;
            case SHA_256 -> new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE);
        };
        var digests = new JcaDigestCalculatorProviderBuilder().build();
        var id = new CertificateID(digests.get(digestAlgorithm), certificates.issuer(), status.certificateId().serial());
        var time = new ASN1GeneralizedTime(Date.from(producedAt));
        var entry = new SingleResponse(id.toASN1Primitive(), OcspProtocolStatusMapper.map(status), time, null,
                (Extensions) null);
        var responder = new ResponderID(certificates.responder().getSubject());
        byte[] tbs = new ResponseData(responder, time, new DERSequence(entry), (Extensions) null)
                .getEncoded(ASN1Encoding.DER);
        byte[] publicKeyInfo = certificates.responder().getSubjectPublicKeyInfo().getEncoded(ASN1Encoding.DER);
        return new UnsignedResponse(tbs, publicKeyInfo);
    }

    static byte[] encodeSigned(byte[] tbsDer, byte[] signature, Credential credential, IssuerSignatureSuite suite)
            throws Exception {
        var issuer = new X509CertificateHolder(credential.issuerCertificate());
        var responder = new X509CertificateHolder(credential.responderCertificate());
        var chain = new DERSequence(new ASN1Encodable[] {responder.toASN1Structure(), issuer.toASN1Structure()});
        var basic = new BasicOCSPResp(new BasicOCSPResponse(ResponseData.getInstance(tbsDer),
                IssuerAlgorithmIdentifiers.forSuite(suite), new DERBitString(signature), chain));
        if (!basic.isSignatureValid(new JcaContentVerifierProviderBuilder().build(responder))) {
            throw new IllegalArgumentException("OCSP response signature does not match delegated responder certificate");
        }
        return new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basic).getEncoded();
    }
}
