package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateDerEncoder;
import com.magrathea.trustengine.application.x509.certificate.issuance.SignedCertificate;
import java.io.IOException;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.TBSCertificate;

/** Assembles a certificate around its original signed TBS bytes and matching algorithm identifier. */
public final class BouncyCastleCertificateDerEncoder implements CertificateDerEncoder {
    @Override
    public byte[] encode(SignedCertificate signed) {
        var tbs = TBSCertificate.getInstance(signed.signedTbsDer());
        var certificate = new DERSequence(new ASN1Encodable[] {
                tbs, tbs.getSignature(), new DERBitString(signed.certificate().signature())
        });
        try {
            return certificate.getEncoded(ASN1Encoding.DER);
        } catch (IOException exception) {
            throw new IllegalStateException("Failed to encode the signed certificate", exception);
        }
    }
}
