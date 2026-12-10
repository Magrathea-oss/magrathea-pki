package com.magrathea.trustengine.infrastructure.x509.certificate.revocation;

import com.magrathea.trustengine.infrastructure.x509.certificate.IssuerAlgorithmIdentifiers;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlSigningIssuerPort.Issuer;
import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import com.magrathea.trustengine.x509.certificate.revocation.CrlEntry;
import java.util.Date;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.TBSCertList;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.asn1.x509.V2TBSCertListGenerator;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;

/** RFC 5280 encoding of the exact signed TBS CRL and its issuer signature. */
final class BouncyCastleCrlDerEncoder {
    private BouncyCastleCrlDerEncoder() {
    }

    static byte[] encodeTbs(Crl crl, Issuer issuer, IssuerSignatureSuite suite) throws Exception {
        var tbs = new V2TBSCertListGenerator();
        tbs.setIssuer(X500Name.getInstance(new X500Principal(issuer.distinguishedName()).getEncoded()));
        tbs.setThisUpdate(new Time(Date.from(crl.thisUpdate())));
        tbs.setNextUpdate(new Time(Date.from(crl.nextUpdate())));
        tbs.setSignature(IssuerAlgorithmIdentifiers.forSuite(suite));
        for (CrlEntry entry : crl.entries()) {
            tbs.addCRLEntry(new ASN1Integer(entry.serialNumber()), new Time(Date.from(entry.revocationDate())),
                    CrlReasonCodeMapper.toRfc5280Value(entry.reasonCode()));
        }
        var extensions = new ExtensionsGenerator();
        extensions.addExtension(Extension.authorityKeyIdentifier, false,
                new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(
                        SubjectPublicKeyInfo.getInstance(issuer.subjectPublicKeyInfo())));
        tbs.setExtensions(extensions.generate());
        return tbs.generateTBSCertList().getEncoded(ASN1Encoding.DER);
    }

    static byte[] encodeSigned(byte[] tbsDer, byte[] signature) throws java.io.IOException {
        var tbs = TBSCertList.getInstance(tbsDer);
        return new DERSequence(new ASN1Encodable[] {tbs, tbs.getSignature(), new DERBitString(signature)}).getEncoded(ASN1Encoding.DER);
    }
}
