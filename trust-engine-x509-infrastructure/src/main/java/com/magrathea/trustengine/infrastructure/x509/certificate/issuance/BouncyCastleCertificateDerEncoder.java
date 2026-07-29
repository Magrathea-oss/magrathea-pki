package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateDerEncoder;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import java.io.IOException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Objects;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DLSequence;

/**
 * Infrastructure adapter that encodes an {@link IssuedCertificate} into DER
 * format using BouncyCastle ASN.1 classes.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public final class BouncyCastleCertificateDerEncoder implements CertificateDerEncoder {

    private static final byte[] SHA256_WITH_ECDSA_OID =
            new ASN1ObjectIdentifier("1.2.840.10045.4.3.2").getEncoded();

    @Override
    public byte[] encode(IssuanceRequest request, CertificateProfile profile, IssuedCertificate certificate) {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(profile, "profile must not be null");
        Objects.requireNonNull(certificate, "certificate must not be null");

        try {
            byte[] tbsCertDer = buildTbsCertificateDer(request, profile, certificate);
            byte[] fullCertDer = buildCertificateDer(tbsCertDer, certificate.signature());
            return fullCertDer;
        } catch (IOException e) {
            throw new RuntimeException("Failed to encode certificate DER", e);
        }
    }

    private byte[] buildTbsCertificateDer(
            IssuanceRequest request, CertificateProfile profile, IssuedCertificate certificate)
            throws IOException {
        ASN1EncodableVector tbs = new ASN1EncodableVector();

        // Version [0] EXPLICIT INTEGER (v3 = 2)
        ASN1EncodableVector versionWrapper = new ASN1EncodableVector();
        versionWrapper.add(new ASN1Integer(2));
        tbs.add(new DLSequence(versionWrapper));

        // Serial number — use placeholder
        tbs.add(new ASN1Integer(1L << 56)); // matches original 8-byte serial {0x01, 0x00, ...}

        // Signature algorithm — SHA-256-with-ECDSA
        tbs.add(buildAlgorithmIdentifier());

        // Issuer name
        tbs.add(buildDnName(certificate.issuer()));

        // Validity
        tbs.add(buildValidity(certificate.notBefore(), certificate.notAfter()));

        // Subject name
        tbs.add(buildDnName(certificate.subject()));

        // SubjectPublicKeyInfo — pass through raw SPKI bytes
        tbs.add(ASN1Sequence.fromByteArray(request.subjectPublicKey()));

        // Extensions [3] EXPLICIT
        if (hasExtensions(profile)) {
            tbs.add(buildExtensions(profile));
        }

        byte[] encoded = new DERSequence(tbs).getEncoded();
        return encoded;
    }

    private byte[] buildCertificateDer(byte[] tbsCertDer, byte[] signature) throws IOException {
        ASN1EncodableVector cert = new ASN1EncodableVector();

        // TBSCertificate
        cert.add(ASN1Sequence.fromByteArray(tbsCertDer));

        // AlgorithmIdentifier
        cert.add(buildAlgorithmIdentifier());

        // Signature BIT STRING
        cert.add(new DERBitString(signature));

        return new DERSequence(cert).getEncoded();
    }

    private ASN1Sequence buildAlgorithmIdentifier() throws IOException {
        ASN1EncodableVector alg = new ASN1EncodableVector();
        alg.add(new ASN1ObjectIdentifier("1.2.840.10045.4.3.2"));
        // NULL parameters
        alg.add(ASN1Sequence.fromByteArray(new byte[]{0x05, 0x00}));
        return new DLSequence(alg);
    }

    private ASN1Sequence buildDnName(String dn) throws IOException {
        ASN1EncodableVector rdnSet = new ASN1EncodableVector();

        String[] parts = dn.split(",");
        for (String part : parts) {
            String trimmed = part.trim();
            int eqIdx = trimmed.indexOf('=');
            if (eqIdx <= 0) {
                // Fall back — encode entire DN as single UTF8String
                ASN1EncodableVector ava = new ASN1EncodableVector();
                ava.add(new ASN1ObjectIdentifier("2.5.4.3")); // CN
                ava.add(new DERUTF8String(dn));
                rdnSet.add(new DLSequence(ava));
                continue;
            }
            String attrType = trimmed.substring(0, eqIdx);
            String attrValue = trimmed.substring(eqIdx + 1);

            String attrOid = switch (attrType) {
                case "CN" -> "2.5.4.3";
                case "O" -> "2.5.4.10";
                case "OU" -> "2.5.4.11";
                case "L" -> "2.5.4.7";
                case "ST" -> "2.5.4.8";
                case "C" -> "2.5.4.6";
                default -> throw new IllegalArgumentException("Unknown attribute: " + attrType);
            };

            ASN1EncodableVector ava = new ASN1EncodableVector();
            ava.add(new ASN1ObjectIdentifier(attrOid));
            ava.add(new DERUTF8String(attrValue));

            rdnSet.add(new DLSequence(ava));
        }

        return new DLSequence(rdnSet);
    }

    private ASN1Sequence buildValidity(Instant notBefore, Instant notAfter) throws IOException {
        ASN1EncodableVector val = new ASN1EncodableVector();
        val.add(buildUtcTime(notBefore));
        val.add(buildUtcTime(notAfter));
        return new DLSequence(val);
    }

    private byte[] buildUtcTime(Instant instant) {
        String utcTime = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'")
                .withZone(ZoneOffset.UTC)
                .format(instant);
        byte[] timeBytes = utcTime.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] result = new byte[2 + timeBytes.length];
        result[0] = 0x17; // UTCTime tag
        result[1] = (byte) timeBytes.length;
        System.arraycopy(timeBytes, 0, result, 2, timeBytes.length);
        return result;
    }

    private boolean hasExtensions(CertificateProfile profile) {
        return profile.basicConstraints().ca()
                || !profile.keyUsages().isEmpty()
                || !profile.extendedKeyUsages().isEmpty();
    }

    private byte[] buildExtensions(CertificateProfile profile) throws IOException {
        ASN1EncodableVector extList = new ASN1EncodableVector();

        // BasicConstraints extension — only when CA:TRUE
        if (profile.basicConstraints().ca()) {
            extList.add(buildBasicConstraintsExtension(profile));
        }

        // KeyUsage extension
        if (!profile.keyUsages().isEmpty()) {
            extList.add(buildKeyUsageExtension(profile));
        }

        // ExtendedKeyUsage extension
        if (!profile.extendedKeyUsages().isEmpty()) {
            extList.add(buildExtendedKeyUsageExtension(profile));
        }

        // Wrap in SEQUENCE and then [3] EXPLICIT
        byte[] extSeq = new DERSequence(extList).getEncoded();
        byte[] wrapped = new byte[extSeq.length + 2 + 2];
        wrapped[0] = (byte) 0xA3; // context tag 3
        // Length encoding
        int len = extSeq.length;
        if (len < 128) {
            wrapped[1] = (byte) len;
            System.arraycopy(extSeq, 0, wrapped, 2, len);
            byte[] result = new byte[len + 2];
            result[0] = wrapped[0];
            result[1] = wrapped[1];
            System.arraycopy(extSeq, 0, result, 2, len);
            return result;
        } else {
            wrapped[1] = (byte) 0x81;
            wrapped[2] = (byte) len;
            System.arraycopy(extSeq, 0, wrapped, 3, len);
            byte[] result = new byte[len + 3];
            result[0] = wrapped[0];
            result[1] = wrapped[1];
            result[2] = wrapped[2];
            System.arraycopy(extSeq, 0, result, 3, len);
            return result;
        }
    }

    private byte[] buildBasicConstraintsExtension(CertificateProfile profile) throws IOException {
        BasicConstraints bc = profile.basicConstraints();
        ASN1EncodableVector bcContent = new ASN1EncodableVector();
        bcContent.add(ASN1BitString.fromByteArray(new byte[]{bc.ca() ? (byte) 0xFF : 0x00}));

        ASN1Integer pathLength = new ASN1Integer(bc.pathLength());
        bcContent.add(pathLength);

        byte[] extValue = new DLSequence(bcContent).getEncoded();

        // Extension: SEQUENCE { OID, BOOLEAN TRUE, OCTET STRING }
        ASN1EncodableVector ext = new ASN1EncodableVector();
        ext.add(new ASN1ObjectIdentifier("2.5.29.19"));
        // critical TRUE
        ext.add(org.bouncycastle.asn1.ASN1Boolean.TRUE);
        ext.add(new DEROctetString(extValue));

        return new DLSequence(ext).getEncoded();
    }

    private byte[] buildKeyUsageExtension(CertificateProfile profile) throws IOException {
        // Build BIT STRING from key usages
        int keyUsageBits = 0;
        for (KeyUsage usage : profile.keyUsages()) {
            int bitPos = switch (usage) {
                case digitalSignature -> 0;
                case contentCommitment -> 1;
                case keyEncipherment -> 2;
                case dataEncipherment -> 3;
                case keyAgreement -> 4;
                case keyCertSign -> 5;
                case cRLSign -> 6;
                case encipherOnly -> 7;
                case decipherOnly -> 8;
            };
            keyUsageBits |= (1 << (7 - bitPos));
        }

        // Determine byte count and unused bits
        int maxBit = 0;
        for (int b = 0; b <= 8; b++) {
            if ((keyUsageBits & (1 << (7 - b))) != 0) {
                maxBit = b;
            }
        }
        int numBytes = (maxBit / 8) + 1;
        if (numBytes == 0) numBytes = 1;
        int unusedBits = (numBytes * 8) - (maxBit + 1);

        byte[] keyUsageBytes = new byte[numBytes];
        for (int i = 0; i < numBytes; i++) {
            keyUsageBytes[i] = (byte) ((keyUsageBits >>> (8 * (numBytes - 1 - i))) & 0xFF);
        }

        byte[] extValue = new DERBitString(keyUsageBytes).getEncoded();

        // Extension: SEQUENCE { OID, BOOLEAN TRUE, OCTET STRING }
        ASN1EncodableVector ext = new ASN1EncodableVector();
        ext.add(new ASN1ObjectIdentifier("2.5.29.15"));
        // critical TRUE
        ext.add(org.bouncycastle.asn1.ASN1Boolean.TRUE);
        ext.add(new DEROctetString(extValue));

        return new DLSequence(ext).getEncoded();
    }

    private byte[] buildExtendedKeyUsageExtension(CertificateProfile profile) throws IOException {
        ASN1EncodableVector ekuList = new ASN1EncodableVector();
        for (ExtendedKeyUsage usage : profile.extendedKeyUsages()) {
            String oidStr = switch (usage) {
                case serverAuth -> "1.3.6.1.5.5.7.3.1";
                case clientAuth -> "1.3.6.1.5.5.7.3.2";
                case codeSigning -> "1.3.6.1.5.5.7.3.3";
                case emailProtection -> "1.3.6.1.5.5.7.3.4";
                case timeStamping -> "1.3.6.1.5.5.7.3.8";
                case ocspSigning -> "1.3.6.1.5.5.7.3.9";
                case anyExtendedKeyUsage -> "2.5.29.33";
            };
            ekuList.add(new ASN1ObjectIdentifier(oidStr));
        }
        byte[] extValue = new DERSequence(ekuList).getEncoded();

        // Extension: SEQUENCE { OID, OCTET STRING } — non-critical (DEFAULT FALSE)
        ASN1EncodableVector ext = new ASN1EncodableVector();
        ext.add(new ASN1ObjectIdentifier("2.5.29.37"));
        ext.add(new DEROctetString(extValue));

        return new DLSequence(ext).getEncoded();
    }
}
