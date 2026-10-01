package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.TbsDerEncoderPort;
import com.magrathea.trustengine.x509.certificate.issuance.ExtensionSpec;
import com.magrathea.trustengine.x509.certificate.issuance.ExtensionValue;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OutputStream;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DLTaggedObject;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.X509Extension;

import reactor.core.publisher.Mono;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Date;
import java.util.List;
import java.util.Objects;

/**
 * Infrastructure adapter that encodes a {@link TbsCertificateStruct} into DER
 * bytes using BouncyCastle's ASN.1 library types.
 *
 * <p>Builds the TBSCertificate structure using proper ASN.1 primitives
 * ({@link DERSequence}, {@link X500Name}, {@link Extension}) rather than
 * manual DER tag writing, per ADR 0016 §5.
 *
 * <p>Encodes the semantic {@link ExtensionValue} carried by each
 * {@link ExtensionSpec} into DER extension values; the domain carries
 * semantic extension data and never hand-codes wire-format bytes (ADR 0020).
 *
 * <p>Traceability: ADR 0016 §5 — serialization delegation to infrastructure.
 */
public final class BouncyCastleTbsDerEncoder implements TbsDerEncoderPort {

    @Override
    public Mono<byte[]> encodeTbsDer(TbsCertificateStruct struct) {
        Objects.requireNonNull(struct, "struct must not be null");
        return Mono.fromCallable(() -> buildTbsDer(struct));
    }

    /**
     * Deterministic TBSCertificate DER assembly shared with the certificate
     * DER encoder so a single canonical encoding shape backs both the signing
     * input and the final X.509 Certificate SEQUENCE.
     */
    public static byte[] buildTbsDer(TbsCertificateStruct struct) {
        try {
            // Build TBSCertificate using BouncyCastle ASN.1 primitives.
            // The TBSCertificate SEQUENCE contains:
            //   [0] EXPLICIT version INTEGER (v3 = 2)
            //   INTEGER serialNumber
            //   AlgorithmIdentifier signature
            //   Name issuer
            //   SEQUENCE { UTCTime notBefore, UTCTime notAfter } validity
            //   Name subject
            //   SubjectPublicKeyInfo
            //   [3] EXPLICIT Extensions OPTIONAL

            ASN1EncodableVector tbsFields = new ASN1EncodableVector();

            // Version [0] EXPLICIT INTEGER v3 (2)
            tbsFields.add(new DLTaggedObject(true, 0, new org.bouncycastle.asn1.ASN1Integer(2)));

            // Serial number
            BigInteger serial = struct.serial();
            tbsFields.add(new org.bouncycastle.asn1.ASN1Integer(serial));

            // Signature algorithm — SHA-256-with-ECDSA (OID 1.2.840.10045.4.3.2)
            ASN1EncodableVector algId = new ASN1EncodableVector();
            algId.add(new ASN1ObjectIdentifier("1.2.840.10045.4.3.2"));
            algId.add(org.bouncycastle.asn1.DERNull.INSTANCE);
            tbsFields.add(new DERSequence(algId));

            // Issuer Name
            X500Name issuerName = new X500Name(struct.issuer());
            tbsFields.add(issuerName);

            // Validity
            ASN1EncodableVector validity = new ASN1EncodableVector();
            validity.add(new org.bouncycastle.asn1.DERUTCTime(Date.from(struct.notBefore())));
            validity.add(new org.bouncycastle.asn1.DERUTCTime(Date.from(struct.notAfter())));
            tbsFields.add(new DERSequence(validity));

            // Subject Name
            X500Name subjectName = new X500Name(struct.subject());
            tbsFields.add(subjectName);

            // SubjectPublicKeyInfo (already DER-encoded)
            try (ASN1InputStream spkiIn = new ASN1InputStream(struct.subjectPublicKeyInfo())) {
                ASN1Primitive spki = spkiIn.readObject();
                tbsFields.add(spki);
            }

            // Extensions [3] EXPLICIT (optional)
            List<ExtensionSpec> extSpecs = struct.extensions();
            if (!extSpecs.isEmpty()) {
                Extension[] bcExts = new Extension[extSpecs.size()];
                for (int i = 0; i < extSpecs.size(); i++) {
                    ExtensionSpec spec = extSpecs.get(i);
                    byte[] derValue = switch (spec.value()) {
                        case ExtensionValue.BasicConstraintsValue bc ->
                                buildBasicConstraintsDer(bc.ca(), bc.pathLength());
                        case ExtensionValue.KeyUsageValue ku ->
                                buildKeyUsageDer(ku.keyUsages());
                        case ExtensionValue.ExtendedKeyUsageValue eku ->
                                buildExtendedKeyUsageDer(eku.extendedKeyUsages());
                    };
                    bcExts[i] = new Extension(
                            new ASN1ObjectIdentifier(spec.oid()),
                            spec.critical(),
                            new DEROctetString(derValue));
                }
                Extensions bcExtensions = new Extensions(bcExts);

                tbsFields.add(new DLTaggedObject(true, 3, bcExtensions));
            }

            // Wrap everything in SEQUENCE → TBSCertificate
            DERSequence tbsSeq = new DERSequence(tbsFields);

            // Encode to DER bytes
            ByteArrayOutputStream out = new ByteArrayOutputStream(1024);
            ASN1OutputStream asn1Out = null;
            try {
                asn1Out = ASN1OutputStream.create(out);
                asn1Out.writeObject(tbsSeq);
            } finally {
                if (asn1Out != null) {
                    asn1Out.close();
                }
            }
            return out.toByteArray();

        } catch (IOException e) {
            throw new RuntimeException("Failed to encode TBS DER", e);
        }
    }

    /**
     * Encode the BasicConstraints extension value as a DER SEQUENCE of
     * { cA BOOLEAN, pathLenConstraint INTEGER OPTIONAL }.
     *
     * <p>RFC 5280 section 6.1.6.2 makes pathLenConstraint OPTIONAL only in the sense that its
     * absence means "no path limit" and is permitted only when cA is FALSE. A CA:TRUE certificate
     * must therefore carry the profile's path length as an explicit INTEGER, zero included; the
     * domain invariant guarantees a non-negative path length.</p>
     */
    private static byte[] buildBasicConstraintsDer(boolean ca, int pathLength) {
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(ASN1Boolean.getInstance(ca));
        if (ca) {
            v.add(new ASN1Integer(pathLength));
        }
        return encodeToDer(new DERSequence(v));
    }

    /**
     * Encode the KeyUsage extension value as a DER BIT STRING with the
     * RFC 5280 bit positions for each requested usage.
     */
    private static byte[] buildKeyUsageDer(List<KeyUsage> keyUsages) {
        int mask = 0;
        for (KeyUsage usage : keyUsages) {
            mask |= bitFor(usage);
        }
        return encodeToDer(new DERBitString(mask));
    }

    /**
     * Encode the ExtendedKeyUsage extension value as a DER SEQUENCE of
     * ASN.1 OBJECT IDENTIFIERs, one per requested purpose.
     */
    private static byte[] buildExtendedKeyUsageDer(List<ExtendedKeyUsage> extendedKeyUsages) {
        ASN1EncodableVector v = new ASN1EncodableVector();
        for (ExtendedKeyUsage eku : extendedKeyUsages) {
            v.add(new ASN1ObjectIdentifier(oidFor(eku)));
        }
        return encodeToDer(new DERSequence(v));
    }

    private static int bitFor(KeyUsage usage) {
        switch (usage) {
            case digitalSignature: return 0x80;
            case contentCommitment: return 0x40;
            case keyEncipherment: return 0x20;
            case dataEncipherment: return 0x10;
            case keyAgreement: return 0x08;
            case keyCertSign: return 0x04;
            case cRLSign: return 0x02;
            case encipherOnly: return 0x01;
            case decipherOnly: return 0x8000;
            default: throw new IllegalArgumentException("Unsupported key usage: " + usage);
        }
    }

    private static String oidFor(ExtendedKeyUsage eku) {
        switch (eku) {
            case serverAuth: return "1.3.6.1.5.5.7.3.1";
            case clientAuth: return "1.3.6.1.5.5.7.3.2";
            case codeSigning: return "1.3.6.1.5.5.7.3.3";
            case emailProtection: return "1.3.6.1.5.5.7.3.4";
            case timeStamping: return "1.3.6.1.5.5.7.3.8";
            case ocspSigning: return "1.3.6.1.5.5.7.3.9";
            case anyExtendedKeyUsage: return "2.5.29.37.0";
            default: throw new IllegalArgumentException("Unsupported extended key usage: " + eku);
        }
    }

    private static byte[] encodeToDer(ASN1Primitive primitive) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream(256);
            ASN1OutputStream asn1Out = ASN1OutputStream.create(out);
            try {
                asn1Out.writeObject(primitive);
            } finally {
                asn1Out.close();
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new RuntimeException("Failed to encode DER", e);
        }
    }
}
