package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.TbsDerEncoderPort;
import com.magrathea.trustengine.x509.certificate.issuance.ExtensionSpec;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;

import org.bouncycastle.asn1.ASN1EncodableVector;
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
            ASN1EncodableVector versionWrapper = new ASN1EncodableVector();
            versionWrapper.add(new org.bouncycastle.asn1.ASN1Integer(2));
            tbsFields.add(new DLTaggedObject(true, 0, new DERSequence(versionWrapper)));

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
                    bcExts[i] = new Extension(
                            new ASN1ObjectIdentifier(spec.oid()),
                            spec.critical(),
                            new DEROctetString(spec.value()));
                }
                Extensions bcExtensions = new Extensions(bcExts);

                ASN1EncodableVector extWrapper = new ASN1EncodableVector();
                extWrapper.add(bcExtensions);
                tbsFields.add(new DLTaggedObject(true, 3, new DERSequence(extWrapper)));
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
}
