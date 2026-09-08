package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateDerEncoder;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.profile.CertificateProfile;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OutputStream;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Objects;

/**
 * Infrastructure adapter that encodes an {@link IssuedCertificate} into DER
 * format using BouncyCastle ASN.1 classes.
 *
 * <p>Assembles the final X.509 Certificate DER structure from the TBS DER
 * bytes and signature using proper ASN.1 primitives ({@link DERSequence},
 * {@link ASN1ObjectIdentifier}, {@link DERBitString}) rather than manual
 * DER tag writing.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public final class BouncyCastleCertificateDerEncoder implements CertificateDerEncoder {

    @Override
    public byte[] encode(IssuanceRequest request, CertificateProfile profile, IssuedCertificate certificate) {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(profile, "profile must not be null");
        Objects.requireNonNull(certificate, "certificate must not be null");

        try {
            return buildCertificateDer(certificate.tbsStruct(), certificate.signature());
        } catch (IOException e) {
            throw new RuntimeException("Failed to encode certificate DER", e);
        }
    }

    private byte[] buildCertificateDer(TbsCertificateStruct tbsStruct, byte[] signature)
            throws IOException {
        // Build the Certificate SEQUENCE using BouncyCastle ASN.1 primitives:
        //   SEQUENCE {
        //     TBSCertificate (assembled from the structured fields),
        //     AlgorithmIdentifier { SHA-256-with-ECDSA },
        //     BIT STRING signature
        //   }

        ASN1EncodableVector certFields = new ASN1EncodableVector();

        // Canonical TBS DER from the structured fields (shared encoder shape)
        byte[] tbsCertDer = BouncyCastleTbsDerEncoder.buildTbsDer(tbsStruct);

        // Parse the TBS DER bytes as an ASN1Primitive to include in the sequence
        try (ASN1InputStream tbsIn = new ASN1InputStream(tbsCertDer)) {
            certFields.add(tbsIn.readObject());
        }

        // AlgorithmIdentifier — SHA-256-with-ECDSA (OID 1.2.840.10045.4.3.2)
        ASN1EncodableVector algId = new ASN1EncodableVector();
        algId.add(new ASN1ObjectIdentifier("1.2.840.10045.4.3.2"));
        algId.add(DERNull.INSTANCE);
        certFields.add(new DERSequence(algId));

        // Signature as BIT STRING (unused bits = 0)
        certFields.add(new DERBitString(signature));

        // Encode the outer SEQUENCE to DER bytes
        DERSequence certSeq = new DERSequence(certFields);
        ByteArrayOutputStream out = new ByteArrayOutputStream(1024);
        ASN1OutputStream asn1Out = null;
        try {
            asn1Out = ASN1OutputStream.create(out);
            asn1Out.writeObject(certSeq);
        } finally {
            if (asn1Out != null) {
                asn1Out.close();
            }
        }
        return out.toByteArray();
    }
}
