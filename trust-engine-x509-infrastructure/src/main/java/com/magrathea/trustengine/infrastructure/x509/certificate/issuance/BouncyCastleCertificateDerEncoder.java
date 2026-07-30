package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateDerEncoder;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Objects;

/**
 * Infrastructure adapter that encodes an {@link IssuedCertificate} into DER
 * format using BouncyCastle ASN.1 classes.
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
            // Use the tbsCertDer that was already produced and signed by IssuanceService
            byte[] fullCertDer = buildCertificateDer(certificate.tbsCertDer(), certificate.signature());
            return fullCertDer;
        } catch (IOException e) {
            throw new RuntimeException("Failed to encode certificate DER", e);
        }
    }

    private byte[] buildCertificateDer(byte[] tbsCertDer, byte[] signature) throws IOException {
        // @TODO: replace with proper ASN.1 parser/encoder
        byte[] algId = encodeAlgorithmIdentifier();
        byte[] sigEncoded = encodeSignatureBitString(signature);

        int totalLen = tbsCertDer.length + algId.length + sigEncoded.length;
        ByteArrayOutputStream cert = new ByteArrayOutputStream(1024);
        cert.write(0x30); // SEQUENCE tag
        writeLength(cert, totalLen);
        cert.write(tbsCertDer);
        cert.write(algId);
        cert.write(sigEncoded);
        return cert.toByteArray();
    }

    private byte[] encodeAlgorithmIdentifier() throws IOException {
        ByteArrayOutputStream alg = new ByteArrayOutputStream(32);
        // SHA-256-with-ECDSA OID: 1.2.840.10045.4.3.2
        byte[] oid = encodeOid("1.2.840.10045.4.3.2");
        int oidEncodedLength = 2 + oid.length;
        int nullEncodedLength = 2;
        alg.write(0x30); // SEQUENCE
        writeLength(alg, oidEncodedLength + nullEncodedLength);
        alg.write(0x06); // OID tag
        writeLength(alg, oid.length);
        alg.write(oid);
        alg.write(0x05); // NULL (parameters)
        writeLength(alg, 0);
        return alg.toByteArray();
    }

    private byte[] encodeSignatureBitString(byte[] signature) throws IOException {
        ByteArrayOutputStream sig = new ByteArrayOutputStream(signature.length + 8);
        sig.write(0x03); // BIT STRING tag
        int totalLen = 1 + signature.length;
        writeLength(sig, totalLen);
        sig.write(0x00); // unused bits = 0
        sig.write(signature);
        return sig.toByteArray();
    }

    private byte[] encodeOid(String oid) {
        String[] parts = oid.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("Invalid OID: " + oid);
        }
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        int firstEncoded = 40 * first + second;
        ByteArrayOutputStream oidBytes = new ByteArrayOutputStream(16);
        if (firstEncoded <= 127) {
            oidBytes.write(firstEncoded);
        } else {
            writeBase128(oidBytes, firstEncoded);
        }
        for (int i = 2; i < parts.length; i++) {
            writeBase128(oidBytes, Integer.parseInt(parts[i]));
        }
        return oidBytes.toByteArray();
    }

    private void writeBase128(ByteArrayOutputStream out, int value) {
        if (value < 0x80) {
            out.write(value);
        } else {
            int temp = value;
            int count = 0;
            while (temp >= 0x80) {
                temp >>>= 7;
                count++;
            }
            temp = value;
            for (int i = count; i > 0; i--) {
                int byteVal = (temp >>> (i * 7)) & 0x7F;
                out.write(byteVal | 0x80);
            }
            out.write(temp & 0x7F);
        }
    }

    private void writeLength(ByteArrayOutputStream out, int length) throws IOException {
        if (length < 0) {
            throw new IllegalArgumentException("Length must be non-negative: " + length);
        }
        if (length < 128) {
            out.write(length);
        } else if (length < 256) {
            out.write(0x81);
            out.write(length);
        } else if (length < 65536) {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length & 0xFF);
        } else {
            out.write(0x83);
            out.write(length >>> 16);
            out.write((length >>> 8) & 0xFF);
            out.write(length & 0xFF);
        }
    }
}
