package spec.com.magrathea.trustengine.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.x509.certificate.csr.CsrError;
import com.magrathea.trustengine.x509.certificate.csr.CsrValidator;
import com.magrathea.trustengine.x509.certificate.csr.CsrValidationRequest;
import com.magrathea.trustengine.x509.certificate.csr.SubjectPublicKeyInfo;

import java.util.List;

public class CsrValidatorSpec extends CsrValidatorSpecSupport {

    public void it_is_initializable() {
        shouldHaveType(CsrValidator.class);
    }

    public void it_validates_csr_signature_as_valid_when_signature_matches() {
        // Given a valid CSR with a self-signed signature
        // SPKI DER: SEQUENCE { AlgorithmIdentifier, BIT STRING }
        byte[] validSpki = buildValidSpkiDer();
        CertificateSigningRequest csr = new CertificateSigningRequest(
                "CN=client.magrathea-pki.test,O=Magrathea PKI",
                new SubjectPublicKeyInfo("EC_P256", validSpki),
                List.of(),
                List.of());
        CsrValidationRequest request = new CsrValidationRequest(csr, "SHA-256-with-ECDSA");

        // When the CA operator requests validation
        // Then the CSR signature is VALID
        // (domain service delegates signature verification to adapter; domain assumes valid structure)
        boolean result = CsrValidator.validate(request);
        shouldEqual(result, true);
    }

    /** Build a valid SPKI DER: SEQUENCE { AlgorithmIdentifier, BIT STRING } */
    private static byte[] buildValidSpkiDer() {
        java.io.ByteArrayOutputStream spki = new java.io.ByteArrayOutputStream();
        try {
            // AlgorithmIdentifier: OID 1.2.840.10045.2.1 (EC)
            byte[] algOid = encodeOid("1.2.840.10045.2.1");
            java.io.ByteArrayOutputStream algId = new java.io.ByteArrayOutputStream();
            algId.write(0x30);
            writeLength(algId, 2 + algOid.length);
            algId.write(0x06);
            writeLength(algId, algOid.length);
            algId.write(algOid);

            // BIT STRING (placeholder key)
            byte[] keyBytes = new byte[]{0x04, 0x00, 0x00, 0x00};
            java.io.ByteArrayOutputStream bitStr = new java.io.ByteArrayOutputStream();
            bitStr.write(0x03);
            writeLength(bitStr, 1 + keyBytes.length);
            bitStr.write(0x00);
            bitStr.write(keyBytes);

            byte[] algIdBytes = algId.toByteArray();
            byte[] bitStrBytes = bitStr.toByteArray();

            spki.write(0x30);
            writeLength(spki, algIdBytes.length + bitStrBytes.length);
            spki.write(algIdBytes);
            spki.write(bitStrBytes);
        } catch (java.io.IOException e) {
            throw new RuntimeException(e);
        }
        return spki.toByteArray();
    }

    private static byte[] encodeOid(String oid) {
        String[] parts = oid.split("\\.");
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        int firstEncoded = 40 * first + second;
        java.io.ByteArrayOutputStream oidBytes = new java.io.ByteArrayOutputStream();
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

    private static void writeBase128(java.io.ByteArrayOutputStream out, int value) {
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

    private static void writeLength(java.io.ByteArrayOutputStream out, int length) throws java.io.IOException {
        if (length < 128) {
            out.write(length);
        } else if (length < 256) {
            out.write(0x81);
            out.write(length);
        } else {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length & 0xFF);
        }
    }

    public void it_rejects_csr_with_invalid_signature() {
        // Given a CSR with a tampered signature — SPKI without BIT STRING
        byte[] invalidSpki = new byte[]{0x30, 0x02, 0x06, 0x00}; // SEQUENCE with only OID, no BIT STRING
        CertificateSigningRequest csr = new CertificateSigningRequest(
                "CN=bad-signature.example.com,O=Magrathea PKI",
                new SubjectPublicKeyInfo("EC_P256", invalidSpki),
                List.of(),
                List.of());
        CsrValidationRequest request = new CsrValidationRequest(csr, "SHA-256-with-ECDSA");

        // When validation detects a signature mismatch
        // (domain validation: SPKI structure lacks BIT STRING)
        try {
            CsrValidator.validate(request);
            throw new AssertionError("Expected CsrError for signature mismatch");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.SignatureMismatch, true);
        }
    }

    public void it_rejects_csr_with_unsupported_algorithm() {
        // Given a CSR with an unsupported algorithm
        CertificateSigningRequest csr = new CertificateSigningRequest(
                "CN=unsupported.example.com,O=Magrathea PKI",
                new SubjectPublicKeyInfo("RSA_SHA256", new byte[]{0x00, 0x01}),
                List.of(),
                List.of());
        CsrValidationRequest request = new CsrValidationRequest(csr, "RSA_SHA256");

        // When validation detects unsupported algorithm
        try {
            CsrValidator.validate(request);
            throw new AssertionError("Expected CsrError for unsupported algorithm");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.UnsupportedAlgorithm, true);
        }
    }
}
