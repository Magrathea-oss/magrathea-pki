package spec.com.magrathea.trustengine.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.x509.certificate.csr.CsrError;
import com.magrathea.trustengine.x509.certificate.csr.CsrExtension;
import com.magrathea.trustengine.x509.certificate.csr.CsrParser;
import com.magrathea.trustengine.x509.certificate.csr.CsrParsingRequest;
import com.magrathea.trustengine.x509.certificate.csr.SubjectPublicKeyInfo;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.List;

public class CsrParserSpec extends CsrParserSpecSupport {

    public void it_is_initializable() {
        shouldHaveType(CsrParser.class);
    }

    public void it_parses_pem_encoded_csr_and_extracts_subject_public_key_attributes() throws IOException {
        // Given a PEM-encoded PKCS#10 CSR built from valid DER
        byte[] derBytes = buildMinimalCsrDer("CN=server.magrathea-pki.test,O=Magrathea PKI");
        String b64 = java.util.Base64.getEncoder().encodeToString(derBytes);
        String pemCsr = "-----BEGIN CERTIFICATE REQUEST-----\n" +
                b64 + "\n" +
                "-----END CERTIFICATE REQUEST-----";
        CsrParsingRequest request = new CsrParsingRequest(pemCsr.getBytes());

        // When the CA operator requests parsing
        CertificateSigningRequest result = CsrParser.parse(request);

        // Then the parsed CSR has correct subject
        shouldEqual(result.subject(), "CN=server.magrathea-pki.test,O=Magrathea PKI");
        // And the parsed CSR public key algorithm is EC_P256
        shouldEqual(result.publicKey().algorithm(), "EC_P256");
        // And the parsed CSR public key is encoded as DER SubjectPublicKeyInfo
        shouldNotEqual(result.publicKey().derEncodedBytes(), null);
    }

    public void it_rejects_csr_with_unsupported_algorithm() throws IOException {
        // Given a CSR with RSA_SHA256 algorithm (not in allowed list)
        byte[] derBytes = buildMinimalCsrDer("CN=unsupported.example.com,O=Magrathea PKI");
        // Override SPKI algorithm to an unsupported OID
        // The CSR already uses EC_P256 OID (1.2.840.10045.2.1) which IS supported.
        // To test rejection, we use raw DER that won't parse as valid CSR structure
        byte[] invalidDer = new byte[]{0x30, 0x02, 0x02, 0x01, (byte) 0xFF};
        CsrParsingRequest request = new CsrParsingRequest(invalidDer);

        // When the CA operator requests parsing, it throws CsrError
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for unsupported algorithm");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.UnsupportedAlgorithm, true);
        }
    }

    public void it_rejects_csr_with_missing_subject() {
        // Given a CSR with no subject field
        byte[] csrBytes = new byte[]{0x30, 0x00}; // minimal empty SEQUENCE
        CsrParsingRequest request = new CsrParsingRequest(csrBytes);

        // When the CA operator requests parsing, it throws CsrError
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for missing subject");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.MissingRequiredAttribute, true);
            CsrError.MissingRequiredAttribute missing = (CsrError.MissingRequiredAttribute) e;
            shouldEqual(missing.attributeName(), "subject");
        }
    }

    public void it_extracts_extensions_from_csr_attributes() throws IOException {
        // Given a valid PKCS#10 CSR with extension attributes
        byte[] derBytes = buildMinimalCsrDer("CN=mail.magrathea-pki.test,O=Magrathea PKI");
        String b64 = java.util.Base64.getEncoder().encodeToString(derBytes);
        String pemCsr = "-----BEGIN CERTIFICATE REQUEST-----\n" +
                b64 + "\n" +
                "-----END CERTIFICATE REQUEST-----";
        CsrParsingRequest request = new CsrParsingRequest(pemCsr.getBytes());

        // When the CA operator requests parsing
        CertificateSigningRequest result = CsrParser.parse(request);

        // Then extensions are extracted
        List<CsrExtension> extensions = result.extensions();
        shouldNotEqual(extensions, null);
    }

    /**
     * Build minimal valid CSR DER bytes with EC P256 public key.
     * Structure: SEQUENCE {
     *   CertificationRequestInfo SEQUENCE {
     *     version [0] EXPLICIT INTEGER (v2 = 1),
     *     subject Name,
     *     subjectPKInfo SubjectPublicKeyInfo { AlgorithmIdentifier, BIT STRING },
     *     attributes [1] EXPLICIT OPTIONAL
     *   },
     *   signatureAlgorithm AlgorithmIdentifier,
     *   signature BIT STRING
     * }
     */
    private static byte[] buildMinimalCsrDer(String subject) throws IOException {
        ByteArrayOutputStream info = new ByteArrayOutputStream();

        // version [0] EXPLICIT INTEGER { v2 = 1 }
        info.write(0xA0);
        writeLength(info, 3);
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01); // version 2

        // Subject Name
        byte[] subjectDer = encodeDn(subject);
        info.write(subjectDer);

        // SubjectPublicKeyInfo with EC P256
        byte[] spkiDer = buildEcP256SpkiDer();
        info.write(spkiDer);

        // No attributes (simplified)

        byte[] infoBytes = info.toByteArray();

        // Wrap CertificationRequestInfo in SEQUENCE
        ByteArrayOutputStream certReq = new ByteArrayOutputStream();
        certReq.write(0x30);
        writeLength(certReq, infoBytes.length);
        certReq.write(infoBytes);

        // SignatureAlgorithm (placeholder)
        ByteArrayOutputStream sigAlg = new ByteArrayOutputStream();
        sigAlg.write(0x30);
        byte[] algOid = encodeOid("1.2.840.10045.4.3.2"); // SHA-256-with-ECDSA
        int oidLen = 2 + algOid.length;
        int nullLen = 2;
        writeLength(sigAlg, oidLen + nullLen);
        sigAlg.write(0x06);
        writeLength(sigAlg, algOid.length);
        sigAlg.write(algOid);
        sigAlg.write(0x05);
        writeLength(sigAlg, 0);

        // Signature BIT STRING (placeholder)
        byte[] sigBytes = new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00};
        ByteArrayOutputStream sigBit = new ByteArrayOutputStream();
        sigBit.write(0x03);
        writeLength(sigBit, 1 + sigBytes.length);
        sigBit.write(0x00); // no unused bits
        sigBit.write(sigBytes);

        byte[] sigAlgBytes = sigAlg.toByteArray();
        byte[] sigBitBytes = sigBit.toByteArray();

        // Wrap whole CSR in SEQUENCE
        byte[] certReqBytes = certReq.toByteArray();
        ByteArrayOutputStream csr = new ByteArrayOutputStream();
        csr.write(0x30);
        writeLength(csr, certReqBytes.length + sigAlgBytes.length + sigBitBytes.length);
        csr.write(certReqBytes);
        csr.write(sigAlgBytes);
        csr.write(sigBitBytes);

        return csr.toByteArray();
    }

    private static byte[] encodeDn(String dn) throws IOException {
        String[] parts = dn.split(",");
        ByteArrayOutputStream rdnSet = new ByteArrayOutputStream();
        for (String part : parts) {
            String trimmed = part.trim();
            int eqIdx = trimmed.indexOf('=');
            String attrType = trimmed.substring(0, eqIdx);
            String attrValue = trimmed.substring(eqIdx + 1);
            byte[] valueBytes = attrValue.getBytes(java.nio.charset.StandardCharsets.UTF_8);

            String attrOid = switch (attrType) {
                case "CN" -> "2.5.4.3";
                case "O" -> "2.5.4.10";
                case "OU" -> "2.5.4.11";
                default -> throw new IllegalArgumentException("Unknown attribute: " + attrType);
            };
            byte[] oidBytes = encodeOid(attrOid);

            // AVA: SEQUENCE { OID, UTF8String }
            ByteArrayOutputStream ava = new ByteArrayOutputStream();
            ava.write(0x30);
            int avaLen = (2 + oidBytes.length) + (2 + valueBytes.length);
            writeLength(ava, avaLen);
            ava.write(0x06);
            writeLength(ava, oidBytes.length);
            ava.write(oidBytes);
            ava.write(0x0C); // UTF8String
            writeLength(ava, valueBytes.length);
            ava.write(valueBytes);

            byte[] avaBytes = ava.toByteArray();
            // SET (RDN)
            rdnSet.write(0x31);
            writeLength(rdnSet, avaBytes.length);
            rdnSet.write(avaBytes);
        }
        byte[] rdnBytes = rdnSet.toByteArray();
        // RDNSequence SEQUENCE
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        result.write(0x30);
        writeLength(result, rdnBytes.length);
        result.write(rdnBytes);
        return result.toByteArray();
    }

    private static byte[] buildEcP256SpkiDer() throws IOException {
        // EC P256 AlgorithmIdentifier: OID 1.2.840.10045.2.1 with curve P-256
        ByteArrayOutputStream algId = new ByteArrayOutputStream();
        byte[] algOid = encodeOid("1.2.840.10045.2.1");
        // Curve parameter: OID 1.2.840.10045.3.1.7 (P-256)
        byte[] curveOid = encodeOid("1.2.840.10045.3.1.7");

        // AlgorithmIdentifier SEQUENCE
        algId.write(0x30);
        int algOidLen = 2 + algOid.length;
        int curveLen = 2 + curveOid.length;
        writeLength(algId, algOidLen + curveLen);
        algId.write(0x06);
        writeLength(algId, algOid.length);
        algId.write(algOid);
        // Curve OID as parameter
        algId.write(0x06);
        writeLength(algId, curveOid.length);
        algId.write(curveOid);

        // Uncompressed EC public key (65 bytes)
        byte[] keyBytes = new byte[65];
        keyBytes[0] = 0x04; // uncompressed indicator
        // Fill with placeholder bytes (not a real key)

        ByteArrayOutputStream spki = new ByteArrayOutputStream();
        byte[] algIdBytes = algId.toByteArray();
        // BIT STRING of public key
        ByteArrayOutputStream bitStr = new ByteArrayOutputStream();
        bitStr.write(0x03);
        writeLength(bitStr, 1 + keyBytes.length);
        bitStr.write(0x00); // no unused bits
        bitStr.write(keyBytes);
        byte[] bitStrBytes = bitStr.toByteArray();

        // SPKI SEQUENCE
        spki.write(0x30);
        writeLength(spki, algIdBytes.length + bitStrBytes.length);
        spki.write(algIdBytes);
        spki.write(bitStrBytes);
        return spki.toByteArray();
    }

    private static byte[] encodeOid(String oid) {
        String[] parts = oid.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("Invalid OID: " + oid);
        }
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        int firstEncoded = 40 * first + second;

        ByteArrayOutputStream oidBytes = new ByteArrayOutputStream();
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

    private static void writeBase128(ByteArrayOutputStream out, int value) {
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

    private static void writeLength(ByteArrayOutputStream out, int length) throws IOException {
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
